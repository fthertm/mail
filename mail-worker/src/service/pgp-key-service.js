import BizError from '../error/biz-error';
import emailUtils from '../utils/email-utils';
import { isMailbox } from '../utils/outgoing-mail-validation';
import { PGP_LIMITS } from '../const/pgp-limits';

/**
 * Server side of the OpenPGP key store.
 *
 * Trust model — read this before changing anything here:
 *
 *  - All cryptography (key generation, encryption, decryption, signing,
 *    verification) runs in the browser. The Worker never parses a key, never
 *    sees a passphrase and never holds a usable private key.
 *  - `own` rows keep the user's public key and the *passphrase-protected*
 *    private key, purely as a backup that follows the user to another device.
 *    The Worker cannot check that the private block really is encrypted (that
 *    needs a full OpenPGP parser), so the client refuses to upload a decrypted
 *    key and this service only validates shape and size.
 *  - `fingerprint` and `emails` are client-asserted metadata. This service only
 *    uses them to find rows (lookup, listing, conflicts) and does not check them
 *    against the armored key — that needs a full OpenPGP parser. The browser
 *    therefore reads both from the key itself and acts on nothing else
 *    (`store/pgp.js` in mail-vue: `load`, `lookupDetailed`, `checkContacts`), so
 *    a wrong value here can only misdirect a lookup or show up as a warning.
 *    Anything that reads these columns without reading the key would trust the
 *    database.
 *  - Every query is scoped by `user_id`; there is no route that reads another
 *    user's key.
 */

const KIND = Object.freeze({ OWN: 'own', CONTACT: 'contact' });

const FINGERPRINT = /^(?:[0-9A-F]{40}|[0-9A-F]{64})$/;
// Armor is printable ASCII plus line breaks: headers, base64 and the CRC line.
const ARMOR_CHARACTERS = /^[\x20-\x7E\r\n]+$/;

function fail(message, code = 400) {
	throw new BizError(message, code);
}

export function normalizeFingerprint(value) {
	const fingerprint = typeof value === 'string' ? value.replace(/\s+/g, '').toUpperCase() : '';
	if (!FINGERPRINT.test(fingerprint)) fail('Invalid key fingerprint');
	return fingerprint;
}

/** Lower-cased, de-duplicated, validated addresses from a key's user IDs. */
export function normalizeKeyEmails(value, { max = PGP_LIMITS.MAX_KEY_EMAILS, field = 'key addresses' } = {}) {
	if (!Array.isArray(value) || value.length === 0) fail(`Invalid ${field}`);
	const seen = new Set();
	for (const item of value) {
		const address = emailUtils.normalizeEmail(item);
		if (!isMailbox(address)) fail(`Invalid ${field}`);
		seen.add(address);
	}
	if (seen.size > max) fail(`Too many ${field}`);
	return [...seen];
}

/**
 * A single armored OpenPGP block of the expected type.
 *
 * Exactly one BEGIN/END pair is allowed: a keyring export would let extra keys
 * ride along behind the fingerprint and addresses this service recorded.
 */
export function assertArmoredBlock(value, type, maxChars, field) {
	if (typeof value !== 'string') fail(`Invalid ${field}`);
	const armored = value.trim();
	if (!armored) fail(`Invalid ${field}`);
	if (armored.length > maxChars) fail(`${field} exceeds the size limit`);
	if (!ARMOR_CHARACTERS.test(armored)) fail(`Invalid ${field}`);

	const begin = `-----BEGIN PGP ${type} KEY BLOCK-----`;
	const end = `-----END PGP ${type} KEY BLOCK-----`;
	if (!armored.startsWith(begin) || !armored.endsWith(end)) fail(`Invalid ${field}`);
	if (armored.split('-----BEGIN PGP').length !== 2 || armored.split('-----END PGP').length !== 2) {
		fail(`Invalid ${field}`);
	}
	return armored;
}

function normalizeKeyInput(body) {
	if (!body || typeof body !== 'object') fail('Invalid key');

	const kind = body.kind;
	if (kind !== KIND.OWN && kind !== KIND.CONTACT) fail('Invalid key kind');

	const input = {
		kind,
		fingerprint: normalizeFingerprint(body.fingerprint),
		emails: normalizeKeyEmails(body.emails),
		publicKey: assertArmoredBlock(body.publicKey, 'PUBLIC', PGP_LIMITS.MAX_PUBLIC_KEY_CHARS, 'public key'),
		privateKey: '',
	};

	const hasPrivate = body.privateKey !== undefined && body.privateKey !== null && body.privateKey !== '';
	if (kind === KIND.OWN) {
		input.privateKey = assertArmoredBlock(body.privateKey, 'PRIVATE', PGP_LIMITS.MAX_PRIVATE_KEY_CHARS, 'private key');
	} else if (hasPrivate) {
		// A correspondent's key must never arrive with private material.
		fail('A contact key cannot carry a private key');
	}
	return input;
}

function parseEmails(raw) {
	try {
		const list = JSON.parse(raw || '[]');
		return Array.isArray(list) ? list : [];
	} catch {
		return [];
	}
}

function toMeta(row) {
	return {
		keyId: row.key_id,
		kind: row.kind,
		fingerprint: row.fingerprint,
		emails: parseEmails(row.emails),
		hasPrivate: Boolean(row.has_private),
		createTime: row.created_at,
	};
}

// `has_private` is derived in SQL so list/lookup/export never select the
// private column at all.
const META_COLUMNS = `key_id, kind, fingerprint, emails, created_at, (private_key != '') AS has_private`;

function parseKeyId(value) {
	const keyId = Number(value);
	if (!Number.isInteger(keyId) || keyId <= 0) fail('Invalid key id');
	return keyId;
}

// What one row adds to the account's total (PGP_LIMITS.MAX_USER_KEY_BYTES): the
// armored keys and the address list. Armor is printable ASCII, so characters are
// bytes.
const ROW_BYTES = 'length(public_key) + length(private_key) + length(emails)';

/**
 * Say why `add` stored nothing, and fail with it.
 *
 * The write refused the key as one statement; this only picks the message, so it
 * may read the table afterwards: whatever it finds, the key was not stored.
 */
async function explainRefusal(db, userId, input, limit) {
	const found = await db
		.prepare(`SELECT
				(SELECT kind FROM pgp_key WHERE user_id = ?1 AND fingerprint = ?2) AS kind,
				(SELECT count(*) FROM pgp_key WHERE user_id = ?1 AND kind = ?3) AS total`)
		.bind(userId, input.fingerprint, input.kind).first();
	if (found.kind && found.kind !== input.kind) fail('This key is already stored with a different role', 409);
	if (!found.kind && found.total >= limit) fail('PGP key limit reached', 409);
	fail('PGP key storage limit reached', 409);
}

const pgpKeyService = {
	KIND,

	/** Metadata of every key the user stores. No armored material. */
	async list(c, userId) {
		const { results } = await c.env.db
			.prepare(`SELECT ${META_COLUMNS} FROM pgp_key WHERE user_id = ? ORDER BY kind, key_id`)
			.bind(userId).all();
		return results.map(toMeta);
	},

	/**
	 * The user's own key pairs, including the passphrase-protected private key.
	 * This is the only route that returns a private block.
	 */
	async listOwn(c, userId) {
		const { results } = await c.env.db
			.prepare(`SELECT ${META_COLUMNS}, public_key, private_key FROM pgp_key WHERE user_id = ? AND kind = ? ORDER BY key_id`)
			.bind(userId, KIND.OWN).all();
		return results.map(row => ({ ...toMeta(row), publicKey: row.public_key, privateKey: row.private_key }));
	},

	/** Public keys (own and contacts) that carry any of the given addresses. */
	async lookup(c, userId, emails) {
		const list = normalizeKeyEmails(emails, { max: PGP_LIMITS.MAX_LOOKUP_EMAILS, field: 'addresses' });
		const placeholders = list.map(() => '?').join(',');
		const { results } = await c.env.db
			.prepare(`SELECT DISTINCT k.key_id, k.kind, k.fingerprint, k.emails, k.created_at, (k.private_key != '') AS has_private, k.public_key
				FROM pgp_key k, json_each(k.emails) e
				WHERE k.user_id = ? AND e.value IN (${placeholders})
				ORDER BY k.key_id`)
			.bind(userId, ...list).all();
		return results.map(row => ({ ...toMeta(row), publicKey: row.public_key }));
	},

	/** One public key, by id, for the "export" action. */
	async exportPublic(c, userId, keyId) {
		const row = await c.env.db
			.prepare(`SELECT ${META_COLUMNS}, public_key FROM pgp_key WHERE user_id = ? AND key_id = ?`)
			.bind(userId, parseKeyId(keyId)).first();
		if (!row) fail('Key not found', 404);
		return { ...toMeta(row), publicKey: row.public_key };
	},

	/**
	 * Store a key, or refresh one that is already stored.
	 *
	 * Re-adding the same fingerprint in the same role updates it: a contact
	 * refreshing their key, or the owner re-encrypting the private key under a
	 * new passphrase. The role of a stored fingerprint never changes.
	 *
	 * The limits are checked by the statement that writes the row, not before it:
	 * a count read in one statement and an insert in the next let parallel adds
	 * all pass between the two. A new key must fit under the count for its role,
	 * and every write must leave the account under MAX_USER_KEY_BYTES. A refresh
	 * replaces its row, so only the growth counts, and it is never turned away
	 * for the count.
	 */
	async add(c, userId, body) {
		const input = normalizeKeyInput(body);
		const db = c.env.db;
		const limit = input.kind === KIND.OWN ? PGP_LIMITS.MAX_OWN_KEYS : PGP_LIMITS.MAX_CONTACT_KEYS;

		const row = await db.prepare(`INSERT INTO pgp_key (user_id, kind, fingerprint, emails, public_key, private_key)
			SELECT ?1, ?2, ?3, ?4, ?5, ?6
			WHERE (SELECT coalesce(sum(${ROW_BYTES}), 0) FROM pgp_key WHERE user_id = ?1 AND fingerprint != ?3)
					+ length(?4) + length(?5) + length(?6) <= ?7
				AND (EXISTS (SELECT 1 FROM pgp_key WHERE user_id = ?1 AND fingerprint = ?3)
					OR (SELECT count(*) FROM pgp_key WHERE user_id = ?1 AND kind = ?2) < ?8)
			ON CONFLICT(user_id, fingerprint) DO UPDATE SET
				emails = excluded.emails, public_key = excluded.public_key, private_key = excluded.private_key
			WHERE pgp_key.kind = excluded.kind
			RETURNING ${META_COLUMNS}`)
			.bind(
				userId, input.kind, input.fingerprint, JSON.stringify(input.emails), input.publicKey, input.privateKey,
				PGP_LIMITS.MAX_USER_KEY_BYTES, limit,
			)
			.first();
		if (!row) await explainRefusal(db, userId, input, limit);
		return toMeta(row);
	},

	/** Remove one key. Deleting an own key discards its only server-side backup. */
	async remove(c, userId, keyId) {
		const outcome = await c.env.db
			.prepare('DELETE FROM pgp_key WHERE user_id = ? AND key_id = ?')
			.bind(userId, parseKeyId(keyId)).run();
		if (!outcome.meta?.changes) fail('Key not found', 404);
	},
};

export default pgpKeyService;
