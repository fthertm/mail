import { describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import { api, context, createAccount, sessionFor } from './helpers';
import { PGP_LIMITS } from '../../src/const/pgp-limits';
import pgpKeyService from '../../src/service/pgp-key-service';

/**
 * Review M6: the key routes took filler rows of ~256 KiB, up to 1000 per account
 * (about 250 MiB), and checked the count and inserted in separate statements.
 *
 * The Worker never parses a key, so it cannot tell a real key from filler. What
 * it can do is bound how much one account may park in the shared database: the
 * size of one key, the total per account, and the number of keys, with the count
 * and the byte total read by the same statement that writes the row.
 *
 * What counts towards the total is what the row keeps: the armored public key,
 * the armored private backup and the address list as stored.
 */

const armor = (type, body = 'mQENBF8AAAAAAAAA') =>
	`-----BEGIN PGP ${type} KEY BLOCK-----\n\n${body}\n=abcd\n-----END PGP ${type} KEY BLOCK-----`;

/** An armored block of exactly `length` characters (not a key: the Worker cannot tell). */
const armorOfLength = (type, length) => armor(type, 'A'.repeat(length - armor(type, '').length));

const fingerprint = (number) => number.toString(16).padStart(40, '0');

const contactKey = (number, publicKey, email = 'a@example.com') => ({
	kind: 'contact',
	fingerprint: fingerprint(number),
	emails: [email],
	publicKey,
});

const ownKey = (number, email) => ({
	kind: 'own',
	fingerprint: fingerprint(number),
	emails: [email],
	publicKey: armor('PUBLIC', `pub-${number}`),
	privateKey: armor('PRIVATE', `priv-${number}`),
});

/** What one row adds to the account's total. */
const sizeOf = (key) => key.publicKey.length + (key.privateKey || '').length + JSON.stringify(key.emails).length;

async function call(token, path, options = {}) {
	return (await api(path, { token, ...options })).json();
}

const add = (token, body) => call(token, '/api/pgp/add', { method: 'POST', body });

async function stored(userId) {
	return env.db
		.prepare(`SELECT count(*) AS total,
				coalesce(sum(length(public_key) + length(private_key) + length(emails)), 0) AS bytes
			FROM pgp_key WHERE user_id = ?`)
		.bind(userId).first();
}

/**
 * The same database, with every statement taking a moment, as it does on D1.
 *
 * Calls that run one after another in a test hardly ever overlap. These do: a
 * service that reads the count in one statement and inserts in the next lets all
 * of them through between the two.
 */
function slowDatabase(db, delay = 5) {
	const wait = () => new Promise((resolve) => setTimeout(resolve, delay));
	const slow = new Set(['first', 'all', 'run']);
	const bound = (statement) => new Proxy(statement, {
		get(target, name) {
			const value = target[name];
			if (slow.has(name)) return async (...args) => { await wait(); const out = await value.apply(target, args); await wait(); return out; };
			return typeof value === 'function' ? value.bind(target) : value;
		},
	});
	return {
		prepare: (sql) => {
			const statement = db.prepare(sql);
			return new Proxy(statement, {
				get(target, name) {
					if (name === 'bind') return (...values) => bound(target.bind(...values));
					return bound(target)[name];
				},
			});
		},
	};
}

/** `pgpKeyService.add` as the route calls it, but against `slowDatabase`. */
function addSlowly(userId, body) {
	const c = context();
	c.env = { ...env, db: slowDatabase(env.db) };
	return pgpKeyService.add(c, userId, body).then(
		() => 200,
		(error) => error.code,
	);
}

/**
 * Put filler rows straight into the table (the routes would take a long time to
 * fill it) until the account has exactly `headroom` bytes left under its total.
 */
async function fillUntilHeadroom(userId, headroom) {
	expect(Number.isInteger(PGP_LIMITS.MAX_USER_KEY_BYTES), 'a total cap per account').toBe(true);
	const target = PGP_LIMITS.MAX_USER_KEY_BYTES - headroom;
	const perRow = 60 * 1024;
	let rows = Math.floor(target / perRow);
	let rest = target - rows * perRow;
	if (rest < 100) { rows -= 1; rest += perRow; }

	const sizes = [...Array(rows).fill(perRow), rest];
	const statements = sizes.map((size, index) => env.db
		.prepare(`INSERT INTO pgp_key (user_id, kind, fingerprint, emails, public_key, private_key)
			VALUES (?, 'contact', ?, '[]', ?, '')`)
		// `[]` is the address list: two characters of the row's size.
		.bind(userId, fingerprint(0xf0000 + index), 'A'.repeat(size - 2)));
	for (let start = 0; start < statements.length; start += 40) {
		await env.db.batch(statements.slice(start, start + 40));
	}
	expect((await stored(userId)).bytes).toBe(target);
}

describe('PGP key store limits (review M6)', () => {
	describe('the size of one key', () => {
		it('refuses the 256 KiB filler rows the review parked in the database', async () => {
			const owner = await sessionFor(await createAccount());
			const filler = armorOfLength('PUBLIC', 256 * 1024 - 100);

			// Too big for a request at all now: the first line of defence turns it away.
			for (let number = 1; number <= 6; number += 1) {
				const response = await add(owner.token, contactKey(number, filler, `junk${number}@example.com`));
				expect(response.code, `row ${number}`).not.toBe(200);
			}
			expect(await stored(owner.userId)).toMatchObject({ total: 0, bytes: 0 });
		});

		it('refuses filler that is small enough to be a request but far above any key', async () => {
			const owner = await sessionFor(await createAccount());
			const filler = armorOfLength('PUBLIC', 100 * 1024);

			for (let number = 1; number <= 6; number += 1) {
				const response = await add(owner.token, contactKey(number, filler, `junk${number}@example.com`));
				expect(response.code, `row ${number}`).toBe(400);
				expect(response.message).toMatch(/size limit/i);
			}
			expect(await stored(owner.userId)).toMatchObject({ total: 0, bytes: 0 });
		});

		it('takes a public key right up to the cap and not a character beyond it', async () => {
			const owner = await sessionFor(await createAccount());

			const atCap = await add(owner.token, contactKey(1, armorOfLength('PUBLIC', PGP_LIMITS.MAX_PUBLIC_KEY_CHARS)));
			expect(atCap.code).toBe(200);
			const over = await add(owner.token, contactKey(2, armorOfLength('PUBLIC', PGP_LIMITS.MAX_PUBLIC_KEY_CHARS + 1)));
			expect(over.code).toBe(400);
			expect((await stored(owner.userId)).total).toBe(1);
		});

		it('keeps the cap far below the old 256 KiB, and a full-size own key still fits in one request', () => {
			expect(PGP_LIMITS.MAX_PUBLIC_KEY_CHARS).toBeLessThanOrEqual(64 * 1024);
			// Public block + private block + the JSON around them and the address list.
			expect(PGP_LIMITS.MAX_REQUEST_BYTES).toBeGreaterThan(PGP_LIMITS.MAX_PUBLIC_KEY_CHARS + PGP_LIMITS.MAX_PRIVATE_KEY_CHARS + 16 * 1024);
			// A person can fill every own-key slot with full-size keys and still have room for contacts.
			const ownAtMost = PGP_LIMITS.MAX_OWN_KEYS * (PGP_LIMITS.MAX_PUBLIC_KEY_CHARS + PGP_LIMITS.MAX_PRIVATE_KEY_CHARS);
			expect(PGP_LIMITS.MAX_USER_KEY_BYTES).toBeGreaterThan(2 * ownAtMost);
		});

		it('still stores a full-size own key', async () => {
			const owner = await sessionFor(await createAccount());
			const response = await add(owner.token, {
				...ownKey(1, owner.email),
				publicKey: armorOfLength('PUBLIC', PGP_LIMITS.MAX_PUBLIC_KEY_CHARS),
				privateKey: armorOfLength('PRIVATE', PGP_LIMITS.MAX_PRIVATE_KEY_CHARS),
			});
			expect(response.code).toBe(200);
		});
	});

	describe('what one account may keep in total', () => {
		it('is bounded to a few MiB, not 1000 keys of the per-key cap', () => {
			const worstCaseBefore = 1000 * 256 * 1024;
			expect(PGP_LIMITS.MAX_USER_KEY_BYTES).toBeLessThanOrEqual(16 * 1024 * 1024);
			expect(PGP_LIMITS.MAX_USER_KEY_BYTES).toBeLessThan(worstCaseBefore / 10);
		});

		it('refuses a key that does not fit and writes nothing, and takes one that fits exactly', async () => {
			const owner = await sessionFor(await createAccount());
			const headroom = 5000;
			await fillUntilHeadroom(owner.userId, headroom);
			const before = await stored(owner.userId);

			const fits = contactKey(1, armorOfLength('PUBLIC', headroom - JSON.stringify(['a@example.com']).length));
			expect(sizeOf(fits)).toBe(headroom);
			const tooBig = { ...fits, publicKey: armorOfLength('PUBLIC', fits.publicKey.length + 1) };

			const refused = await add(owner.token, tooBig);
			expect(refused.code).toBe(409);
			expect(refused.message).toMatch(/limit/i);
			expect(await stored(owner.userId)).toEqual(before);

			expect((await add(owner.token, fits)).code).toBe(200);
			expect((await stored(owner.userId)).bytes).toBe(PGP_LIMITS.MAX_USER_KEY_BYTES);

			// Full: even the smallest new key is turned away ...
			const small = await add(owner.token, contactKey(2, armor('PUBLIC', 'x'), 'b@example.com'));
			expect(small.code).toBe(409);

			// ... until something is deleted.
			const list = await call(owner.token, '/api/pgp/list');
			const mine = list.data.find((key) => key.fingerprint === fingerprint(1));
			expect((await call(owner.token, `/api/pgp/delete?keyId=${mine.keyId}`, { method: 'DELETE' })).code).toBe(200);
			expect((await add(owner.token, contactKey(2, armor('PUBLIC', 'x'), 'b@example.com'))).code).toBe(200);
		});

		it('counts the private backup too, not only the public key', async () => {
			const owner = await sessionFor(await createAccount());
			await fillUntilHeadroom(owner.userId, 20 * 1024);

			// The public block alone would fit; with the backup next to it the key does not.
			const withBackup = {
				...ownKey(1, owner.email),
				publicKey: armorOfLength('PUBLIC', 6 * 1024),
				privateKey: armorOfLength('PRIVATE', 16 * 1024),
			};
			expect(withBackup.publicKey.length).toBeLessThan(20 * 1024);
			expect(sizeOf(withBackup)).toBeGreaterThan(20 * 1024);
			expect((await add(owner.token, withBackup)).code).toBe(409);

			const smaller = { ...withBackup, privateKey: armorOfLength('PRIVATE', 8 * 1024) };
			expect(sizeOf(smaller)).toBeLessThan(20 * 1024);
			expect((await add(owner.token, smaller)).code).toBe(200);
		});

		it('counts the address list too: it is stored with the key', async () => {
			const owner = await sessionFor(await createAccount());
			const emails = Array.from({ length: PGP_LIMITS.MAX_KEY_EMAILS }, (_, index) => `${'a'.repeat(60)}${index}@example.com`);
			const headroom = 8000;
			await fillUntilHeadroom(owner.userId, headroom);

			const exact = {
				kind: 'contact',
				fingerprint: fingerprint(1),
				emails,
				publicKey: armorOfLength('PUBLIC', headroom - JSON.stringify(emails).length),
			};
			expect(sizeOf(exact)).toBe(headroom);
			// One character more is over the total, though the key alone is far below it.
			const over = { ...exact, publicKey: armorOfLength('PUBLIC', exact.publicKey.length + 1) };
			expect((await add(owner.token, over)).code).toBe(409);
			expect((await add(owner.token, exact)).code).toBe(200);
			expect((await stored(owner.userId)).bytes).toBe(PGP_LIMITS.MAX_USER_KEY_BYTES);
		});

		it('lets a stored key be refreshed while the account is full, as long as it does not grow', async () => {
			const owner = await sessionFor(await createAccount());
			const headroom = 4000;
			await fillUntilHeadroom(owner.userId, headroom);
			const publicLength = headroom - JSON.stringify(['a@example.com']).length;
			expect((await add(owner.token, contactKey(1, armorOfLength('PUBLIC', publicLength)))).code).toBe(200);
			expect((await stored(owner.userId)).bytes).toBe(PGP_LIMITS.MAX_USER_KEY_BYTES);

			// Same size: a contact refreshing their key, the row is replaced.
			expect((await add(owner.token, contactKey(1, armorOfLength('PUBLIC', publicLength)))).code).toBe(200);
			// Larger: it would take the account over its total, and the stored key stays as it was.
			const grown = await add(owner.token, contactKey(1, armorOfLength('PUBLIC', publicLength + 1)));
			expect(grown.code).toBe(409);
			expect((await stored(owner.userId)).bytes).toBe(PGP_LIMITS.MAX_USER_KEY_BYTES);
			// Smaller: gives space back.
			expect((await add(owner.token, contactKey(1, armorOfLength('PUBLIC', publicLength - 100)))).code).toBe(200);
			expect((await stored(owner.userId)).bytes).toBe(PGP_LIMITS.MAX_USER_KEY_BYTES - 100);
		});

		it('is per account: a full account does not stop anyone else', async () => {
			const full = await sessionFor(await createAccount());
			const other = await sessionFor(await createAccount());
			await fillUntilHeadroom(full.userId, 0);
			await add(other.token, contactKey(1, armorOfLength('PUBLIC', 20 * 1024)));

			expect((await add(full.token, contactKey(2, armor('PUBLIC', 'x')))).code).toBe(409);
			expect((await add(other.token, contactKey(2, armorOfLength('PUBLIC', 20 * 1024)))).code).toBe(200);
			// A full account can still read and delete what it has.
			expect((await call(full.token, '/api/pgp/list')).code).toBe(200);
		});
	});

	describe('the number of keys', () => {
		it('says why a key was turned away: role, count or space', async () => {
			const owner = await sessionFor(await createAccount());
			await add(owner.token, ownKey(1, owner.email));

			const role = await add(owner.token, { ...contactKey(1, armor('PUBLIC', 'pub-1'), owner.email) });
			expect(role.code).toBe(409);
			expect(role.message).toMatch(/different role/i);

			for (let number = 2; number <= PGP_LIMITS.MAX_OWN_KEYS; number += 1) {
				expect((await add(owner.token, ownKey(number, owner.email))).code).toBe(200);
			}
			const count = await add(owner.token, ownKey(99, owner.email));
			expect(count.code).toBe(409);
			expect(count.message).toMatch(/key limit/i);
		});

		it('holds at the limit when adds overlap: the count is read by the statement that inserts', async () => {
			const owner = await sessionFor(await createAccount());
			for (let number = 1; number < PGP_LIMITS.MAX_OWN_KEYS; number += 1) {
				expect((await add(owner.token, ownKey(number, owner.email))).code).toBe(200);
			}

			// One slot left, six adds at once.
			const codes = await Promise.all(
				Array.from({ length: 6 }, (_, index) => addSlowly(owner.userId, ownKey(100 + index, owner.email))),
			);

			expect(codes.filter((code) => code === 200)).toHaveLength(1);
			expect(codes.filter((code) => code === 409)).toHaveLength(5);
			const own = await env.db
				.prepare("SELECT count(*) AS total FROM pgp_key WHERE user_id = ? AND kind = 'own'")
				.bind(owner.userId).first();
			expect(own.total).toBe(PGP_LIMITS.MAX_OWN_KEYS);
		});

		it('holds at the byte total when adds overlap', async () => {
			const owner = await sessionFor(await createAccount());
			// Room for one 60 KiB key but not for two.
			await fillUntilHeadroom(owner.userId, 100 * 1024);

			const codes = await Promise.all(
				Array.from({ length: 5 }, (_, index) => addSlowly(owner.userId, contactKey(index + 1, armorOfLength('PUBLIC', 60 * 1024), `k${index}@example.com`))),
			);

			expect(codes.filter((code) => code === 200)).toHaveLength(1);
			expect(codes.filter((code) => code === 409)).toHaveLength(4);
			expect((await stored(owner.userId)).bytes).toBeLessThanOrEqual(PGP_LIMITS.MAX_USER_KEY_BYTES);
		});
	});
});
