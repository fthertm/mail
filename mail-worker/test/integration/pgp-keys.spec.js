import { describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import { api, createAccount, sessionFor } from './helpers';
import { PGP_LIMITS } from '../../src/const/pgp-limits';

/**
 * The Worker only stores OpenPGP keys; it never parses them. So the fixtures
 * here are shaped like armored blocks but are not real keys, and every
 * assertion is about storage, isolation and validation — the cryptography is
 * covered by the frontend suite against real OpenPGP.js keys.
 */

const armor = (type, body = 'mQENBF8AAAAAAAAA') =>
	`-----BEGIN PGP ${type} KEY BLOCK-----\n\n${body}\n=abcd\n-----END PGP ${type} KEY BLOCK-----`;

const fingerprint = (character) => character.repeat(40);

const ownKey = (character, emails, overrides = {}) => ({
	kind: 'own',
	fingerprint: fingerprint(character),
	emails,
	publicKey: armor('PUBLIC', `pub-${character}`),
	privateKey: armor('PRIVATE', `priv-${character}`),
	...overrides,
});

const contactKey = (character, emails, overrides = {}) => ({
	kind: 'contact',
	fingerprint: fingerprint(character),
	emails,
	publicKey: armor('PUBLIC', `pub-${character}`),
	...overrides,
});

async function call(token, path, options = {}) {
	return (await api(path, { token, ...options })).json();
}

const add = (token, body) => call(token, '/api/pgp/add', { method: 'POST', body });

describe('PGP key store', () => {
	it('requires an authenticated session on every route', async () => {
		for (const [path, method] of [
			['/api/pgp/list', 'GET'],
			['/api/pgp/own', 'GET'],
			['/api/pgp/lookup', 'POST'],
			['/api/pgp/export?keyId=1', 'GET'],
			['/api/pgp/add', 'POST'],
			['/api/pgp/delete?keyId=1', 'DELETE'],
		]) {
			const body = await (await api(path, { method, body: method === 'POST' ? {} : undefined })).json();
			expect(body.code, `${method} ${path}`).toBe(401);
		}
	});

	it('stores an own key and returns the private backup only from /pgp/own', async () => {
		const owner = await sessionFor(await createAccount());
		const saved = await add(owner.token, ownKey('1', [owner.email]));

		expect(saved.code).toBe(200);
		expect(saved.data).toMatchObject({ kind: 'own', fingerprint: fingerprint('1'), emails: [owner.email], hasPrivate: true });
		expect(saved.data).not.toHaveProperty('privateKey');
		expect(saved.data).not.toHaveProperty('publicKey');

		const list = await call(owner.token, '/api/pgp/list');
		expect(list.data).toHaveLength(1);
		expect(JSON.stringify(list.data)).not.toContain('BEGIN PGP');

		const own = await call(owner.token, '/api/pgp/own');
		expect(own.data).toHaveLength(1);
		expect(own.data[0].privateKey).toBe(armor('PRIVATE', 'priv-1'));
		expect(own.data[0].publicKey).toBe(armor('PUBLIC', 'pub-1'));
	});

	it('never exposes a private key through lookup, export or list', async () => {
		const owner = await sessionFor(await createAccount());
		const saved = await add(owner.token, ownKey('2', [owner.email]));

		const lookup = await call(owner.token, '/api/pgp/lookup', { method: 'POST', body: { emails: [owner.email] } });
		expect(lookup.data).toHaveLength(1);
		expect(lookup.data[0].publicKey).toBe(armor('PUBLIC', 'pub-2'));
		expect(JSON.stringify(lookup.data)).not.toContain('PRIVATE');

		const exported = await call(owner.token, `/api/pgp/export?keyId=${saved.data.keyId}`);
		expect(exported.data.publicKey).toBe(armor('PUBLIC', 'pub-2'));
		expect(JSON.stringify(exported.data)).not.toContain('PRIVATE');
	});

	it('looks keys up by address, case-insensitively, across own and contact keys', async () => {
		const owner = await sessionFor(await createAccount());
		await add(owner.token, ownKey('3', [owner.email]));
		await add(owner.token, contactKey('4', ['Friend@Example.com', 'friend.alt@example.com']));
		await add(owner.token, contactKey('5', ['other@example.com']));

		const friend = await call(owner.token, '/api/pgp/lookup', { method: 'POST', body: { emails: ['FRIEND@example.com'] } });
		expect(friend.data.map((key) => key.fingerprint)).toEqual([fingerprint('4')]);
		// The address is stored normalised, whatever case the user ID used.
		expect(friend.data[0].emails).toEqual(['friend@example.com', 'friend.alt@example.com']);

		// A key matching several requested addresses is returned once.
		const both = await call(owner.token, '/api/pgp/lookup', {
			method: 'POST', body: { emails: ['friend@example.com', 'friend.alt@example.com', owner.email] },
		});
		expect(both.data.map((key) => key.fingerprint).sort()).toEqual([fingerprint('3'), fingerprint('4')].sort());

		const none = await call(owner.token, '/api/pgp/lookup', { method: 'POST', body: { emails: ['nobody@example.com'] } });
		expect(none.data).toEqual([]);
	});

	it('keeps every user\'s keys isolated', async () => {
		const alice = await sessionFor(await createAccount());
		const mallory = await sessionFor(await createAccount());
		const saved = await add(alice.token, ownKey('6', [alice.email]));
		await add(alice.token, contactKey('7', ['shared@example.com']));

		expect((await call(mallory.token, '/api/pgp/list')).data).toEqual([]);
		expect((await call(mallory.token, '/api/pgp/own')).data).toEqual([]);
		expect((await call(mallory.token, '/api/pgp/lookup', { method: 'POST', body: { emails: [alice.email, 'shared@example.com'] } })).data).toEqual([]);
		expect((await call(mallory.token, `/api/pgp/export?keyId=${saved.data.keyId}`)).code).toBe(404);

		// Mallory cannot delete Alice's key, and it is still there afterwards.
		expect((await call(mallory.token, `/api/pgp/delete?keyId=${saved.data.keyId}`, { method: 'DELETE' })).code).toBe(404);
		expect((await call(alice.token, '/api/pgp/own')).data).toHaveLength(1);

		// The same fingerprint is independent per user.
		expect((await add(mallory.token, contactKey('7', ['shared@example.com']))).code).toBe(200);
	});

	it('refreshes a stored key instead of duplicating it', async () => {
		const owner = await sessionFor(await createAccount());
		const first = await add(owner.token, ownKey('8', [owner.email]));

		// Changing the passphrase re-encrypts the private key under the same fingerprint.
		const second = await add(owner.token, ownKey('8', [owner.email, 'alias@example.com'], {
			privateKey: armor('PRIVATE', 'priv-8-new'),
		}));
		expect(second.data.keyId).toBe(first.data.keyId);
		expect(second.data.emails).toEqual([owner.email, 'alias@example.com']);

		const own = await call(owner.token, '/api/pgp/own');
		expect(own.data).toHaveLength(1);
		expect(own.data[0].privateKey).toBe(armor('PRIVATE', 'priv-8-new'));

		// A contact refreshing their key replaces the public block.
		await add(owner.token, contactKey('9', ['c@example.com']));
		await add(owner.token, contactKey('9', ['c@example.com'], { publicKey: armor('PUBLIC', 'refreshed') }));
		const lookup = await call(owner.token, '/api/pgp/lookup', { method: 'POST', body: { emails: ['c@example.com'] } });
		expect(lookup.data).toHaveLength(1);
		expect(lookup.data[0].publicKey).toBe(armor('PUBLIC', 'refreshed'));
	});

	it('never changes the role of a stored fingerprint', async () => {
		const owner = await sessionFor(await createAccount());
		await add(owner.token, ownKey('A', [owner.email]));

		// A contact entry for the user's own fingerprint must not downgrade it
		// (which would also discard the private backup).
		const downgrade = await add(owner.token, contactKey('A', [owner.email]));
		expect(downgrade.code).toBe(409);

		await add(owner.token, contactKey('B', ['peer@example.com']));
		const upgrade = await add(owner.token, ownKey('B', ['peer@example.com']));
		expect(upgrade.code).toBe(409);

		const own = await call(owner.token, '/api/pgp/own');
		expect(own.data).toHaveLength(1);
		expect(own.data[0].fingerprint).toBe(fingerprint('A'));
	});

	it('normalises fingerprints and accepts 64-character v6 fingerprints', async () => {
		const owner = await sessionFor(await createAccount());
		const spaced = `${'ab'.repeat(10)} ${'cd'.repeat(10)}`;
		const saved = await add(owner.token, contactKey('c', ['spaced@example.com'], { fingerprint: spaced }));
		expect(saved.data.fingerprint).toBe(`${'AB'.repeat(10)}${'CD'.repeat(10)}`);

		const long = await add(owner.token, contactKey('d', ['v6@example.com'], { fingerprint: 'E'.repeat(64) }));
		expect(long.code).toBe(200);
		expect(long.data.fingerprint).toBe('E'.repeat(64));
	});

	it('rejects malformed keys without storing anything', async () => {
		const owner = await sessionFor(await createAccount());
		const bad = [
			['unknown kind', ownKey('1', [owner.email], { kind: 'admin' })],
			['short fingerprint', ownKey('1', [owner.email], { fingerprint: 'ABC123' })],
			['non-hex fingerprint', ownKey('1', [owner.email], { fingerprint: 'Z'.repeat(40) })],
			['no addresses', ownKey('1', [])],
			['address list not an array', ownKey('1', owner.email)],
			['invalid address', ownKey('1', ['not-an-address'])],
			['too many addresses', ownKey('1', Array.from({ length: PGP_LIMITS.MAX_KEY_EMAILS + 1 }, (_, i) => `a${i}@example.com`))],
			['own key without private block', ownKey('1', [owner.email], { privateKey: undefined })],
			['own key with empty private block', ownKey('1', [owner.email], { privateKey: '' })],
			['own key with a public block as private', ownKey('1', [owner.email], { privateKey: armor('PUBLIC') })],
			['contact key carrying a private block', contactKey('1', [owner.email], { privateKey: armor('PRIVATE') })],
			['public key is not armored', contactKey('1', [owner.email], { publicKey: 'not a key' })],
			['public key is the wrong block type', contactKey('1', [owner.email], { publicKey: armor('PRIVATE') })],
			['public key not a string', contactKey('1', [owner.email], { publicKey: 42 })],
			['two blocks in one key', contactKey('1', [owner.email], { publicKey: `${armor('PUBLIC')}\n${armor('PUBLIC')}` })],
			['trailing data after the block', contactKey('1', [owner.email], { publicKey: `${armor('PUBLIC')}\nextra` })],
			['non-ascii armor', contactKey('1', [owner.email], { publicKey: armor('PUBLIC', 'ünïcode') })],
		];

		for (const [label, body] of bad) {
			const response = await add(owner.token, body);
			expect(response.code, label).toBe(400);
		}
		expect((await call(owner.token, '/api/pgp/list')).data).toEqual([]);
	});

	it('enforces the size and count limits', async () => {
		const owner = await sessionFor(await createAccount());

		const huge = armor('PUBLIC', 'A'.repeat(PGP_LIMITS.MAX_PUBLIC_KEY_CHARS));
		const tooBig = await add(owner.token, contactKey('1', [owner.email], { publicKey: huge }));
		expect(tooBig.code).toBe(400);

		for (let index = 0; index < PGP_LIMITS.MAX_OWN_KEYS; index += 1) {
			const character = index.toString(16);
			expect((await add(owner.token, ownKey(character, [owner.email]))).code).toBe(200);
		}
		const overflow = await add(owner.token, ownKey('f', [owner.email]));
		expect(overflow.code).toBe(409);

		// Refreshing an existing key still works at the limit.
		expect((await add(owner.token, ownKey('0', [owner.email], { privateKey: armor('PRIVATE', 'again') }))).code).toBe(200);
	});

	it('limits the number of addresses in one lookup and rejects bad ones', async () => {
		const owner = await sessionFor(await createAccount());
		const tooMany = Array.from({ length: PGP_LIMITS.MAX_LOOKUP_EMAILS + 1 }, (_, i) => `a${i}@example.com`);
		expect((await call(owner.token, '/api/pgp/lookup', { method: 'POST', body: { emails: tooMany } })).code).toBe(400);
		expect((await call(owner.token, '/api/pgp/lookup', { method: 'POST', body: { emails: ['bad'] } })).code).toBe(400);
		expect((await call(owner.token, '/api/pgp/lookup', { method: 'POST', body: {} })).code).toBe(400);

		const atLimit = tooMany.slice(0, PGP_LIMITS.MAX_LOOKUP_EMAILS);
		expect((await call(owner.token, '/api/pgp/lookup', { method: 'POST', body: { emails: atLimit } })).code).toBe(200);
	});

	it('deletes a key and rejects invalid ids', async () => {
		const owner = await sessionFor(await createAccount());
		const saved = await add(owner.token, contactKey('1', ['gone@example.com']));

		expect((await call(owner.token, '/api/pgp/delete?keyId=abc', { method: 'DELETE' })).code).toBe(400);
		expect((await call(owner.token, '/api/pgp/delete', { method: 'DELETE' })).code).toBe(400);
		expect((await call(owner.token, `/api/pgp/delete?keyId=${saved.data.keyId}`, { method: 'DELETE' })).code).toBe(200);
		expect((await call(owner.token, '/api/pgp/list')).data).toEqual([]);
		expect((await call(owner.token, `/api/pgp/delete?keyId=${saved.data.keyId}`, { method: 'DELETE' })).code).toBe(404);
	});

	it('stores the same columns whether the schema came from dbInit or the migration', async () => {
		const { results } = await env.db.prepare("SELECT name FROM pragma_table_info('pgp_key') ORDER BY cid").all();
		expect(results.map((row) => row.name)).toEqual([
			'key_id', 'user_id', 'kind', 'fingerprint', 'emails', 'public_key', 'private_key', 'created_at',
		]);
	});

	it('does not let responses be cached', async () => {
		const owner = await sessionFor(await createAccount());
		const response = await api('/api/pgp/own', { token: owner.token });
		expect(response.headers.get('Cache-Control')).toBe('private, no-store');
	});
});
