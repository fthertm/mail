import app from '../hono/hono';
import pgpKeyService from '../service/pgp-key-service';
import result from '../model/result';
import userContext from '../security/user-context';
import { readLimitedJson } from '../const/mail-limits';
import { PGP_LIMITS } from '../const/pgp-limits';

// Every route is user-scoped and needs no role permission: the key store is
// personal, like the account preferences. `/pgp` is neither a public route nor
// an admin prefix in security.js, so the session check alone guards it.

/** Metadata of all stored keys (no armored material). */
app.get('/pgp/list', async (c) => {
	return c.json(result.ok(await pgpKeyService.list(c, userContext.getUserId(c))));
});

/** The caller's own key pairs, with the passphrase-protected private keys. */
app.get('/pgp/own', async (c) => {
	return c.json(result.ok(await pgpKeyService.listOwn(c, userContext.getUserId(c))));
});

/** Public keys for the given recipient addresses. */
app.post('/pgp/lookup', async (c) => {
	const body = await readLimitedJson(c, PGP_LIMITS.MAX_LOOKUP_REQUEST_BYTES);
	return c.json(result.ok(await pgpKeyService.lookup(c, userContext.getUserId(c), body?.emails)));
});

app.get('/pgp/export', async (c) => {
	return c.json(result.ok(await pgpKeyService.exportPublic(c, userContext.getUserId(c), c.req.query('keyId'))));
});

app.post('/pgp/add', async (c) => {
	const body = await readLimitedJson(c, PGP_LIMITS.MAX_REQUEST_BYTES);
	return c.json(result.ok(await pgpKeyService.add(c, userContext.getUserId(c), body)));
});

app.delete('/pgp/delete', async (c) => {
	await pgpKeyService.remove(c, userContext.getUserId(c), c.req.query('keyId'));
	return c.json(result.ok());
});
