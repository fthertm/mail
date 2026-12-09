import http from '@/axios/index.js'

// The PGP key store. Every route is user-scoped on the Worker; the armored keys
// in these payloads are opaque to it (see mail-worker/src/service/pgp-key-service.js).
//
// `noMsg` keeps the shared axios layer from toasting the Worker's English error
// text: the PGP store maps failures to its own translated messages.
const quiet = { noMsg: true }

/** Metadata of every stored key (no armored material). */
export const listPgpKeys = () => http.get('/pgp/list', quiet)

/** Own key pairs, including each passphrase-protected private key. */
export const listOwnPgpKeys = () => http.get('/pgp/own', quiet)

/** Public keys (own and contacts) that carry any of the given addresses. */
export const lookupPgpKeys = (emails) => http.post('/pgp/lookup', { emails }, quiet)

export const exportPgpKey = (keyId) => http.get('/pgp/export', { params: { keyId }, ...quiet })

export const addPgpKey = (payload) => http.post('/pgp/add', payload, quiet)

export const deletePgpKey = (keyId) => http.delete('/pgp/delete', { params: { keyId }, ...quiet })
