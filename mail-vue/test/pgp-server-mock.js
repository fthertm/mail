// An in-memory stand-in for the Worker's /pgp routes, for the PGP specs that need
// the store. Like the real service it matches lookups on the stored `emails`
// column and hands back the stored columns as they are: it never parses a key,
// so a spec can put anything in a row, the way someone with write access to the
// database could.
//
//   vi.mock('@/request/pgp.js', async () => (await import('./pgp-server-mock.js')).api)
export const server = { rows: [], nextId: 1, lookups: [] }

const meta = (row) => ({
  keyId: row.keyId,
  kind: row.kind,
  fingerprint: row.fingerprint,
  emails: row.emails,
  hasPrivate: row.kind === 'own',
  createTime: row.createTime,
})

/** Forget every stored row. */
export const resetServer = () => Object.assign(server, { rows: [], nextId: 1, lookups: [] })

/** A row as the database would hold it, for a spec that writes to the table directly. */
export function rowFor(info, { keyId = server.nextId++, kind = 'contact', emails = info.emails, publicKey = info.publicKey } = {}) {
  return { keyId, kind, fingerprint: info.fingerprint, emails, publicKey, privateKey: '', createTime: '2026-02-01 00:00:00' }
}

export const api = {
  listPgpKeys: async () => server.rows.map(meta),
  listOwnPgpKeys: async () =>
    server.rows.filter((row) => row.kind === 'own').map((row) => ({ ...meta(row), publicKey: row.publicKey, privateKey: row.privateKey })),
  // `server.lookups` keeps what was asked, one entry per request; a row marked
  // `hidden` is listed but never comes back from a lookup.
  lookupPgpKeys: async (emails) => {
    server.lookups.push(emails)
    return server.rows
      .filter((row) => !row.hidden && row.emails.some((email) => emails.includes(email)))
      .map((row) => ({ ...meta(row), publicKey: row.publicKey }))
  },
  exportPgpKey: async (keyId) => {
    const row = server.rows.find((candidate) => candidate.keyId === keyId)
    if (!row) throw { code: 404, message: 'Key not found' }
    return { ...meta(row), publicKey: row.publicKey }
  },
  addPgpKey: async (payload) => {
    const existing = server.rows.find((row) => row.fingerprint === payload.fingerprint)
    if (existing) {
      Object.assign(existing, { emails: payload.emails, publicKey: payload.publicKey, privateKey: payload.privateKey || '' })
      return meta(existing)
    }
    const row = {
      keyId: server.nextId++,
      kind: payload.kind,
      fingerprint: payload.fingerprint,
      emails: payload.emails,
      publicKey: payload.publicKey,
      privateKey: payload.privateKey || '',
      createTime: `2026-01-01 00:00:${String(server.nextId).padStart(2, '0')}`,
    }
    server.rows.push(row)
    return meta(row)
  },
  deletePgpKey: async (keyId) => {
    const index = server.rows.findIndex((row) => row.keyId === keyId)
    if (index === -1) throw { code: 404, message: 'Key not found' }
    server.rows.splice(index, 1)
  },
}
