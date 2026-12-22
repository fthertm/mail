// @vitest-environment node
// Runs in Node for the same reason as pgp-utils.spec.js: OpenPGP.js is loaded for real.
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { usePgpStore } from '@/store/pgp.js'
import { PGP_ERROR, PGP_MAX_PUBLIC_KEY_CHARS, PgpError, SIGNATURE_STATUS, encryptBytes, encryptText, generateOwnKey, importPublicKey, loadOpenPgp, readStoredKey, signText } from '@/utils/pgp.js'
import { resetUserScopedCaches } from '@/utils/user-scoped-cache.js'

// An in-memory stand-in for the Worker's /pgp routes, with the same contract:
// own rows carry the private key, lookups match on the recorded addresses, the
// role of a fingerprint never changes and the own-key limit answers 409.
const server = vi.hoisted(() => ({
  rows: [],
  nextId: 1,
  failAdd: false,
  // Runs while a lookup is in flight (to lock the keys at an awkward moment).
  onLookup: null,
  // Runs while a key is on its way to the server (to sign out at an awkward moment).
  onAdd: null,
  calls: { list: 0, own: 0, lookup: [], add: 0, delete: 0 },
}))

vi.mock('@/request/pgp.js', () => {
  const meta = (row) => ({
    keyId: row.keyId,
    kind: row.kind,
    fingerprint: row.fingerprint,
    emails: row.emails,
    hasPrivate: row.kind === 'own',
    createTime: row.createTime,
  })
  return {
    listPgpKeys: async () => {
      server.calls.list += 1
      return server.rows.map(meta)
    },
    listOwnPgpKeys: async () => {
      server.calls.own += 1
      return server.rows.filter((row) => row.kind === 'own').map((row) => ({ ...meta(row), publicKey: row.publicKey, privateKey: row.privateKey }))
    },
    lookupPgpKeys: async (emails) => {
      server.calls.lookup.push(emails)
      server.onLookup?.()
      return server.rows.filter((row) => row.emails.some((email) => emails.includes(email))).map((row) => ({ ...meta(row), publicKey: row.publicKey }))
    },
    exportPgpKey: async (keyId) => {
      const row = server.rows.find((candidate) => candidate.keyId === keyId)
      if (!row) throw { code: 404, message: 'Key not found' }
      return { ...meta(row), publicKey: row.publicKey }
    },
    addPgpKey: async (payload) => {
      server.calls.add += 1
      await server.onAdd?.()
      if (server.failAdd) throw { code: 500, message: 'boom' }
      const existing = server.rows.find((row) => row.fingerprint === payload.fingerprint)
      if (existing && existing.kind !== payload.kind) throw { code: 409, message: 'role' }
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
      server.calls.delete += 1
      const index = server.rows.findIndex((row) => row.keyId === keyId)
      if (index === -1) throw { code: 404, message: 'Key not found' }
      server.rows.splice(index, 1)
    },
  }
})

const PASS = 'correct horse battery'
let openpgp
let store
// A correspondent with a key of their own, made once.
let carol

beforeEach(async () => {
  setActivePinia(createPinia())
  store = usePgpStore()
  Object.assign(server, { rows: [], nextId: 1, failAdd: false, onLookup: null, onAdd: null, calls: { list: 0, own: 0, lookup: [], add: 0, delete: 0 } })
  openpgp ??= await loadOpenPgp()
  carol ??= await generateOwnKey({ name: 'Carol', email: 'carol@example.net', passphrase: PASS })
})

afterEach(() => {
  vi.useRealTimers()
  store.reset()
})

async function expectCode(promise, code) {
  const error = await promise.then(() => null, (caught) => caught)
  expect(error, `expected a PgpError with code ${code}`).toBeInstanceOf(PgpError)
  expect(error.code).toBe(code)
  return error
}

async function createAlice() {
  await store.createKey({ name: 'Alice', email: 'alice@example.com', passphrase: PASS })
  return store.ownKeys[0]
}

describe('own keys', () => {
  it('creates a key, backs it up on the server and leaves it unlocked', async () => {
    const created = await store.createKey({ name: 'Alice', email: 'alice@example.com', passphrase: PASS })

    expect(created.info.emails).toEqual(['alice@example.com'])
    expect(created.revocationCertificate).toContain('BEGIN PGP PUBLIC KEY BLOCK')
    expect(server.rows).toHaveLength(1)
    expect(server.rows[0]).toMatchObject({ kind: 'own', emails: ['alice@example.com'] })
    // The server only ever sees the protected key.
    const stored = await openpgp.readPrivateKey({ armoredKey: server.rows[0].privateKey })
    expect(stored.isDecrypted()).toBe(false)

    expect(store.ownKeys).toHaveLength(1)
    expect(store.isUnlocked(store.ownKeys[0].fingerprint)).toBe(true)
  })

  it('does not keep a key the server refused to back up', async () => {
    server.failAdd = true
    await expectCode(store.createKey({ email: 'alice@example.com', passphrase: PASS }), PGP_ERROR.SERVER_FAILED)
    expect(store.unlocked).toEqual([])
    expect(store.ownKeys).toEqual([])
  })

  it('maps the Worker\'s conflict answer to its own message', async () => {
    await createAlice()
    const duplicate = store.ownKeys[0]
    server.rows[0].kind = 'contact' // the same fingerprint is already stored in another role
    server.rows[0].privateKey = ''
    await expectCode(store.changePassphrase(duplicate.fingerprint, PASS, 'another long passphrase'), PGP_ERROR.SERVER_CONFLICT)
  })

  it('locks and unlocks', async () => {
    const { fingerprint } = await createAlice()
    store.lock()
    expect(store.unlocked).toEqual([])

    await expectCode(store.unlock(fingerprint, 'wrong passphrase'), PGP_ERROR.PASSPHRASE_WRONG)
    expect(store.isUnlocked(fingerprint)).toBe(false)

    await store.unlock(fingerprint, PASS)
    expect(store.isUnlocked(fingerprint)).toBe(true)
    await expectCode(store.unlock('0'.repeat(40), PASS), PGP_ERROR.NO_OWN_KEY)
  })

  it('refuses a private key the server swapped for another one', async () => {
    const { fingerprint } = await createAlice()
    const other = await generateOwnKey({ email: 'mallory@example.com', passphrase: PASS })
    server.rows[0].privateKey = other.payload.privateKey
    // Listed again, the row is recognised as not being the key it claims and is kept apart.
    await store.load(true)
    expect(store.ownKeys).toEqual([])
    expect(store.ownRejected).toHaveLength(1)
    expect(store.ownRejected[0]).toMatchObject({ problem: 'mismatch', fingerprint: other.payload.fingerprint })
    expect(store.ownRejected[0].privateKey).toBeUndefined()
    store.lock()
    await expectCode(store.unlock(fingerprint, PASS), PGP_ERROR.NO_OWN_KEY)
    expect(store.unlocked).toEqual([])
  })

  it('also checks the key it unlocks, in case a row got past the listing', async () => {
    const { fingerprint } = await createAlice()
    const other = await generateOwnKey({ email: 'mallory@example.com', passphrase: PASS })
    store.ownKeys[0].privateKey = other.payload.privateKey
    store.lock()
    await expectCode(store.unlock(fingerprint, PASS), PGP_ERROR.KEY_UNLOCK_FAILED)
    expect(store.unlocked).toEqual([])
  })

  it('imports an existing key and re-protects it', async () => {
    const raw = await openpgp.generateKey({ userIDs: [{ email: 'old@example.com' }], type: 'ecc', curve: 'curve25519Legacy', passphrase: 'weak', format: 'object' })
    const info = await store.importKey({ armoredKey: raw.privateKey.armor(), currentPassphrase: 'weak', passphrase: PASS })
    expect(info.emails).toEqual(['old@example.com'])
    expect(store.ownKeys).toHaveLength(1)
    store.lock()
    await expectCode(store.unlock(store.ownKeys[0].fingerprint, 'weak'), PGP_ERROR.PASSPHRASE_WRONG)
    await store.unlock(store.ownKeys[0].fingerprint, PASS)
  })

  it('changes the passphrase on the server and keeps the key unlocked', async () => {
    const { fingerprint, privateKey: before } = await createAlice()
    await store.changePassphrase(fingerprint, PASS, 'a brand new passphrase')
    expect(server.rows[0].privateKey).not.toBe(before)
    expect(store.isUnlocked(fingerprint)).toBe(true)

    store.lock()
    await expectCode(store.unlock(fingerprint, PASS), PGP_ERROR.PASSPHRASE_WRONG)
    await store.unlock(fingerprint, 'a brand new passphrase')
  })

  it('removes a key and forgets it was unlocked', async () => {
    const { keyId, fingerprint } = await createAlice()
    await store.removeKey(keyId)
    expect(server.rows).toEqual([])
    expect(store.ownKeys).toEqual([])
    expect(store.isUnlocked(fingerprint)).toBe(false)
  })

  it('finds own keys by address, newest first', async () => {
    await createAlice()
    await store.createKey({ email: 'alice@example.com', passphrase: PASS })
    const found = store.ownKeysFor('Alice@Example.com')
    expect(found).toHaveLength(2)
    expect(found[0].keyId).toBeGreaterThan(found[1].keyId)
    expect(store.ownKeysFor('nobody@example.com')).toEqual([])
  })

  it('drops an unlocked key that another device deleted', async () => {
    const { fingerprint } = await createAlice()
    server.rows.length = 0
    await store.load(true)
    expect(store.isUnlocked(fingerprint)).toBe(false)
  })
})

describe('the passphrase prompt', () => {
  it('asks once, resolves when a key is unlocked and rejects when cancelled', async () => {
    const { fingerprint } = await createAlice()
    store.lock()

    const asked = store.ensureUnlocked({ fingerprints: [fingerprint] })
    await vi.waitFor(() => expect(store.unlockRequest).toEqual({ fingerprints: [fingerprint] }))

    await expectCode(store.submitUnlock(fingerprint, 'wrong passphrase'), PGP_ERROR.PASSPHRASE_WRONG)
    expect(store.unlockRequest).not.toBeNull() // still open for another try

    await store.submitUnlock(fingerprint, PASS)
    expect(store.unlockRequest).toBeNull()
    expect((await asked).map((entry) => entry.fingerprint)).toEqual([fingerprint])

    store.lock()
    const cancelled = store.ensureUnlocked({ fingerprints: [fingerprint] })
    await vi.waitFor(() => expect(store.unlockRequest).not.toBeNull())
    store.cancelUnlock()
    await expectCode(cancelled, PGP_ERROR.CANCELLED)
    expect(store.unlockRequest).toBeNull()
  })

  it('does not ask when a candidate is already unlocked', async () => {
    const { fingerprint } = await createAlice()
    const ready = await store.ensureUnlocked({ fingerprints: [fingerprint] })
    expect(ready).toHaveLength(1)
    expect(store.unlockRequest).toBeNull()
  })

  it('has nothing to unlock without an own key', async () => {
    await expectCode(store.ensureUnlocked(), PGP_ERROR.NO_OWN_KEY)
    await expectCode(store.ensureUnlocked({ fingerprints: ['0'.repeat(40)] }), PGP_ERROR.NO_OWN_KEY)
  })

  it('lets a newer prompt supersede an older one', async () => {
    const { fingerprint } = await createAlice()
    store.lock()
    const first = store.ensureUnlocked({ fingerprints: [fingerprint] })
    await vi.waitFor(() => expect(store.unlockRequest).not.toBeNull())
    const second = store.ensureUnlocked({ fingerprints: [fingerprint] })
    await expectCode(first, PGP_ERROR.CANCELLED)
    await store.submitUnlock(fingerprint, PASS)
    await second
  })
})

describe('idle lock and logout', () => {
  it('locks everything after 15 idle minutes, and activity postpones it', async () => {
    const { fingerprint } = await createAlice()
    store.plaintext = { 1: { text: 'secret', signature: { status: 'none' } } }

    vi.useFakeTimers()
    store.touch()
    vi.advanceTimersByTime(14 * 60 * 1000)
    expect(store.isUnlocked(fingerprint)).toBe(true)
    store.touch()
    vi.advanceTimersByTime(14 * 60 * 1000)
    expect(store.isUnlocked(fingerprint)).toBe(true)
    vi.advanceTimersByTime(60 * 1000 + 1)
    expect(store.isUnlocked(fingerprint)).toBe(false)
    expect(store.plaintext).toEqual({})
  })

  it('is wiped by the shared logout hook', async () => {
    await createAlice()
    store.plaintext = { 1: { text: 'secret', signature: { status: 'none' } } }
    expect(store.unlocked).toHaveLength(1)

    resetUserScopedCaches()

    expect(store.ownKeys).toEqual([])
    expect(store.contacts).toEqual([])
    expect(store.unlocked).toEqual([])
    expect(store.plaintext).toEqual({})
    expect(store.loaded).toBe(false)
    // …and a later session starts from nothing.
    server.rows.length = 0
    await store.load()
    expect(store.ownKeys).toEqual([])
  })

  it('rejects a pending passphrase prompt on logout', async () => {
    const { fingerprint } = await createAlice()
    store.lock()
    const pending = store.ensureUnlocked({ fingerprints: [fingerprint] })
    await vi.waitFor(() => expect(store.unlockRequest).not.toBeNull())
    store.reset()
    await expectCode(pending, PGP_ERROR.CANCELLED)
  })

  // Review L3: working out a passphrase takes a moment, and the keys can be wiped
  // before it is done. What it produced must not come back afterwards.
  describe('a key that is still being unlocked when the keys are wiped', () => {
    /** A quiet look at whether the key is held: it needs no passphrase when it is. */
    const heldKey = (fingerprint) => store.ensureUnlocked({ fingerprints: [fingerprint], prompt: false })

    it('is not put back after logout', async () => {
      const { fingerprint } = await createAlice()
      store.lock()

      const unlocking = store.unlock(fingerprint, PASS)
      store.reset()

      await expectCode(unlocking, PGP_ERROR.KEY_LOCKED)
      expect(store.unlocked).toEqual([])
      // Nothing is left for whoever signs in next (the rows are listed again from the server).
      await expectCode(heldKey(fingerprint), PGP_ERROR.KEY_LOCKED)
      expect(store.unlocked).toEqual([])
    })

    it('is not put back after the user locked everything meanwhile', async () => {
      const { fingerprint } = await createAlice()
      store.lock()

      const unlocking = store.unlock(fingerprint, PASS)
      store.lock()

      await expectCode(unlocking, PGP_ERROR.KEY_LOCKED)
      expect(store.isUnlocked(fingerprint)).toBe(false)
      await expectCode(heldKey(fingerprint), PGP_ERROR.KEY_LOCKED)
    })

    it('is a key that was unlocked as usual when nothing was wiped', async () => {
      const { fingerprint } = await createAlice()
      store.lock()
      await store.unlock(fingerprint, PASS)
      expect(store.isUnlocked(fingerprint)).toBe(true)
      expect((await heldKey(fingerprint)).map((held) => held.fingerprint)).toEqual([fingerprint])
    })

    // The same holds for a key that was made, imported or re-protected: it is
    // unlocked when the Worker has stored it, and logout can come in between.
    it('is not handed to the next session when it was being created', async () => {
      server.onAdd = async () => store.reset()
      await expectCode(store.createKey({ name: 'Alice', email: 'alice@example.com', passphrase: PASS }), PGP_ERROR.CANCELLED)
      server.onAdd = null

      expect(store.unlocked).toEqual([])
      await expectCode(store.ensureUnlocked({ prompt: false }), PGP_ERROR.KEY_LOCKED)
    })

    it('is not handed to the next session when it was being imported', async () => {
      const raw = await openpgp.generateKey({ userIDs: [{ email: 'old@example.com' }], type: 'ecc', curve: 'curve25519Legacy', passphrase: 'weak', format: 'object' })
      server.onAdd = async () => store.reset()
      await expectCode(store.importKey({ armoredKey: raw.privateKey.armor(), currentPassphrase: 'weak', passphrase: PASS }), PGP_ERROR.CANCELLED)
      server.onAdd = null

      expect(store.unlocked).toEqual([])
      await expectCode(store.ensureUnlocked({ prompt: false }), PGP_ERROR.KEY_LOCKED)
    })

    it('is not handed to the next session when its passphrase was being changed', async () => {
      const { fingerprint } = await createAlice()
      server.onAdd = async () => store.reset()
      await expectCode(store.changePassphrase(fingerprint, PASS, 'a brand new passphrase'), PGP_ERROR.CANCELLED)
      server.onAdd = null

      expect(store.unlocked).toEqual([])
      await expectCode(heldKey(fingerprint), PGP_ERROR.KEY_LOCKED)
    })
  })
})

describe('contacts and recipients', () => {
  it('adds a contact and finds it by address', async () => {
    const info = await store.addContact(carol.payload.publicKey)
    expect(info.fingerprint).toBe(carol.payload.fingerprint)
    expect(store.contacts).toHaveLength(1)
    // Nothing is known about the key until it has been read.
    expect(store.contacts[0]).toMatchObject({ kind: 'contact', status: 'unchecked', fingerprint: '', emails: [] })
    await store.checkContacts()
    expect(store.contacts[0]).toMatchObject({
      kind: 'contact',
      status: 'ok',
      fingerprint: carol.payload.fingerprint,
      emails: ['carol@example.net'],
      notCarried: [],
    })

    const found = await store.lookupKeys(['Carol@Example.net', 'nobody@example.net', 'not-an-address'])
    expect(Object.keys(found).sort()).toEqual(['carol@example.net', 'nobody@example.net'])
    expect(found['carol@example.net']).toHaveLength(1)
    expect(found['nobody@example.net']).toEqual([])
  })

  it('never uploads a private key as a contact', async () => {
    await expectCode(store.addContact(carol.payload.privateKey), PGP_ERROR.KEY_NOT_PUBLIC)
    expect(server.calls.add).toBe(0)
  })

  // Review M6: the Worker takes at most PGP_MAX_PUBLIC_KEY_CHARS per key.
  describe('the size of a key', () => {
    /** A key for Carol's address with `count` more identities: a user ID and its certification each. */
    async function withIdentities(count) {
      const { privateKey } = await openpgp.generateKey({
        userIDs: [
          { name: 'Carol', email: 'carol@example.net' },
          ...Array.from({ length: count }, (_, index) => ({ name: `Alias ${index}`, email: `alias${index}@example.net` })),
        ],
        type: 'ecc',
        curve: 'curve25519Legacy',
        format: 'object',
      })
      return privateKey.toPublic().armor()
    }

    it('drops third-party certifications before it uploads, so a heavily signed key stays small', async () => {
      // What used to make keys large: Carol's key with 900 certifications from others.
      const signer = await generateOwnKey({ name: 'Dave', email: 'dave@example.net', passphrase: PASS })
      const signed = await (await openpgp.readKey({ armoredKey: carol.payload.publicKey })).signAllUsers([signer.unlocked])
      const certification = signed.users[0].otherCertifications[0]
      signed.users[0].otherCertifications = Array.from({ length: 900 }, () => certification)
      const heavy = signed.armor()
      expect(heavy.length).toBeGreaterThan(PGP_MAX_PUBLIC_KEY_CHARS)

      await store.addContact(heavy)
      expect(server.rows).toHaveLength(1)
      expect(server.rows[0].publicKey.length).toBeLessThan(5_000)
    })

    it('turns away a key that is large for another reason, before it is uploaded', async () => {
      const wide = await withIdentities(300)
      expect(wide.length).toBeGreaterThan(PGP_MAX_PUBLIC_KEY_CHARS)

      await expectCode(store.addContact(wide), PGP_ERROR.KEY_TOO_LARGE)
      expect(server.calls.add).toBe(0)
      expect(server.rows).toEqual([])
    })

    it('still takes a key with a great many identities while it fits', async () => {
      const wide = await withIdentities(150)
      expect(wide.length).toBeGreaterThan(40_000)
      expect(wide.length).toBeLessThan(PGP_MAX_PUBLIC_KEY_CHARS)

      await store.addContact(wide)
      expect(server.calls.add).toBe(1)
      expect(server.rows[0].publicKey.length).toBeLessThanOrEqual(PGP_MAX_PUBLIC_KEY_CHARS)
    })
  })

  // Review L1: a key can carry an address that a stored key carries too. The
  // import dialog asks the store before the key is added.
  describe('a key that carries the address of a stored key', () => {
    let bob

    /** Mallory's key: an address of his own and a second user ID for Bob. */
    async function malloryKey() {
      const { privateKey } = await openpgp.generateKey({
        userIDs: [
          { name: 'Mallory', email: 'mallory@evil.example' },
          { name: 'Bob', email: 'bob@example.com' },
        ],
        type: 'ecc',
        curve: 'curve25519Legacy',
        format: 'object',
      })
      return privateKey.toPublic().armor()
    }

    beforeEach(async () => {
      bob ??= await generateOwnKey({ name: 'Bob', email: 'bob@example.com', passphrase: PASS })
    })

    it('is reported, with the key that has the address, before it is added', async () => {
      await store.addContact(bob.payload.publicKey)
      const info = await importPublicKey(await malloryKey())

      expect(await store.sharedAddressesFor(info)).toEqual([
        { email: 'bob@example.com', keys: [{ fingerprint: bob.payload.fingerprint, kind: 'contact' }] },
      ])
      // Asking adds nothing.
      expect(store.contacts).toHaveLength(1)
      expect(server.calls.add).toBe(1)
    })

    it('is what makes an address answer with two keys once it is added', async () => {
      await store.addContact(bob.payload.publicKey)
      const info = await importPublicKey(await malloryKey())
      expect((await store.recipientStatus(['bob@example.com']))['bob@example.com'].candidates).toHaveLength(1)

      await store.addContact(info.publicKey)

      const status = await store.recipientStatus(['bob@example.com'])
      expect(status['bob@example.com'].candidates.map((key) => key.fingerprint).sort()).toEqual([bob.payload.fingerprint, info.fingerprint].sort())
    })

    it('is not reported when no address is shared', async () => {
      await store.addContact(bob.payload.publicKey)

      expect(await store.sharedAddressesFor(await importPublicKey(carol.payload.publicKey))).toEqual([])
    })

    it('is not reported for a key that is stored already', async () => {
      await store.addContact(bob.payload.publicKey)

      expect(await store.sharedAddressesFor(await importPublicKey(bob.payload.publicKey))).toEqual([])
    })

    it('counts the user\'s own key', async () => {
      const alice = await createAlice()
      const { privateKey } = await openpgp.generateKey({
        userIDs: [{ name: 'Mallory', email: 'mallory@evil.example' }, { name: 'Alice', email: 'alice@example.com' }],
        type: 'ecc',
        curve: 'curve25519Legacy',
        format: 'object',
      })

      expect(await store.sharedAddressesFor(await importPublicKey(privateKey.toPublic().armor()))).toEqual([
        { email: 'alice@example.com', keys: [{ fingerprint: alice.fingerprint, kind: 'own' }] },
      ])
    })

    it('stops being reported once the other key is removed', async () => {
      await store.addContact(bob.payload.publicKey)
      const info = await importPublicKey(await malloryKey())
      expect(await store.sharedAddressesFor(info)).toHaveLength(1)

      await store.removeKey(store.contacts[0].keyId)

      expect(await store.sharedAddressesFor(info)).toEqual([])
    })
  })

  it('removes a contact', async () => {
    await store.addContact(carol.payload.publicKey)
    await store.removeKey(store.contacts[0].keyId)
    expect(store.contacts).toEqual([])
    expect((await store.lookupKeys(['carol@example.net']))['carol@example.net']).toEqual([])
  })

  it('caches lookups and refreshes them after a change', async () => {
    await store.lookupKeys(['carol@example.net'])
    await store.lookupKeys(['carol@example.net'])
    expect(server.calls.lookup).toHaveLength(1)

    await store.addContact(carol.payload.publicKey)
    expect((await store.lookupKeys(['carol@example.net']))['carol@example.net']).toHaveLength(1)
    expect(server.calls.lookup).toHaveLength(2)
  })

  it('splits a long address list into requests the Worker accepts', async () => {
    const emails = Array.from({ length: 120 }, (_, index) => `user${index}@example.com`)
    await store.lookupKeys(emails)
    expect(server.calls.lookup.map((chunk) => chunk.length)).toEqual([50, 50, 20])
  })

  it('tells ready, missing and unusable recipients apart', async () => {
    await store.addContact(carol.payload.publicKey)
    const old = await openpgp.generateKey({
      userIDs: [{ email: 'old@example.com' }],
      type: 'ecc',
      curve: 'curve25519Legacy',
      format: 'object',
      date: new Date(Date.now() - 20 * 86_400_000),
      keyExpirationTime: 86_400,
    })
    await store.addContact(old.publicKey.armor())

    const status = await store.recipientStatus(['carol@example.net', 'nobody@example.net', 'old@example.com'])
    expect(status['carol@example.net']).toMatchObject({ state: 'ready' })
    expect(status['carol@example.net'].keys).toHaveLength(1)
    expect(status['nobody@example.net']).toEqual({ state: 'missing', keys: [] })
    expect(status['old@example.com']).toEqual({ state: 'unusable', keys: [], reason: PGP_ERROR.KEY_EXPIRED })
  })

  it('prefers a usable key when an address has an old and a new one', async () => {
    const old = await openpgp.generateKey({
      userIDs: [{ email: 'carol@example.net' }],
      type: 'ecc',
      curve: 'curve25519Legacy',
      format: 'object',
      date: new Date(Date.now() - 20 * 86_400_000),
      keyExpirationTime: 86_400,
    })
    await store.addContact(old.publicKey.armor())
    await store.addContact(carol.payload.publicKey)
    const status = await store.recipientStatus(['carol@example.net'])
    expect(status['carol@example.net'].state).toBe('ready')
    expect(status['carol@example.net'].keys).toHaveLength(1)
  })

  it('serves the public key for download', async () => {
    await store.addContact(carol.payload.publicKey)
    await store.checkContacts()
    const exported = await store.exportPublicKey(store.contacts[0])
    expect(exported).toContain('BEGIN PGP PUBLIC KEY BLOCK')
    await createAlice()
    expect(await store.exportPublicKey(store.ownKeys[0])).toBe(store.ownKeys[0].publicKey)
  })

  // Review L2: a revocation could not be imported, so the key it revoked stayed in use.
  describe('a key its owner has revoked', () => {
    /** Carol's public key with her revocation certificate applied: what she publishes when it is lost. */
    async function revokedCarol() {
      const key = await openpgp.readKey({ armoredKey: carol.payload.publicKey })
      return (await openpgp.revokeKey({ key, revocationCertificate: carol.revocationCertificate, format: 'armored' })).publicKey
    }

    it('is taken for a key that is stored: the row is replaced and says it is revoked', async () => {
      await store.addContact(carol.payload.publicKey)
      const info = await store.addContact(await revokedCarol())

      expect(info).toMatchObject({ revoked: true, fingerprint: carol.payload.fingerprint })
      // The same key, so the same row, now holding the revocation.
      expect(server.rows).toHaveLength(1)
      expect((await readStoredKey(server.rows[0].publicKey)).revoked).toBe(true)

      await store.checkContacts()
      expect(store.contacts).toHaveLength(1)
      expect(store.contacts[0]).toMatchObject({ status: 'ok', fingerprint: carol.payload.fingerprint, revoked: true, expired: false })
    })

    it('is never encrypted to again', async () => {
      await store.addContact(carol.payload.publicKey)
      expect((await store.recipientStatus(['carol@example.net']))['carol@example.net'].state).toBe('ready')

      await store.addContact(await revokedCarol())
      expect((await store.recipientStatus(['carol@example.net']))['carol@example.net']).toEqual({
        state: 'unusable',
        keys: [],
        reason: PGP_ERROR.KEY_REVOKED,
      })
    })

    it('is shown to the dialog as a revocation, and uploads nothing until it is added', async () => {
      await store.addContact(carol.payload.publicKey)
      const adds = server.calls.add
      const reviewed = await store.reviewContact(await revokedCarol())
      expect(reviewed.revoked).toBe(true)
      expect(server.calls.add).toBe(adds)
    })

    it('is refused when no such key is stored, and nothing is uploaded', async () => {
      const revoked = await revokedCarol()
      await expectCode(store.reviewContact(revoked), PGP_ERROR.KEY_REVOKED)
      await expectCode(store.addContact(revoked), PGP_ERROR.KEY_REVOKED)
      expect(server.calls.add).toBe(0)
      expect(server.rows).toEqual([])
    })

    it('is not the revocation of another key that has the same address', async () => {
      // Carol's key is stored. A revoked key for her address that is not hers must not
      // pass for her revocation (and does not touch hers).
      await store.addContact(carol.payload.publicKey)
      const other = await generateOwnKey({ email: 'carol@example.net', passphrase: PASS })
      const key = await openpgp.readKey({ armoredKey: other.payload.publicKey })
      const { publicKey } = await openpgp.revokeKey({ key, revocationCertificate: other.revocationCertificate, format: 'armored' })

      const adds = server.calls.add
      await expectCode(store.addContact(publicKey), PGP_ERROR.KEY_REVOKED)
      expect(server.calls.add).toBe(adds)
      expect((await store.recipientStatus(['carol@example.net']))['carol@example.net'].state).toBe('ready')
    })

    it('leaves the other keys of the address in use, and only they are offered', async () => {
      const successor = await generateOwnKey({ email: 'carol@example.net', passphrase: PASS })
      await store.addContact(carol.payload.publicKey)
      await store.addContact(successor.payload.publicKey)
      await store.addContact(await revokedCarol())

      const status = (await store.recipientStatus(['carol@example.net']))['carol@example.net']
      expect(status.state).toBe('ready')
      expect(status.candidates.map((candidate) => candidate.fingerprint)).toEqual([successor.payload.fingerprint])
    })
  })

  // Review L2: a key that has expired still checks signatures dated inside its validity.
  it('lists an expired contact as expired', async () => {
    const old = await openpgp.generateKey({
      userIDs: [{ email: 'old@example.com' }],
      type: 'ecc',
      curve: 'curve25519Legacy',
      format: 'object',
      date: new Date('2020-01-01'),
      keyExpirationTime: 365 * 86_400,
    })
    await store.addContact(old.publicKey.armor())
    await store.checkContacts()
    expect(store.contacts[0]).toMatchObject({ status: 'ok', expired: true, revoked: false })
  })
})

describe('reading messages', () => {
  async function aliceAndCarol() {
    const alice = await createAlice()
    await store.addContact(carol.payload.publicKey)
    return alice
  }

  it('decrypts a message to an own key and verifies the sender from the directory', async () => {
    const alice = await aliceAndCarol()
    const armored = await encryptText({
      text: 'Merhaba Alice',
      publicKeys: [alice.publicKey],
      signingKey: carol.unlocked,
    })

    const view = await store.decryptInline({ emailId: 7, armored, senderEmail: 'Carol@example.net' })
    expect(view.text).toBe('Merhaba Alice')
    expect(view.signature).toMatchObject({ status: SIGNATURE_STATUS.VALID, fingerprint: carol.payload.fingerprint })
    expect(store.plaintext[7]).toEqual(view)

    // Locking takes the plaintext back out of view.
    store.lock()
    expect(store.plaintext).toEqual({})
  })

  it('asks for the passphrase when the addressed key is locked', async () => {
    const alice = await aliceAndCarol()
    const armored = await encryptText({ text: 'locked mail', publicKeys: [alice.publicKey] })
    store.lock()

    const reading = store.decryptInline({ emailId: 1, armored, senderEmail: 'carol@example.net' })
    await vi.waitFor(() => expect(store.unlockRequest).toEqual({ fingerprints: [alice.fingerprint] }))
    await store.submitUnlock(alice.fingerprint, PASS)

    const view = await reading
    expect(view.text).toBe('locked mail')
    // Unsigned, so nothing to verify.
    expect(view.signature).toEqual({ status: SIGNATURE_STATUS.NONE })
  })

  it('reports a sender whose key is not in the directory as "unknown"', async () => {
    const alice = await createAlice()
    const armored = await encryptText({ text: 'who?', publicKeys: [alice.publicKey], signingKey: carol.unlocked })
    const view = await store.decryptInline({ emailId: 1, armored, senderEmail: 'carol@example.net' })
    expect(view.signature.status).toBe(SIGNATURE_STATUS.UNKNOWN)
  })

  it('does not trust a key that is only claimed by the message', async () => {
    // The directory holds a *different* key for the sender's address.
    const alice = await createAlice()
    const impostor = await generateOwnKey({ email: 'carol@example.net', passphrase: PASS })
    await store.addContact(impostor.payload.publicKey)
    const armored = await encryptText({ text: 'x', publicKeys: [alice.publicKey], signingKey: carol.unlocked })
    const view = await store.decryptInline({ emailId: 1, armored, senderEmail: 'carol@example.net' })
    expect(view.signature.status).toBe(SIGNATURE_STATUS.UNKNOWN)
  })

  it('says when the mail is not for any of the reader\'s keys, or there is no key', async () => {
    const stranger = await generateOwnKey({ email: 'stranger@example.com', passphrase: PASS })
    const armored = await encryptText({ text: 'x', publicKeys: [stranger.payload.publicKey] })

    await expectCode(store.decryptInline({ emailId: 1, armored, senderEmail: 'a@example.com' }), PGP_ERROR.NO_OWN_KEY)
    await createAlice()
    await expectCode(store.decryptInline({ emailId: 1, armored, senderEmail: 'a@example.com' }), PGP_ERROR.NOT_FOR_YOU)
    expect(store.plaintext).toEqual({})
  })

  it('verifies a clear-signed mail without unlocking anything', async () => {
    await aliceAndCarol()
    store.lock()
    const armored = await signText({ text: 'signed only', signingKey: carol.unlocked })

    const verified = await store.verifySigned({ armored, senderEmail: 'carol@example.net' })
    expect(verified.text).toBe('signed only')
    expect(verified.signature.status).toBe(SIGNATURE_STATUS.VALID)
    expect(store.unlockRequest).toBeNull()

    const tampered = await store.verifySigned({ armored: armored.replace('signed only', 'signed ONLY'), senderEmail: 'carol@example.net' })
    expect(tampered.signature.status).toBe(SIGNATURE_STATUS.INVALID)
  })

  it('decrypts the encrypted part of a PGP/MIME mail', async () => {
    const alice = await aliceAndCarol()
    const mime = [
      'Content-Type: multipart/mixed; boundary="b"',
      '',
      '--b',
      'Content-Type: text/plain; charset=utf-8',
      '',
      'mime body',
      '--b',
      'Content-Type: text/plain; name="note.txt"',
      'Content-Disposition: attachment; filename="note.txt"',
      '',
      'inside',
      '--b--',
      '',
    ].join('\r\n')
    const armored = await encryptText({ text: mime, publicKeys: [alice.publicKey], signingKey: carol.unlocked })

    const view = await store.decryptMime({ emailId: 3, armored, senderEmail: 'carol@example.net' })
    expect(view.text).toContain('mime body')
    expect(view.signature.status).toBe(SIGNATURE_STATUS.VALID)
    expect(store.plaintext[3].text).toContain('mime body')
    // The attachment inside the encryption comes along, as bytes.
    expect(view.attachments).toHaveLength(1)
    expect(view.attachments[0]).toMatchObject({ filename: 'note.txt' })
    expect(new TextDecoder().decode(view.attachments[0].content)).toContain('inside')
  })

  it('decrypts quietly, without a prompt, only when a key is already unlocked', async () => {
    const alice = await aliceAndCarol()
    const armored = await encryptText({ text: 'quiet', publicKeys: [alice.publicKey] })

    // Unlocked (createKey left it so): no dialog needed.
    expect((await store.decryptInline({ emailId: 1, armored, senderEmail: 'carol@example.net', prompt: false })).text).toBe('quiet')

    // Locked: it refuses instead of opening the passphrase dialog.
    store.lock()
    await expectCode(store.decryptInline({ emailId: 2, armored, senderEmail: 'carol@example.net', prompt: false }), PGP_ERROR.KEY_LOCKED)
    expect(store.unlockRequest).toBeNull()
    expect(store.plaintext).toEqual({})
  })

  it('leaves no plaintext in view when the keys are locked while a mail is being decrypted', async () => {
    const alice = await aliceAndCarol()
    const armored = await encryptText({ text: 'in flight', publicKeys: [alice.publicKey] })

    // The sender lookup runs after the key was unlocked and before the text is
    // decrypted: lock right there, like the idle timer or a click on "Lock" could.
    server.onLookup = () => store.lock()
    const reading = store.decryptInline({ emailId: 5, armored, senderEmail: 'carol@example.net' })

    const error = await reading.then(() => null, (caught) => caught)
    expect(error).toBeInstanceOf(PgpError)
    expect(store.plaintext).toEqual({})
    expect(store.unlocked).toEqual([])
  })

  it('takes one decrypted message out of view and leaves the others', async () => {
    const alice = await aliceAndCarol()
    for (const emailId of [1, 2]) {
      const armored = await encryptText({ text: `mail ${emailId}`, publicKeys: [alice.publicKey] })
      await store.decryptInline({ emailId, armored, senderEmail: 'carol@example.net' })
    }

    store.forget(1)
    expect(Object.keys(store.plaintext)).toEqual(['2'])
    // The key is still unlocked: forgetting a view is not locking.
    expect(store.unlocked).toEqual([alice.fingerprint])
  })

  it('decrypts an encrypted attachment and verifies its signature', async () => {
    const alice = await aliceAndCarol()
    const data = new Uint8Array([0, 1, 2, 250, 251, 252])
    const encrypted = await encryptBytes({ data, filename: 'blob.bin', publicKeys: [alice.publicKey], signingKey: carol.unlocked })

    const file = await store.decryptAttachment({ bytes: encrypted, senderEmail: 'carol@example.net' })
    expect([...file.data]).toEqual([...data])
    expect(file.filename).toBe('blob.bin')
    expect(file.signature.status).toBe(SIGNATURE_STATUS.VALID)
    // A download is not kept in the store.
    expect(store.plaintext).toEqual({})
  })

  // Review M5: what a small mail may expand to depends on what is being opened.
  describe('decompression limits', () => {
    const MIB = 1024 * 1024
    async function compressedTo(alice, { size, text = false, armor = true }) {
      const encryptionKeys = await openpgp.readKey({ armoredKey: alice.publicKey })
      const message = await openpgp.createMessage(text ? { text: 'A'.repeat(size) } : { binary: new Uint8Array(size).fill(65) })
      return openpgp.encrypt({
        message,
        encryptionKeys,
        format: armor ? 'armored' : 'binary',
        config: { preferredCompressionAlgorithm: openpgp.enums.compression.zlib },
      })
    }

    it('refuses a mail body that expands to far more than a body, and keeps nothing', async () => {
      const alice = await aliceAndCarol()
      const armored = await compressedTo(alice, { size: 12 * MIB, text: true })
      expect(armored.length).toBeLessThan(100_000)

      await expectCode(store.decryptInline({ emailId: 1, armored, senderEmail: 'carol@example.net' }), PGP_ERROR.MESSAGE_TOO_LARGE)
      expect(store.plaintext).toEqual({})
    }, 30_000)

    it('opens an attachment of a size a mail body could not have', async () => {
      // The same 12 MiB that is too much for a body is an ordinary attachment.
      const alice = await aliceAndCarol()
      const encrypted = await compressedTo(alice, { size: 12 * MIB, armor: false })

      const file = await store.decryptAttachment({ bytes: encrypted, senderEmail: 'carol@example.net' })
      expect(file.data.length).toBe(12 * MIB)
    }, 30_000)

    it('refuses an attachment that expands past the file limit', async () => {
      const alice = await aliceAndCarol()
      const encrypted = await compressedTo(alice, { size: 80 * MIB, armor: false })
      expect(encrypted.length).toBeLessThan(200_000)

      await expectCode(store.decryptAttachment({ bytes: encrypted, senderEmail: 'carol@example.net' }), PGP_ERROR.MESSAGE_TOO_LARGE)
    }, 60_000)
  })

  it('remembers the verified text of a clear-signed mail, and keeps it when locking', async () => {
    await aliceAndCarol()
    const armored = await signText({ text: 'signed only', signingKey: carol.unlocked })

    await store.verifySigned({ emailId: 9, armored, senderEmail: 'carol@example.net' })
    expect(store.signed[9]).toMatchObject({ text: 'signed only', signature: { status: SIGNATURE_STATUS.VALID } })

    // It is the mail's own body, not a secret: locking does not take it away. Logging out does.
    store.lock()
    expect(store.signed[9]).toBeTruthy()
    store.reset()
    expect(store.signed).toEqual({})
  })
})
