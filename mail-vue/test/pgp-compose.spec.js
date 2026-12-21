// @vitest-environment node
// Runs in Node for the same reason as pgp-utils.spec.js: OpenPGP.js is loaded for real.
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { usePgpStore } from '@/store/pgp.js'
import { PGP_ERROR, PgpError, SIGNATURE_STATUS, decryptMessage, generateOwnKey, loadOpenPgp, verifyCleartext } from '@/utils/pgp.js'
import {
  PGP_MAX_BODY_BYTES,
  allRecipientAddresses,
  base64ToBytes,
  bytesToBase64,
  pgpInputDigest,
  preparePgpMessage,
  recipientMultiKeys,
  recipientProblems,
} from '@/utils/pgp-compose.js'

// A small in-memory stand-in for the Worker's /pgp routes (the full contract is
// exercised in pgp-store.spec.js; here the directory only has to hold keys).
const server = vi.hoisted(() => ({ rows: [], nextId: 1, lookups: [] }))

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
    listPgpKeys: async () => server.rows.map(meta),
    listOwnPgpKeys: async () => server.rows.filter((row) => row.kind === 'own').map((row) => ({ ...meta(row), publicKey: row.publicKey, privateKey: row.privateKey })),
    lookupPgpKeys: async (emails) => {
      server.lookups.push(emails)
      return server.rows.filter((row) => row.emails.some((email) => emails.includes(email))).map((row) => ({ ...meta(row), publicKey: row.publicKey }))
    },
    exportPgpKey: async (keyId) => ({ ...meta(server.rows.find((row) => row.keyId === keyId)), publicKey: server.rows.find((row) => row.keyId === keyId).publicKey }),
    addPgpKey: async (payload) => {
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
      server.rows.splice(server.rows.findIndex((row) => row.keyId === keyId), 1)
    },
  }
})

const PASS = 'correct horse battery'
let openpgp
let store
let alice // the sender, made through the store (leaves the key unlocked)
let carol // correspondents with a key of their own, made once
let dave

beforeEach(async () => {
  setActivePinia(createPinia())
  store = usePgpStore()
  Object.assign(server, { rows: [], nextId: 1, lookups: [] })
  openpgp ??= await loadOpenPgp()
  carol ??= await generateOwnKey({ name: 'Carol', email: 'carol@example.net', passphrase: PASS })
  dave ??= await generateOwnKey({ name: 'Dave', email: 'dave@example.net', passphrase: PASS })
  await store.createKey({ name: 'Alice', email: 'alice@example.com', passphrase: PASS })
  alice = store.ownKeys[0]
})

afterEach(() => {
  store.reset()
})

async function expectCode(promise, code) {
  const error = await promise.then(() => null, (caught) => caught)
  expect(error, `expected a PgpError with code ${code}`).toBeInstanceOf(PgpError)
  expect(error.code).toBe(code)
  return error
}

/** The unlocked key object of one of the user's own keys (the store keeps it out of state). */
async function aliceKey(row = alice) {
  const [{ key }] = await store.ensureUnlocked({ fingerprints: [row.fingerprint] })
  return key
}

const compose = (overrides = {}) =>
  preparePgpMessage({
    encrypt: true,
    sign: false,
    fromEmail: 'alice@example.com',
    to: ['carol@example.net'],
    text: 'Merhaba Carol',
    store,
    ...overrides,
  })

describe('helpers', () => {
  it('converts attachments between base64 and bytes without corrupting them', () => {
    const bytes = new Uint8Array(100_000).map((_, index) => index % 251)
    const base64 = bytesToBase64(bytes)
    expect(base64).toBe(Buffer.from(bytes).toString('base64'))
    expect(Buffer.from(base64ToBytes(base64)).equals(Buffer.from(bytes))).toBe(true)
    expect(bytesToBase64(new Uint8Array(0))).toBe('')
    expect(base64ToBytes('')).toEqual(new Uint8Array(0))
  })

  it('lists every recipient once, lower-cased, To then Cc then Bcc', () => {
    expect(
      allRecipientAddresses({
        to: ['Carol@Example.net', 'dave@example.net'],
        cc: ['carol@example.net', ' erin@example.net '],
        bcc: ['', 'DAVE@example.net', 'frank@example.net'],
      }),
    ).toEqual(['carol@example.net', 'dave@example.net', 'erin@example.net', 'frank@example.net'])
    expect(allRecipientAddresses()).toEqual([])
  })

  it('reports the recipients that can not receive encrypted mail', () => {
    expect(
      recipientProblems({
        'a@example.com': { state: 'ready', keys: ['k'] },
        'b@example.com': { state: 'missing', keys: [] },
        'c@example.com': { state: 'unusable', keys: [], reason: PGP_ERROR.KEY_EXPIRED },
      }),
    ).toEqual([
      { email: 'b@example.com', state: 'missing', reason: undefined },
      { email: 'c@example.com', state: 'unusable', reason: PGP_ERROR.KEY_EXPIRED },
    ])
    expect(recipientProblems(undefined)).toEqual([])
  })

  // Review L1: the composer says which keys a recipient's mail goes to.
  it('lists the recipients that have more than one usable key', () => {
    const first = { keyId: 1, kind: 'contact', fingerprint: 'A'.repeat(40), createTime: '2026-01-01 00:00:01' }
    const second = { keyId: 2, kind: 'contact', fingerprint: 'B'.repeat(40), createTime: '2026-01-01 00:00:02' }

    expect(
      recipientMultiKeys({
        'one@example.com': { state: 'ready', keys: ['k'], candidates: [first] },
        'two@example.com': { state: 'ready', keys: ['k', 'l'], candidates: [first, second] },
        'gone@example.com': { state: 'missing', keys: [] },
        'old@example.com': { state: 'unusable', keys: [], reason: PGP_ERROR.KEY_EXPIRED },
      }),
    ).toEqual([{ email: 'two@example.com', keys: [first, second] }])
    expect(recipientMultiKeys(undefined)).toEqual([])
    expect(recipientMultiKeys({})).toEqual([])
  })

  it('finds a recipient with two keys through the store, and no one else', async () => {
    // A second key that carries Carol's address as well as Dave's.
    const { privateKey } = await openpgp.generateKey({
      userIDs: [{ name: 'Dave', email: 'dave@example.net' }, { name: 'Carol', email: 'carol@example.net' }],
      type: 'ecc',
      curve: 'curve25519Legacy',
      format: 'object',
    })
    await store.addContact(carol.payload.publicKey)
    await store.addContact(privateKey.toPublic().armor())

    const multi = recipientMultiKeys(await store.recipientStatus(['carol@example.net', 'dave@example.net', 'nobody@example.net']))

    expect(multi.map((entry) => entry.email)).toEqual(['carol@example.net'])
    expect(multi[0].keys.map((key) => key.fingerprint).sort()).toEqual([carol.payload.fingerprint, privateKey.getFingerprint().toUpperCase()].sort())
  })

  it('counts an address the store gave no answer for as missing', () => {
    expect(
      recipientProblems({ 'a@example.com': { state: 'ready', keys: ['k'] } }, ['a@example.com', 'not an address']),
    ).toEqual([{ email: 'not an address', state: 'missing', reason: undefined }])
  })

  it('digests everything that decides the prepared message, and nothing else', async () => {
    const base = {
      encrypt: true,
      sign: false,
      fromEmail: 'Alice@Example.com',
      to: ['carol@example.net'],
      cc: [],
      bcc: [],
      text: 'hello',
      attachments: [{ filename: 'a.txt', contentType: 'text/plain', size: 3, content: 'YWJj' }],
    }
    const digest = await pgpInputDigest(base)
    expect(digest).toMatch(/^[0-9a-f]{64}$/)
    // Address case does not matter, a copy of the same message is the same message.
    expect(await pgpInputDigest({ ...base, fromEmail: 'alice@example.com', to: ['CAROL@example.net'] })).toBe(digest)
    expect(await pgpInputDigest(structuredClone(base))).toBe(digest)
    // Anything else changes it.
    for (const change of [
      { encrypt: false },
      { sign: true },
      { fromEmail: 'other@example.com' },
      { to: ['carol@example.net', 'dave@example.net'] },
      { cc: ['carol@example.net'] },
      { bcc: ['carol@example.net'] },
      { text: 'hello!' },
      { attachments: [] },
      { attachments: [{ ...base.attachments[0], filename: 'b.txt' }] },
      // Same name and size, different bytes.
      { attachments: [{ ...base.attachments[0], content: 'YWJk' }] },
    ]) {
      expect(await pgpInputDigest({ ...base, ...change }), JSON.stringify(change)).not.toBe(digest)
    }
  })
})

describe('encrypting', () => {
  it('encrypts for the recipient and for the sender, so the Sent copy stays readable', async () => {
    await store.addContact(carol.payload.publicKey)

    const out = await compose()

    expect(out).toMatchObject({ encrypted: true, signed: false, attachments: [] })
    expect(out.recipientKeys).toEqual([carol.payload.publicKey])
    expect(out.text).toContain('-----BEGIN PGP MESSAGE-----')
    expect(out.text).not.toContain('Merhaba')

    const forCarol = await decryptMessage({ armored: out.text, privateKeys: [carol.unlocked] })
    expect(forCarol.data).toBe('Merhaba Carol')
    expect(forCarol.signature.status).toBe(SIGNATURE_STATUS.NONE)
    expect((await decryptMessage({ armored: out.text, privateKeys: [await aliceKey()] })).data).toBe('Merhaba Carol')
  })

  it('does not ask for a passphrase when only encrypting', async () => {
    await store.addContact(carol.payload.publicKey)
    const key = await aliceKey()
    store.lock()

    const out = await compose()

    expect(store.unlockRequest).toBeNull()
    expect(out.signed).toBe(false)
    // The sender's key was still one of the recipients: unlock it again and read the Sent copy.
    await store.unlock(alice.fingerprint, PASS)
    expect((await decryptMessage({ armored: out.text, privateKeys: [await aliceKey()] })).data).toBe('Merhaba Carol')
    expect(key).toBeTruthy()
  })

  it('signs inside the encryption, so only readers see who signed', async () => {
    await store.addContact(carol.payload.publicKey)

    const out = await compose({ sign: true })

    expect(out).toMatchObject({ encrypted: true, signed: true })
    expect(out.text).toContain('-----BEGIN PGP MESSAGE-----')
    expect(out.text).not.toContain('SIGNED MESSAGE')
    const received = await decryptMessage({ armored: out.text, privateKeys: [carol.unlocked], verificationKeys: [alice.publicKey] })
    expect(received.data).toBe('Merhaba Carol')
    expect(received.signature.status).toBe(SIGNATURE_STATUS.VALID)
  })

  it('reaches every To, Cc and Bcc recipient, and hides the Bcc key IDs', async () => {
    await store.addContact(carol.payload.publicKey)
    await store.addContact(dave.payload.publicKey)

    const open = await compose({ cc: ['dave@example.net'] })
    const openIds = (await openpgp.readMessage({ armoredMessage: open.text })).getEncryptionKeyIDs().map((id) => id.toHex())
    expect(openIds).toHaveLength(3) // Carol, Dave and Alice herself
    expect(openIds).not.toContain('0000000000000000')

    const blind = await compose({ bcc: ['dave@example.net'] })
    const blindIds = (await openpgp.readMessage({ armoredMessage: blind.text })).getEncryptionKeyIDs().map((id) => id.toHex())
    expect(blindIds).toEqual(['0000000000000000', '0000000000000000', '0000000000000000'])
    for (const key of [carol.unlocked, dave.unlocked, await aliceKey()]) {
      expect((await decryptMessage({ armored: blind.text, privateKeys: [key] })).data).toBe('Merhaba Carol')
    }
  })

  it('encrypts to the sender once even when the sender is also a recipient', async () => {
    const out = await compose({ to: ['alice@example.com'] })
    const ids = (await openpgp.readMessage({ armoredMessage: out.text })).getEncryptionKeyIDs()
    expect(ids).toHaveLength(1)
  })

  it('encrypts attachments to .pgp files and leaves the originals alone', async () => {
    await store.addContact(carol.payload.publicKey)
    const data = new Uint8Array(40_000).map((_, index) => (index * 7) % 256)
    const attachments = [{ filename: 'report.pdf', contentType: 'application/pdf', size: data.length, content: bytesToBase64(data) }]

    const out = await compose({ sign: true, attachments })

    expect(attachments[0].filename).toBe('report.pdf')
    expect(out.attachments).toHaveLength(1)
    expect(out.attachments[0]).toMatchObject({ filename: 'report.pdf.pgp', contentType: 'application/octet-stream' })
    const encrypted = base64ToBytes(out.attachments[0].content)
    expect(out.attachments[0].size).toBe(encrypted.length)
    expect(Buffer.from(encrypted).includes(Buffer.from(data.subarray(0, 64)))).toBe(false)

    const received = await decryptMessage({
      armored: encrypted,
      privateKeys: [carol.unlocked],
      verificationKeys: [alice.publicKey],
      binary: true,
    })
    expect(received.filename).toBe('report.pdf')
    expect(Buffer.from(received.data).equals(Buffer.from(data))).toBe(true)
    expect(received.signature.status).toBe(SIGNATURE_STATUS.VALID)
  })
})

describe('signing only', () => {
  it('clear-signs the text and needs no recipient keys', async () => {
    const attachments = [{ filename: 'a.txt', contentType: 'text/plain', size: 3, content: 'YWJj' }]

    const out = await compose({ encrypt: false, sign: true, to: ['nobody@example.net'], attachments })

    expect(out).toMatchObject({ encrypted: false, signed: true, recipientKeys: [] })
    expect(out.attachments).toBe(attachments) // signing leaves attachments as they are
    expect(out.text).toContain('-----BEGIN PGP SIGNED MESSAGE-----')
    expect(out.text).toContain('Merhaba Carol')
    expect(server.lookups).toEqual([])

    const verified = await verifyCleartext({ armored: out.text, verificationKeys: [alice.publicKey] })
    expect(verified.text).toBe('Merhaba Carol')
    expect(verified.signature.status).toBe(SIGNATURE_STATUS.VALID)
  })

  it('refuses to produce a message that is neither encrypted nor signed', async () => {
    await expect(compose({ encrypt: false, sign: false })).rejects.toThrow()
  })
})

describe('the sender\'s passphrase', () => {
  it('asks for it when the key is locked, then signs', async () => {
    await store.addContact(carol.payload.publicKey)
    store.lock()

    const pending = compose({ sign: true })
    await vi.waitFor(() => expect(store.unlockRequest).toEqual({ fingerprints: [alice.fingerprint] }))
    await store.submitUnlock(alice.fingerprint, PASS)

    expect((await pending).signed).toBe(true)
  })

  it('gives up cleanly when the prompt is dismissed', async () => {
    await store.addContact(carol.payload.publicKey)
    store.lock()

    const pending = compose({ sign: true })
    await vi.waitFor(() => expect(store.unlockRequest).not.toBeNull())
    store.cancelUnlock()

    await expectCode(pending, PGP_ERROR.CANCELLED)
  })

  it('prefers an unlocked key over asking, when the address has several', async () => {
    await store.addContact(carol.payload.publicKey)
    await store.createKey({ email: 'alice@example.com', passphrase: PASS })
    const newer = store.ownKeys.find((key) => key.fingerprint !== alice.fingerprint)
    expect(store.ownKeysFor('alice@example.com')[0].fingerprint).toBe(newer.fingerprint)
    store.lock(newer.fingerprint)

    const out = await compose({ sign: true })

    expect(store.unlockRequest).toBeNull()
    const received = await decryptMessage({ armored: out.text, privateKeys: [carol.unlocked], verificationKeys: [alice.publicKey] })
    expect(received.signature.status).toBe(SIGNATURE_STATUS.VALID)
  })
})

describe('what stops a message', () => {
  it('refuses to send when any recipient has no usable key, before asking for a passphrase', async () => {
    await store.addContact(carol.payload.publicKey)
    store.lock()

    const error = await expectCode(
      compose({ sign: true, to: ['carol@example.net', 'stranger@example.org'], cc: ['carol@example.net'] }),
      PGP_ERROR.RECIPIENTS_NOT_READY,
    )

    expect(error.detail.problems).toEqual([{ email: 'stranger@example.org', state: 'missing', reason: undefined }])
    expect(store.unlockRequest).toBeNull()
  })

  it('names an expired recipient key as such', async () => {
    const old = await openpgp.generateKey({
      userIDs: [{ email: 'old@example.net' }],
      type: 'ecc',
      curve: 'curve25519Legacy',
      format: 'object',
      date: new Date(Date.now() - 20 * 86_400_000),
      keyExpirationTime: 86_400,
    })
    await store.addContact(old.publicKey.armor())

    const error = await expectCode(compose({ to: ['old@example.net'] }), PGP_ERROR.RECIPIENTS_NOT_READY)
    expect(error.detail.problems).toEqual([{ email: 'old@example.net', state: 'unusable', reason: PGP_ERROR.KEY_EXPIRED }])
  })

  it('does not leave an address that is not a valid mailbox out of the encryption', async () => {
    await store.addContact(carol.payload.publicKey)
    const error = await expectCode(
      compose({ to: ['carol@example.net'], cc: ['not an address'] }),
      PGP_ERROR.RECIPIENTS_NOT_READY,
    )
    expect(error.detail.problems).toEqual([{ email: 'not an address', state: 'missing', reason: undefined }])
  })

  it('needs an own key for the sending address', async () => {
    await store.addContact(carol.payload.publicKey)
    const error = await expectCode(compose({ fromEmail: 'Someone@Example.com' }), PGP_ERROR.NO_SENDER_KEY)
    expect(error.detail).toEqual({ email: 'someone@example.com' })
  })

  it('refuses an empty message', async () => {
    await store.addContact(carol.payload.publicKey)
    await expectCode(compose({ text: ' \n\t ' }), PGP_ERROR.EMPTY_TEXT)
    await expectCode(compose({ text: undefined }), PGP_ERROR.EMPTY_TEXT)
  })

  it('refuses a result the Worker would reject for its size', async () => {
    await store.addContact(carol.payload.publicKey)
    const text = 'x'.repeat(PGP_MAX_BODY_BYTES)

    await expectCode(compose({ text }), PGP_ERROR.BODY_TOO_LARGE)
    await expectCode(compose({ text, encrypt: false, sign: true }), PGP_ERROR.BODY_TOO_LARGE)
    // A message that fits is fine.
    expect((await compose({ text: 'x'.repeat(50_000) })).encrypted).toBe(true)
  })
})
