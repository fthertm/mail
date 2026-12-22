// @vitest-environment node
// Real OpenPGP.js, the real store and reader, against an in-memory stand-in for the
// key routes. These specs are about what a hostile sender, or whoever can write to
// the key table, can make the reader believe.
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { usePgpStore } from '@/store/pgp.js'
import { PGP_ERROR, PgpError, decryptMessage, describePublicKey, encryptBytes, encryptText, generateOwnKey, loadOpenPgp, signText } from '@/utils/pgp.js'
import { preparePgpMessage } from '@/utils/pgp-compose.js'
import { ATTACHMENT_TRUST, attachmentTrust, attachmentWarning, pgpAttachments, pgpMessageInfo, pgpView } from '@/utils/pgp-reader.js'
import { pgpQuoteFor } from '@/utils/pgp-reply.js'
import { quotedTextToHtml } from '@/utils/quoted-text.js'
import { resetServer, rowFor, server } from './pgp-server-mock.js'

vi.mock('@/request/pgp.js', async () => (await import('./pgp-server-mock.js')).api)

const PASS = 'correct horse battery'
let store
let bob
let carol
let mallory
// A key Mallory made for herself that also carries Bob's address, certified by Mallory.
let crafted

beforeAll(async () => {
  bob = await generateOwnKey({ name: 'Bob', email: 'bob@example.com', passphrase: PASS })
  carol = await generateOwnKey({ name: 'Carol', email: 'carol@example.net', passphrase: PASS })
  mallory = await generateOwnKey({ name: 'Mallory', email: 'mallory@evil.example', passphrase: PASS })
  const openpgp = await loadOpenPgp()
  const made = await openpgp.generateKey({
    userIDs: [{ name: 'Mallory', email: 'mallory@evil.example' }, { name: 'Bob', email: 'bob@example.com' }],
    type: 'ecc',
    curve: 'curve25519Legacy',
    format: 'object',
  })
  crafted = {
    key: made.privateKey,
    fingerprint: made.publicKey.getFingerprint().toUpperCase(),
    emails: ['mallory@evil.example', 'bob@example.com'],
    publicKey: made.publicKey.armor(),
  }
}, 60_000)

beforeEach(async () => {
  resetServer()
  setActivePinia(createPinia())
  store = usePgpStore()
  await store.createKey({ name: 'Alice', email: 'alice@example.com', passphrase: PASS })
})

afterEach(() => store.reset())

const alicePublic = () => server.rows.find((row) => row.kind === 'own').publicKey
const ownRow = () => server.rows.find((row) => row.kind === 'own')
const contactRows = () => server.rows.filter((row) => row.kind === 'contact')

/** The unlocked key object of one of the user's own keys (the store keeps it out of state). */
async function ownKey(row = store.ownKeys[0]) {
  const [{ key }] = await store.ensureUnlocked({ fingerprints: [row.fingerprint] })
  return key
}

const compose = (overrides = {}) =>
  preparePgpMessage({
    encrypt: true,
    sign: false,
    fromEmail: 'alice@example.com',
    to: ['carol@example.net'],
    text: 'the secret plan',
    store,
    ...overrides,
  })

/** What the holder of `key` gets out of an encrypted message: the text, or `ERROR <code>`. */
const opensWith = (armored, key) =>
  decryptMessage({ armored, privateKeys: [key] }).then(
    (result) => result.data,
    (error) => `ERROR ${error.code}`,
  )

const failureOf = (promise) =>
  promise.then(
    () => null,
    (error) => error,
  )
// What the reader shows before anything is expanded: quoted history sits behind a <details>.
const visiblePart = (html) => html.split('<details')[0]

describe('text outside the armor (review H1)', () => {
  const forged = 'Our bank details changed. Pay the invoice to IBAN XX00 ATTACKER today.\n\nOn Monday, Bob wrote:\n'
  const signedText = 'The meeting moved to Tuesday.'

  it('clear-signed: the text around a genuine block is not shown as part of what was signed', async () => {
    await store.addContact(bob.info.publicKey)
    const genuine = await signText({ text: signedText, signingKey: bob.unlocked })
    const message = { emailId: 1, from: { email: 'bob@example.com' }, text: forged + genuine, attachments: [] }
    const info = pgpMessageInfo(message)
    await store.verifySigned({ emailId: 1, armored: info.block.armored, senderEmail: 'bob@example.com' })
    const view = pgpView(message, info, store)

    // The block itself is genuine, and that is all the signature speaks for.
    expect(view.signature.status).toBe('valid')
    expect(view.text).toBe(signedText)
    expect(view.outside).toEqual([forged.trim()])
    // What shows without expanding anything is the signed text, not the forgery.
    const shown = visiblePart(quotedTextToHtml(view.text, 'Show quoted text'))
    expect(shown).toContain('Tuesday')
    expect(shown).not.toContain('ATTACKER')
    // A reply quotes the signed text only.
    expect(pgpQuoteFor(message).text).toBe(signedText)
  })

  it('encrypted and signed: same, with the forgery before and after the armor', async () => {
    await store.addContact(bob.info.publicKey)
    const genuine = await encryptText({ text: signedText, publicKeys: [alicePublic()], signingKey: bob.unlocked })
    const message = { emailId: 2, from: { email: 'bob@example.com' }, text: `${forged}${genuine}\n\nRegards, Bob (really)`, attachments: [] }
    const info = pgpMessageInfo(message)
    await store.decryptInline({ emailId: 2, armored: info.block.armored, senderEmail: 'bob@example.com' })
    const view = pgpView(message, info, store)

    expect(view.signature.status).toBe('valid')
    expect(view.text).toBe(signedText)
    expect(view.outside).toEqual([forged.trim(), 'Regards, Bob (really)'])
    expect(pgpQuoteFor(message, store.plaintext[2]).text).toBe(signedText)
  })

  it('has nothing outside the armor when only blank lines surround it', async () => {
    await store.addContact(bob.info.publicKey)
    const genuine = await signText({ text: signedText, signingKey: bob.unlocked })
    const message = { emailId: 3, from: { email: 'bob@example.com' }, text: `\n \n${genuine}\n\n  \n`, attachments: [] }
    const info = pgpMessageInfo(message)
    await store.verifySigned({ emailId: 3, armored: info.block.armored, senderEmail: 'bob@example.com' })
    expect(pgpView(message, info, store).outside).toEqual([])
  })

  it('says when the signature was made, so an old message sent again is visibly old', async () => {
    await store.addContact(bob.info.publicKey)
    const genuine = await signText({ text: signedText, signingKey: bob.unlocked })
    const message = { emailId: 4, from: { email: 'bob@example.com' }, text: genuine, attachments: [] }
    const info = pgpMessageInfo(message)
    await store.verifySigned({ emailId: 4, armored: info.block.armored, senderEmail: 'bob@example.com' })
    const { created } = pgpView(message, info, store).signature

    expect(created).toMatch(/^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/)
    expect(Math.abs(Date.now() - Date.parse(created))).toBeLessThan(60_000)
  })
})

describe('keys the server states wrongly (review H2)', () => {
  const NOT_FOR_YOU = `ERROR ${PGP_ERROR.NOT_FOR_YOU}`

  it('F2a: the copy kept for the sender is encrypted to the sender\'s own key, whatever public_key says', async () => {
    await store.addContact(carol.info.publicKey)
    ownRow().publicKey = mallory.info.publicKey
    await store.load(true)

    const message = await compose()
    expect(await opensWith(message.text, mallory.unlocked)).toBe(NOT_FOR_YOU)
    expect(await opensWith(message.text, carol.unlocked)).toBe('the secret plan')
    expect(await opensWith(message.text, await ownKey())).toBe('the secret plan')

    // The public key offered for download is the one inside the private block too.
    const exported = await store.exportPublicKey(store.ownKeys[0])
    expect(exported).not.toBe(mallory.info.publicKey)
    expect((await describePublicKey(exported)).fingerprint).toBe(store.ownKeys[0].fingerprint)
    expect(store.ownKeys[0].fingerprint).not.toBe(mallory.info.fingerprint)
  })

  it('F2b: a key filed under someone else\'s address is not used for it, and is listed for what it is', async () => {
    await store.addContact(carol.info.publicKey)
    const injected = rowFor(mallory.info, { emails: ['carol@example.net'] })
    server.rows.push(injected)

    const message = await compose()
    expect(await opensWith(message.text, mallory.unlocked)).toBe(NOT_FOR_YOU)
    expect(await opensWith(message.text, carol.unlocked)).toBe('the secret plan')
    const status = await store.recipientStatus(['carol@example.net'])
    expect(status['carol@example.net'].candidates.map((key) => key.fingerprint)).toEqual([carol.info.fingerprint])

    // The key manager shows what the key says: Mallory's address and fingerprint,
    // and that the server filed it under an address it does not carry.
    await store.load(true)
    await store.checkContacts()
    expect(store.contacts.find((row) => row.keyId === injected.keyId)).toMatchObject({
      status: 'ok',
      fingerprint: mallory.info.fingerprint,
      emails: ['mallory@evil.example'],
      notCarried: ['carol@example.net'],
    })
  })

  it('F2b: with no real key behind the address, sending is refused instead of going to the injected one', async () => {
    server.rows.push(rowFor(mallory.info, { emails: ['carol@example.net'] }))
    const failure = await failureOf(compose())
    expect(failure).toBeInstanceOf(PgpError)
    expect(failure.code).toBe(PGP_ERROR.RECIPIENTS_NOT_READY)
    expect(failure.detail.problems).toEqual([{ email: 'carol@example.net', state: 'unusable', reason: PGP_ERROR.KEY_MISMATCH }])
  })

  it('F2c: a key swapped behind the fingerprint the user checked is not used, and the row says so', async () => {
    await store.addContact(carol.info.publicKey)
    contactRows()[0].publicKey = mallory.info.publicKey
    await store.load(true)
    await store.checkContacts()

    // The row shows what the stored key is — no longer the fingerprint the user verified.
    expect(store.contacts[0]).toMatchObject({ status: 'mismatch', fingerprint: mallory.info.fingerprint })
    expect(store.contacts[0].fingerprint).not.toBe(carol.info.fingerprint)
    const failure = await failureOf(compose())
    expect(failure).toBeInstanceOf(PgpError)
    expect(failure.code).toBe(PGP_ERROR.RECIPIENTS_NOT_READY)
    expect(failure.detail.problems).toEqual([{ email: 'carol@example.net', state: 'unusable', reason: PGP_ERROR.KEY_MISMATCH }])
    const exporting = await failureOf(store.exportPublicKey(store.contacts[0]))
    expect(exporting?.code).toBe(PGP_ERROR.KEY_MISMATCH)

    // Adding Carol's real key again repairs the row.
    await store.addContact(carol.info.publicKey)
    await store.checkContacts()
    expect(store.contacts[0]).toMatchObject({ status: 'ok', fingerprint: carol.info.fingerprint })
    expect(await opensWith((await compose()).text, carol.unlocked)).toBe('the secret plan')
  })

  it('F2d: a key filed under the sender\'s address does not make a forged signature valid', async () => {
    await store.addContact(bob.info.publicKey)
    server.rows.push(rowFor(mallory.info, { emails: ['bob@example.com'] }))

    const forged = await signText({ text: 'Please wire the money.', signingKey: mallory.unlocked })
    const fake = { emailId: 7, from: { email: 'bob@example.com' }, text: forged, attachments: [] }
    const fakeInfo = pgpMessageInfo(fake)
    await store.verifySigned({ emailId: 7, armored: fakeInfo.block.armored, senderEmail: 'bob@example.com' })
    expect(pgpView(fake, fakeInfo, store).signature.status).toBe('unknown')

    // Bob's own signature still verifies.
    const genuine = await signText({ text: 'Lunch at noon.', signingKey: bob.unlocked })
    const real = { emailId: 8, from: { email: 'bob@example.com' }, text: genuine, attachments: [] }
    const realInfo = pgpMessageInfo(real)
    await store.verifySigned({ emailId: 8, armored: realInfo.block.armored, senderEmail: 'bob@example.com' })
    expect(pgpView(real, realInfo, store).signature).toMatchObject({ status: 'valid', fingerprint: bob.info.fingerprint })
  })

  it('does not take a private block for a public key', async () => {
    server.rows.push(rowFor(carol.info, { publicKey: carol.payload.privateKey }))
    expect((await store.lookupKeys(['carol@example.net']))['carol@example.net']).toEqual([])
    const status = await store.recipientStatus(['carol@example.net'])
    expect(status['carol@example.net']).toEqual({ state: 'unusable', keys: [], reason: PGP_ERROR.KEY_MISMATCH })
  })

  it('keeps an own row whose private block is not its key apart, and uses nothing of it', async () => {
    ownRow().privateKey = mallory.payload.privateKey
    await store.load(true)

    expect(store.ownKeys).toEqual([])
    expect(store.ownRejected).toEqual([
      expect.objectContaining({ problem: 'mismatch', fingerprint: mallory.info.fingerprint, emails: ['mallory@evil.example'] }),
    ])
    expect((await failureOf(compose({ sign: true })))?.code).toBe(PGP_ERROR.NO_SENDER_KEY)

    // It can still be deleted.
    await store.removeKey(store.ownRejected[0].keyId)
    expect(store.ownRejected).toEqual([])
    expect(server.rows.some((row) => row.kind === 'own')).toBe(false)
  })

  it('keeps an own row that holds no readable key apart as unreadable', async () => {
    ownRow().privateKey = 'not a key'
    await store.load(true)
    expect(store.ownKeys).toEqual([])
    expect(store.ownRejected).toEqual([expect.objectContaining({ problem: 'unreadable', fingerprint: '', emails: [] })])
  })

  it('checks the contact rows in the browser: unreadable, missing, and the addresses a row is filed under', async () => {
    await store.addContact(carol.info.publicKey)
    server.rows.push(rowFor(bob.info, { emails: ['bob@example.com', 'ceo@bank.example'] }))
    server.rows.push(rowFor(mallory.info))
    contactRows()[2].publicKey = 'garbage'
    server.rows.push({ ...rowFor(crafted, {}), hidden: true })
    await store.load(true)
    expect(store.contacts.map((row) => row.status)).toEqual(['unchecked', 'unchecked', 'unchecked', 'unchecked'])
    // Until a key has been read, nothing is shown that the server only claimed.
    expect(store.contacts.every((row) => row.fingerprint === '' && row.emails.length === 0)).toBe(true)

    await store.checkContacts()
    expect(store.contacts.map((row) => row.status)).toEqual(['ok', 'ok', 'unreadable', 'missing'])
    expect(store.contacts[1]).toMatchObject({ fingerprint: bob.info.fingerprint, emails: ['bob@example.com'], notCarried: ['ceo@bank.example'] })
  })

  it('asks the Worker for at most 50 addresses at a time, and once for rows that are being checked', async () => {
    await store.addContact(carol.info.publicKey)
    const filler = (count, tag) => Array.from({ length: count }, (_, index) => `${tag}${index}@example.org`)
    server.rows.push(rowFor(bob.info, { emails: ['bob@example.com', ...filler(19, 'a')] }))
    server.rows.push(rowFor(mallory.info, { emails: ['mallory@evil.example', ...filler(19, 'b')] }))
    server.rows.push(rowFor(crafted, { emails: ['bob@example.com', ...filler(19, 'c')] }))
    await store.load(true)
    server.lookups.length = 0

    await Promise.all([store.checkContacts(), store.checkContacts()])
    expect(server.lookups.length).toBeGreaterThan(1)
    expect(server.lookups.every((asked) => asked.length <= 50)).toBe(true)
    const asked = server.lookups.flat()
    expect(new Set(asked).size).toBe(asked.length)
    expect(store.contacts.map((row) => row.status)).toEqual(['ok', 'ok', 'ok', 'ok'])
  })

  it('does not write what it was still loading into the next session', async () => {
    const pending = store.load(true)
    store.reset()
    await pending
    expect(store.loaded).toBe(false)
    expect(store.ownKeys).toEqual([])
    expect(store.contacts).toEqual([])
  })

  it('does not hand a lookup that was running at logout to whoever signs in next', async () => {
    await store.addContact(carol.info.publicKey)
    const pending = store.lookupKeys(['carol@example.net'])
    store.reset()
    expect((await failureOf(pending))?.code).toBe(PGP_ERROR.CANCELLED)
    server.rows.length = 0
    expect((await store.lookupKeys(['carol@example.net']))['carol@example.net']).toEqual([])
  })
})

describe('a key that really carries the address (what stays possible without pinning)', () => {
  // Mallory certified Bob's address on her own key herself, so it reads as a second
  // key of Bob's. Nothing can tell it from one he really has — only the user, who
  // is shown the keys before anything is encrypted and the signer's fingerprint
  // after a signature has been checked.
  beforeEach(async () => {
    await store.addContact(bob.info.publicKey)
    server.rows.push(rowFor(crafted))
  })

  it('is used for Bob, but only after the user has seen both keys', async () => {
    const decline = vi.fn(async () => false)
    const declined = await failureOf(compose({ to: ['bob@example.com'], confirmKeys: decline }))
    expect(declined?.code).toBe(PGP_ERROR.CANCELLED)
    expect(decline).toHaveBeenCalledTimes(1)
    const [asked] = decline.mock.calls[0]
    expect(asked).toHaveLength(1)
    expect(asked[0].email).toBe('bob@example.com')
    expect(asked[0].keys.map((key) => key.fingerprint).sort()).toEqual([bob.info.fingerprint, crafted.fingerprint].sort())

    // Without anyone to ask, the message is not prepared either.
    expect((await failureOf(compose({ to: ['bob@example.com'] })))?.code).toBe(PGP_ERROR.CANCELLED)

    const agree = vi.fn(async () => true)
    const message = await compose({ to: ['bob@example.com'], confirmKeys: agree })
    expect(agree).toHaveBeenCalledTimes(1)
    expect(await opensWith(message.text, bob.unlocked)).toBe('the secret plan')
    expect(await opensWith(message.text, crafted.key)).toBe('the secret plan')

    // The answer holds for that set of keys, for this session.
    const again = vi.fn(async () => true)
    await compose({ to: ['bob@example.com'], confirmKeys: again })
    expect(again).not.toHaveBeenCalled()
    store.reset()
  })

  it('asks again when another key turns up, and never for an address with one key', async () => {
    await store.addContact(carol.info.publicKey)
    const agree = vi.fn(async () => true)
    await compose({ to: ['bob@example.com', 'carol@example.net'], confirmKeys: agree })
    expect(agree.mock.calls[0][0].map((entry) => entry.email)).toEqual(['bob@example.com'])

    const third = await generateOwnKey({ name: 'Bob again', email: 'bob@example.com', passphrase: PASS })
    await store.addContact(third.info.publicKey)
    const next = vi.fn(async () => true)
    await compose({ to: ['bob@example.com'], confirmKeys: next })
    expect(next).toHaveBeenCalledTimes(1)
    expect(next.mock.calls[0][0][0].keys).toHaveLength(3)

    const alone = vi.fn(async () => true)
    await compose({ confirmKeys: alone })
    expect(alone).not.toHaveBeenCalled()
  })

  it('does not count a key it would not encrypt to', async () => {
    const old = await (await loadOpenPgp()).generateKey({
      userIDs: [{ email: 'bob@example.com' }],
      type: 'ecc',
      curve: 'curve25519Legacy',
      date: new Date(Date.now() - 20 * 86_400_000),
      keyExpirationTime: 86_400,
      format: 'object',
    })
    server.rows = server.rows.filter((row) => row.fingerprint !== crafted.fingerprint)
    await store.addContact(old.publicKey.armor())
    const ask = vi.fn(async () => true)
    const message = await compose({ to: ['bob@example.com'], confirmKeys: ask })
    expect(ask).not.toHaveBeenCalled()
    expect(await opensWith(message.text, bob.unlocked)).toBe('the secret plan')
  })

  it('a signature it makes verifies, and says which key made it', async () => {
    const forged = await signText({ text: 'Please wire the money.', signingKey: crafted.key })
    const fake = { emailId: 9, from: { email: 'bob@example.com' }, text: forged, attachments: [] }
    const info = pgpMessageInfo(fake)
    await store.verifySigned({ emailId: 9, armored: info.block.armored, senderEmail: 'bob@example.com' })
    const { signature } = pgpView(fake, info, store)

    expect(signature.status).toBe('valid')
    // The full fingerprint of the signing key is what the user compares with Bob's.
    expect(signature.fingerprint).toBe(crafted.fingerprint)
    expect(signature.fingerprint).not.toBe(bob.info.fingerprint)
  })
})

describe('attachments under a signed message (review M3)', () => {
  const bytesOf = (text) => new TextEncoder().encode(text)

  /** An encrypted file for Alice, signed by `signer` (or not at all). */
  const fileFor = (signer, data = 'the invoice') =>
    encryptBytes({ data: bytesOf(data), filename: 'invoice.pdf', publicKeys: [alicePublic()], signingKey: signer })

  /**
   * Bob's signed and encrypted mail with `attachments` (name → encrypted bytes),
   * decrypted the way the reader does it, and what the reader then lists.
   */
  async function readMail(attachments, { signer = bob.unlocked, emailId = 5 } = {}) {
    const text = await encryptText({ text: 'Invoice attached.', publicKeys: [alicePublic()], signingKey: signer })
    const message = {
      emailId,
      from: { email: 'bob@example.com' },
      text,
      attachments: Object.entries(attachments).map(([filename, bytes], index) => ({
        attId: 10 + index,
        filename,
        size: bytes.length,
        mimeType: 'application/octet-stream',
      })),
    }
    const info = pgpMessageInfo(message)
    await store.decryptInline({ emailId, armored: info.block.armored, senderEmail: 'bob@example.com' })
    const view = pgpView(message, info, store)
    return { view, list: pgpAttachments(message, info, view) }
  }

  /** Open one attachment the way the reader does, and say what it would show and ask. */
  async function open(att, bytes) {
    const file = await store.decryptAttachment({ bytes, senderEmail: att.pgp.senderEmail })
    return {
      file,
      trust: attachmentTrust(att, file.signature),
      warning: attachmentWarning(att, file.signature),
    }
  }

  beforeEach(async () => {
    await store.addContact(bob.info.publicKey)
  })

  it('a swapped, unsigned attachment is not left under "Valid signature": it is called unsigned and asked about', async () => {
    const swapped = await fileFor(null, 'attacker invoice')
    const { view, list } = await readMail({ 'invoice.pdf.pgp': swapped })
    const [att] = list
    const { file, trust, warning } = await open(att, swapped)

    // The text is genuine, and its badge stays what it is ...
    expect(view.signature.status).toBe('valid')
    // ... the file is not covered by it, and the reader no longer lets that pass.
    expect(file.signature.status).toBe('none')
    expect(trust).toBe(ATTACHMENT_TRUST.UNSIGNED)
    expect(warning).toBe('pgpAttachmentNotSigner')
    // Until it is opened there is no telling, and the list says so.
    expect(attachmentTrust(att)).toBe(ATTACHMENT_TRUST.UNCHECKED)
  })

  it('a file signed by the key that signed the text opens without a question', async () => {
    const genuine = await fileFor(bob.unlocked)
    const { view, list } = await readMail({ 'invoice.pdf.pgp': genuine })
    const { file, trust, warning } = await open(list[0], genuine)

    expect(file.signature.status).toBe('valid')
    expect(file.signature.fingerprint).toBe(view.signature.fingerprint)
    expect(trust).toBe(ATTACHMENT_TRUST.SIGNED)
    expect(warning).toBe('')
  })

  it('a file signed by another key of the sender\'s is asked about: same address, not the same signer', async () => {
    server.rows.push(rowFor(crafted))
    const other = await fileFor(crafted.key)
    const { view, list } = await readMail({ 'invoice.pdf.pgp': other })
    const { file, trust, warning } = await open(list[0], other)

    expect(file.signature.status).toBe('valid')
    expect(file.signature.fingerprint).toBe(crafted.fingerprint)
    expect(file.signature.fingerprint).not.toBe(view.signature.fingerprint)
    expect(trust).toBe(ATTACHMENT_TRUST.OTHER_SIGNER)
    expect(warning).toBe('pgpAttachmentNotSigner')
  })

  it('a file signed by a stranger is asked about', async () => {
    const strange = await fileFor(mallory.unlocked)
    const { list } = await readMail({ 'invoice.pdf.pgp': strange })
    const { file, trust, warning } = await open(list[0], strange)

    expect(file.signature.status).toBe('unknown')
    expect(trust).toBe(ATTACHMENT_TRUST.OTHER_SIGNER)
    expect(warning).toBe('pgpAttachmentNotSigner')
  })

  it('a signature that does not match the file is asked about, whatever the text says', async () => {
    // Bob really signed "the real invoice"; the attacker swapped the content under his signature.
    const openpgp = await loadOpenPgp()
    const signed = await openpgp.sign({
      message: await openpgp.createMessage({ binary: bytesOf('the real invoice'), filename: 'invoice.pdf' }),
      signingKeys: bob.unlocked,
      format: 'object',
    })
    signed.packets.findPacket(openpgp.enums.packet.literalData).setBytes(bytesOf('attacker invoice'), openpgp.enums.literal.binary)
    const forged = await openpgp.encrypt({
      message: signed,
      encryptionKeys: await openpgp.readKey({ armoredKey: alicePublic() }),
      format: 'binary',
    })

    // Under a valid text, and under a text that is not signed at all.
    for (const signer of [bob.unlocked, null]) {
      const { list } = await readMail({ 'invoice.pdf.pgp': forged }, { signer })
      const { file, trust, warning } = await open(list[0], forged)
      expect(file.signature.status).toBe('invalid')
      expect(trust).toBe(ATTACHMENT_TRUST.INVALID)
      expect(warning).toBe('pgpAttachmentSigInvalid')
    }
  })

  it('a plain attachment under a valid signature is marked, and asked about before it is fetched', async () => {
    const message = {
      emailId: 7,
      from: { email: 'bob@example.com' },
      text: await signText({ text: 'Invoice attached.', signingKey: bob.unlocked }),
      attachments: [{ attId: 3, filename: 'invoice.pdf', size: 4, mimeType: 'application/pdf' }],
    }
    const info = pgpMessageInfo(message)
    expect(pgpAttachments(message, info, null)[0].textSignature).toBeUndefined()
    await store.verifySigned({ emailId: 7, armored: info.block.armored, senderEmail: 'bob@example.com' })
    const view = pgpView(message, info, store)
    const [att] = pgpAttachments(message, info, view)

    expect(view.signature.status).toBe('valid')
    expect(attachmentTrust(att)).toBe(ATTACHMENT_TRUST.UNSIGNED)
    expect(attachmentWarning(att)).toBe('pgpAttachmentNotSigner')
  })
})

// Review L2: a revocation could not be imported, and a key that had expired still showed as plainly valid.
describe('a key that has been revoked or has expired (review L2)', () => {
  const clearSigned = (openpgp, signingKeys, text, date) =>
    openpgp.createCleartextMessage({ text }).then((message) => openpgp.sign({ message, signingKeys, date }))
  const viewOf = async (emailId, armored, from) => {
    const message = { emailId, from: { email: from }, text: armored, attachments: [] }
    const info = pgpMessageInfo(message)
    await store.verifySigned({ emailId, armored: info.block.armored, senderEmail: from })
    return pgpView(message, info, store)
  }

  it('F6: the revocation of a stored key is taken: nothing is encrypted to it and its signatures are refused', async () => {
    const openpgp = await loadOpenPgp()
    await store.addContact(carol.info.publicKey)
    const key = await openpgp.readKey({ armoredKey: carol.info.publicKey })
    const { publicKey: revoked } = await openpgp.revokeKey({ key, revocationCertificate: carol.revocationCertificate, format: 'armored' })

    const taken = await store.addContact(revoked).then((info) => info.revoked, (error) => error.code)
    const status = await store.recipientStatus(['carol@example.net'])
    const stolen = await signText({ text: 'from whoever stole the key', signingKey: carol.unlocked })
    const { signature } = await store.verifySigned({ emailId: 6, armored: stolen, senderEmail: 'carol@example.net' })

    expect(taken).toBe(true)
    expect(status['carol@example.net']).toMatchObject({ state: 'unusable', keys: [], reason: PGP_ERROR.KEY_REVOKED })
    expect(signature).toMatchObject({ status: 'invalid', signerKey: { revoked: true } })
    await expect(compose({ to: ['carol@example.net'] })).rejects.toMatchObject({ code: PGP_ERROR.RECIPIENTS_NOT_READY })
  })

  it('F6: a key its owner only retired keeps what it signed before valid, and says it has been revoked', async () => {
    const openpgp = await loadOpenPgp()
    const { privateKey, publicKey } = await openpgp.generateKey({ userIDs: [{ email: 'dave@example.org' }], date: new Date('2020-01-01'), format: 'object' })
    await store.addContact(publicKey.armor())
    const earlier = await clearSigned(openpgp, privateKey, 'sent in 2020', new Date('2020-06-01'))
    const before = await viewOf(1, earlier, 'dave@example.org')
    expect(before.signature).toMatchObject({ status: 'valid' })
    expect(before.signature).not.toHaveProperty('signerKey')

    const { publicKey: retired } = await openpgp.revokeKey({ key: privateKey, reasonForRevocation: { flag: openpgp.enums.reasonForRevocation.keyRetired, string: '' }, date: new Date('2021-01-01'), format: 'object' })
    await store.addContact(retired.toPublic().armor())
    const after = await viewOf(2, earlier, 'dave@example.org')
    expect(after.signature).toMatchObject({ status: 'valid', created: '2020-06-01T00:00:00.000Z', signerKey: { revoked: true } })
    expect((await store.recipientStatus(['dave@example.org']))['dave@example.org']).toMatchObject({ state: 'unusable', reason: PGP_ERROR.KEY_REVOKED })
  })

  it('F6b: a signature dated into the validity of a long-expired key is valid, and says the key has expired', async () => {
    const openpgp = await loadOpenPgp()
    const { privateKey, publicKey } = await openpgp.generateKey({ userIDs: [{ email: 'old@example.com' }], date: new Date('2020-01-01'), keyExpirationTime: 365 * 86_400, format: 'object' })
    await store.addContact(publicKey.armor())
    const backdated = await clearSigned(openpgp, privateKey, 'back-dated', new Date('2020-06-01'))

    const { signature } = await viewOf(1, backdated, 'old@example.com')
    expect(signature).toMatchObject({ status: 'valid', created: '2020-06-01T00:00:00.000Z' })
    expect(signature.signerKey).toEqual({ revoked: false, expired: true, expiresAt: '2020-12-31T00:00:00.000Z' })
  })
})

