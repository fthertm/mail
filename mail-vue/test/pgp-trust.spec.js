// @vitest-environment node
// Real OpenPGP.js, the real store and reader, against an in-memory stand-in for the
// key routes. These specs are about what a hostile sender, or whoever can write to
// the key table, can make the reader believe.
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { usePgpStore } from '@/store/pgp.js'
import { encryptText, generateOwnKey, signText } from '@/utils/pgp.js'
import { pgpMessageInfo, pgpView } from '@/utils/pgp-reader.js'
import { pgpQuoteFor } from '@/utils/pgp-reply.js'
import { quotedTextToHtml } from '@/utils/quoted-text.js'
import { resetServer, server } from './pgp-server-mock.js'

vi.mock('@/request/pgp.js', async () => (await import('./pgp-server-mock.js')).api)

const PASS = 'correct horse battery'
let store
let bob

beforeAll(async () => {
  bob = await generateOwnKey({ name: 'Bob', email: 'bob@example.com', passphrase: PASS })
})

beforeEach(async () => {
  resetServer()
  setActivePinia(createPinia())
  store = usePgpStore()
  await store.createKey({ name: 'Alice', email: 'alice@example.com', passphrase: PASS })
})

afterEach(() => store.reset())

const alicePublic = () => server.rows.find((row) => row.kind === 'own').publicKey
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
