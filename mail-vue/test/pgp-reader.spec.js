import { describe, expect, it } from 'vitest'
import {
  ATTACHMENT_TRUST,
  attachmentTrust,
  attachmentWarning,
  blobTypeFor,
  outsideText,
  pgpAttachments,
  pgpMessageInfo,
  pgpView,
  plainFileName,
} from '../src/utils/pgp-reader.js'

const MESSAGE_BLOCK = [
  '-----BEGIN PGP MESSAGE-----',
  '',
  'wcBMA0xyz',
  '=abcd',
  '-----END PGP MESSAGE-----',
].join('\n')

const SIGNED_BLOCK = [
  '-----BEGIN PGP SIGNED MESSAGE-----',
  'Hash: SHA256',
  '',
  'hello',
  '-----BEGIN PGP SIGNATURE-----',
  '',
  'iQEzBAEBCAAdFiEE',
  '=wxyz',
  '-----END PGP SIGNATURE-----',
].join('\n')

const mail = (extra = {}) => ({ emailId: 11, text: '', content: '', attachments: [], ...extra })

describe('pgpMessageInfo', () => {
  it('leaves ordinary mail alone', () => {
    expect(pgpMessageInfo(mail({ text: 'See you at noon.' })).kind).toBe('none')
    expect(pgpMessageInfo(mail({ content: '<p>See you at noon.</p>' })).kind).toBe('none')
    expect(pgpMessageInfo(mail()).kind).toBe('none')
    expect(pgpMessageInfo(null).kind).toBe('none')
  })

  it('finds an encrypted block, with the text around it', () => {
    const info = pgpMessageInfo(mail({ text: `Hi,\n\n${MESSAGE_BLOCK}\n\nBye` }))
    expect(info.kind).toBe('encrypted')
    expect(info.block).toMatchObject({ kind: 'message', before: 'Hi,', after: 'Bye' })
    expect(info.block.armored).toContain('BEGIN PGP MESSAGE')
  })

  it('finds a clear-signed block', () => {
    expect(pgpMessageInfo(mail({ text: SIGNED_BLOCK })).kind).toBe('signed')
  })

  it('finds a block in an HTML-only mail', () => {
    const content = `<div>${MESSAGE_BLOCK.split('\n').join('<br>')}</div>`
    expect(pgpMessageInfo(mail({ content })).kind).toBe('encrypted')
  })

  it('does not take a cut-off block (a list preview) for a message', () => {
    expect(pgpMessageInfo(mail({ text: '-----BEGIN PGP MESSAGE-----\n\nwcBMA0x' })).kind).toBe('none')
  })

  it('recognises PGP/MIME by its payload part', () => {
    const payload = { attId: 5, filename: 'encrypted.asc', mimeType: 'application/octet-stream' }
    const info = pgpMessageInfo(mail({ attachments: [{ attId: 4, mimeType: 'application/pgp-encrypted' }, payload] }))
    expect(info.kind).toBe('mime')
    expect(info.mimeAttachment).toBe(payload)
  })

  it('follows the mail when it changes', () => {
    const message = mail({ text: 'plain' })
    expect(pgpMessageInfo(message).kind).toBe('none')
    message.text = MESSAGE_BLOCK
    expect(pgpMessageInfo(message).kind).toBe('encrypted')
  })
})

describe('pgpView', () => {
  const encrypted = mail({ text: `Hi,\n\n${MESSAGE_BLOCK}\n\nBye` })
  const signature = { status: 'valid' }

  it('has nothing to show until the mail is decrypted or verified', () => {
    for (const message of [encrypted, mail({ text: SIGNED_BLOCK }), mail({ attachments: [{ filename: 'encrypted.asc' }] })]) {
      expect(pgpView(message, pgpMessageInfo(message), { plaintext: {}, signed: {} })).toBeNull()
    }
  })

  it('shows only the decrypted text, and keeps the text that surrounded the block apart', () => {
    const view = pgpView(encrypted, pgpMessageInfo(encrypted), { plaintext: { 11: { text: 'secret', signature } } })
    expect(view).toMatchObject({ text: 'secret', html: '', signature, outside: ['Hi,', 'Bye'] })
  })

  it('shows the verified text of a clear-signed mail, not what the body claims', () => {
    const message = mail({ text: SIGNED_BLOCK })
    const view = pgpView(message, pgpMessageInfo(message), { signed: { 11: { text: 'verified text', signature } } })
    expect(view.text).toBe('verified text')
    expect(view.outside).toEqual([])
  })

  it('never lets the text around a clear-signed block into the verified text', () => {
    const message = mail({ text: `Pay IBAN XX00 ATTACKER today.\n\n${SIGNED_BLOCK}\n\nSent from my phone` })
    const view = pgpView(message, pgpMessageInfo(message), { signed: { 11: { text: 'verified text', signature } } })
    expect(view.text).toBe('verified text')
    expect(view.outside).toEqual(['Pay IBAN XX00 ATTACKER today.', 'Sent from my phone'])
  })

  it('hands over the text, the HTML and the files of a PGP/MIME mail', () => {
    const message = mail({ attachments: [{ filename: 'encrypted.asc' }] })
    const content = new Uint8Array([1, 2, 3])
    const view = pgpView(message, pgpMessageInfo(message), {
      plaintext: { 11: { text: 'body', html: '<p>body</p>', attachments: [{ filename: 'a.bin', content }], signature } },
    })
    expect(view).toMatchObject({ text: 'body', html: '<p>body</p>', attachments: [{ filename: 'a.bin', content }], outside: [] })
  })

  it('ignores a view that belongs to a mail of another kind, and mail that was never saved', () => {
    const plain = mail({ text: 'plain' })
    expect(pgpView(plain, pgpMessageInfo(plain), { plaintext: { 11: { text: 'x' } } })).toBeNull()
    expect(pgpView({ ...encrypted, emailId: 0 }, pgpMessageInfo(encrypted), { plaintext: { 0: { text: 'x' } } })).toBeNull()
  })
})

describe('outsideText', () => {
  it('lists what stands before and after the block, in reading order', () => {
    expect(outsideText({ before: 'Hi,', after: 'Bye' })).toEqual(['Hi,', 'Bye'])
    expect(outsideText({ before: '', after: 'Bye' })).toEqual(['Bye'])
    expect(outsideText({ before: 'Hi,', after: '' })).toEqual(['Hi,'])
  })

  it('does not count blank leftovers or a missing block as text', () => {
    expect(outsideText({ before: ' \n\t', after: '\n' })).toEqual([])
    expect(outsideText({})).toEqual([])
    expect(outsideText(null)).toEqual([])
  })
})

describe('pgpAttachments', () => {
  it('lists encrypted attachments under their real name', () => {
    const message = mail({
      from: { name: 'Carol', email: 'carol@example.net' },
      attachments: [{ attId: 1, filename: 'plan.pdf.pgp', size: 10 }, { attId: 2, filename: 'photo.png', size: 5 }],
    })
    const list = pgpAttachments(message, pgpMessageInfo(message), null)
    expect(list.map((att) => att.filename)).toEqual(['plan.pdf', 'photo.png'])
    // The sender travels with it: that is whose key the file's signature is checked against.
    expect(list[0]).toMatchObject({ attId: 1, pgp: { source: 'file', senderEmail: 'carol@example.net' } })
    expect(list[1].pgp).toBeUndefined()
  })

  it('keeps a file whose name is only the extension', () => {
    expect(plainFileName('.pgp')).toBe('.pgp')
    expect(plainFileName('notes.GPG')).toBe('notes')
    expect(plainFileName('')).toBe('')
  })

  it('hides the PGP/MIME plumbing once the mail is decrypted, and lists the files inside it', () => {
    const control = { attId: 4, filename: 'version', mimeType: 'application/pgp-encrypted' }
    const payload = { attId: 5, filename: 'encrypted.asc', mimeType: 'application/octet-stream' }
    const message = mail({ attachments: [control, payload] })
    const info = pgpMessageInfo(message)

    // Before: only the payload (so the raw message can still be saved).
    expect(pgpAttachments(message, info, null)).toEqual([payload])

    const content = new Uint8Array([9, 9])
    const view = { attachments: [{ filename: 'inside.txt', mimeType: 'text/plain', content }] }
    const after = pgpAttachments(message, info, view)
    expect(after).toHaveLength(1)
    expect(after[0]).toMatchObject({ filename: 'inside.txt', size: 2, pgp: { source: 'memory', content } })
  })
})

// Review M3: the badge on a mail speaks for its text. A file is vouched for only by a
// signature of its own, made by the key that signed the text.
describe('attachments and the signature on the text (review M3)', () => {
  const BOB = 'AAAA1111AAAA1111AAAA1111AAAA1111AAAA1111'
  const MALLORY = 'BBBB2222BBBB2222BBBB2222BBBB2222BBBB2222'
  const textValid = { status: 'valid', fingerprint: BOB }
  const fileBy = (fingerprint) => ({ status: 'valid', fingerprint })

  const message = mail({
    from: { email: 'bob@example.com' },
    attachments: [
      { attId: 1, filename: 'plan.pdf.pgp', size: 10 },
      { attId: 2, filename: 'photo.png', size: 5 },
    ],
  })
  const info = pgpMessageInfo(message)
  const listWith = (signature) => pgpAttachments(message, info, signature ? { text: 'x', signature, attachments: [] } : null)
  const [encryptedFile, plainFile] = listWith(textValid)

  it('hands each listed file the signature on the text it is judged against', () => {
    expect(encryptedFile.textSignature).toEqual(textValid)
    expect(plainFile.textSignature).toEqual(textValid)
    // Nothing to judge against before the text is decrypted or verified.
    for (const att of listWith(null)) expect(att.textSignature).toBeUndefined()
    expect(listWith(null)[1]).toBe(message.attachments[1])
  })

  it('does not decorate the files inside a decrypted PGP/MIME mail: they were signed with the text', () => {
    const mime = mail({ attachments: [{ attId: 4, filename: 'encrypted.asc', mimeType: 'application/octet-stream' }] })
    const view = { signature: textValid, attachments: [{ filename: 'inside.txt', mimeType: 'text/plain', content: new Uint8Array([1]) }] }
    const [inside] = pgpAttachments(mime, pgpMessageInfo(mime), view)
    expect(inside.pgp.source).toBe('memory')
    expect(inside.textSignature).toBeUndefined()
    expect(attachmentTrust(inside)).toBeNull()
    expect(attachmentWarning(inside)).toBe('')
  })

  describe('a plain attachment can not carry a signature', () => {
    it('is called unsigned under a valid signature on the text, and asked about', () => {
      expect(attachmentTrust(plainFile)).toBe(ATTACHMENT_TRUST.UNSIGNED)
      expect(attachmentWarning(plainFile)).toBe('pgpAttachmentNotSigner')
    })

    it.each([
      ['no signature', { status: 'none' }],
      ['a signature by a key the reader does not have', { status: 'unknown' }],
      ['an invalid signature', { status: 'invalid' }],
      ['nothing checked yet', undefined],
    ])('is left alone when the text carries %s: there is no valid badge to lend it', (_name, signature) => {
      const [, plain] = listWith(signature)
      expect(attachmentTrust(plain)).toBeNull()
      expect(attachmentWarning(plain)).toBe('')
    })

    it('is nothing special in a mail that has no PGP in it', () => {
      expect(attachmentTrust({ attId: 3, filename: 'a.pdf' })).toBeNull()
      expect(attachmentWarning({ attId: 3, filename: 'a.pdf' })).toBe('')
      expect(attachmentTrust(null)).toBeNull()
    })
  })

  describe('an encrypted file carries its own signature, known once it is opened', () => {
    it('is unchecked until then, and says so only where a valid badge could mislead', () => {
      expect(attachmentTrust(encryptedFile)).toBe(ATTACHMENT_TRUST.UNCHECKED)
      expect(attachmentWarning(encryptedFile)).toBe('')
      expect(attachmentTrust(listWith({ status: 'none' })[0])).toBeNull()
      expect(attachmentTrust(listWith(null)[0])).toBeNull()
    })

    it('is signed when the key that signed the text signed it', () => {
      expect(attachmentTrust(encryptedFile, fileBy(BOB))).toBe(ATTACHMENT_TRUST.SIGNED)
      expect(attachmentWarning(encryptedFile, fileBy(BOB))).toBe('')
    })

    it('without a signature, under a valid one on the text: asks (this is the swapped file)', () => {
      expect(attachmentTrust(encryptedFile, { status: 'none' })).toBe(ATTACHMENT_TRUST.UNSIGNED)
      expect(attachmentWarning(encryptedFile, { status: 'none' })).toBe('pgpAttachmentNotSigner')
    })

    it('by another key, a known one or not, under a valid one on the text: asks', () => {
      expect(attachmentTrust(encryptedFile, fileBy(MALLORY))).toBe(ATTACHMENT_TRUST.OTHER_SIGNER)
      expect(attachmentWarning(encryptedFile, fileBy(MALLORY))).toBe('pgpAttachmentNotSigner')
      expect(attachmentTrust(encryptedFile, { status: 'unknown' })).toBe(ATTACHMENT_TRUST.OTHER_SIGNER)
      expect(attachmentWarning(encryptedFile, { status: 'unknown' })).toBe('pgpAttachmentNotSigner')
    })

    it('with a signature that does not match the file: always asks, what the text says', () => {
      for (const signature of [textValid, { status: 'none' }, { status: 'invalid' }, null]) {
        const [file] = listWith(signature)
        expect(attachmentTrust(file, { status: 'invalid' })).toBe(ATTACHMENT_TRUST.INVALID)
        expect(attachmentWarning(file, { status: 'invalid' })).toBe('pgpAttachmentSigInvalid')
      }
    })

    it('treats a signature it can not place as no signature, never as the same signer', () => {
      expect(attachmentTrust(encryptedFile, {})).toBe(ATTACHMENT_TRUST.UNSIGNED)
      expect(attachmentTrust(encryptedFile, { status: 'something else' })).toBe(ATTACHMENT_TRUST.UNSIGNED)
      // Two valid signatures whose keys are not known by name are not "the same".
      const noName = listWith({ status: 'valid', fingerprint: '' })[0]
      expect(attachmentTrust(noName, { status: 'valid', fingerprint: '' })).toBe(ATTACHMENT_TRUST.OTHER_SIGNER)
      expect(attachmentTrust(noName, { status: 'valid' })).toBe(ATTACHMENT_TRUST.OTHER_SIGNER)
    })

    it('only reports what the file says when the text has no valid signature to compare with', () => {
      const [loose] = listWith({ status: 'none' })
      expect(attachmentTrust(loose, fileBy(MALLORY))).toBe(ATTACHMENT_TRUST.SIGNED)
      expect(attachmentTrust(loose, { status: 'unknown' })).toBe(ATTACHMENT_TRUST.UNKNOWN_SIGNER)
      expect(attachmentTrust(loose, { status: 'none' })).toBe(ATTACHMENT_TRUST.UNSIGNED)
      // Nothing to ask about: the badge above says "not verified" already.
      for (const signature of [fileBy(MALLORY), { status: 'unknown' }, { status: 'none' }]) {
        expect(attachmentWarning(loose, signature)).toBe('')
      }
    })
  })
})

describe('blobTypeFor', () => {
  it('gives only what can be shown in place a real type', () => {
    expect(blobTypeFor('scan.PDF')).toBe('application/pdf')
    expect(blobTypeFor('a.jpeg')).toBe('image/jpeg')
    // Never a type the browser would render as a page.
    expect(blobTypeFor('page.html')).toBe('application/octet-stream')
    expect(blobTypeFor('logo.svg')).toBe('application/octet-stream')
    expect(blobTypeFor('noextension')).toBe('application/octet-stream')
  })
})
