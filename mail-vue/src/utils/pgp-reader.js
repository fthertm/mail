/**
 * What the reader makes of a PGP mail.
 *
 * Pure functions: nothing here decrypts or talks to the network. The store does
 * that; the reader hands in what it has (`plaintext`, `signed`) and gets back
 * what to put on screen.
 */
import { SIGNATURE_STATUS, findPgpBlock } from '@/utils/pgp.js'
import { findPgpMimeAttachment } from '@/utils/pgp-mime.js'
import { mailBodyText } from '@/utils/pgp-reply.js'

/** What the composer (and most other clients) call an encrypted attachment. */
export const ENCRYPTED_FILE_NAME = /\.(?:pgp|gpg)$/i

/** The tiny "Version: 1" part that comes with the payload of a PGP/MIME mail. */
const PGP_MIME_CONTROL_TYPE = /^application\/pgp-encrypted\b/i

const NONE = Object.freeze({ kind: 'none', block: null, mimeAttachment: null })

/**
 * @typedef {object} PgpInfo
 * @property {'none' | 'encrypted' | 'signed' | 'mime'} kind
 *   `encrypted` / `signed`: an inline armored block in the body (`block`);
 *   `mime`: PGP/MIME, the payload is the `mimeAttachment`
 * @property {{ kind: string, armored: string, before: string, after: string } | null} block
 * @property {object | null} mimeAttachment
 */

function detect(message) {
  const mimeAttachment = findPgpMimeAttachment(message.attachments)
  if (mimeAttachment) return { kind: 'mime', block: null, mimeAttachment }

  // This runs for every mail that is opened: rule out the usual case cheaply.
  const source = message.text ? message.text : message.content
  if (typeof source !== 'string' || !source.includes('-----BEGIN PGP')) return NONE

  const block = findPgpBlock(mailBodyText(message))
  if (!block) return NONE
  return { kind: block.kind === 'signed' ? 'signed' : 'encrypted', block, mimeAttachment: null }
}

const memo = new WeakMap()

/**
 * What a mail carries, judging by the mail alone (nothing is decrypted).
 *
 * @param {object} message a thread message (`text`, `content`, `attachments`)
 * @returns {PgpInfo}
 */
export function pgpMessageInfo(message) {
  if (!message || typeof message !== 'object') return NONE
  const known = memo.get(message)
  if (
    known &&
    known.text === message.text &&
    known.content === message.content &&
    known.attachments === message.attachments
  ) {
    return known.info
  }
  const info = detect(message)
  memo.set(message, { text: message.text, content: message.content, attachments: message.attachments, info })
  return info
}

/**
 * The text of a mail that stands outside its PGP block, in reading order.
 *
 * Neither the encryption nor the signature covers it: whoever handled the
 * message could have written or changed it. Blank leftovers are not text.
 *
 * @param {{ before?: string, after?: string } | null} block `PgpInfo.block`
 * @returns {string[]}
 */
export function outsideText(block) {
  return [block?.before, block?.after].filter((part) => typeof part === 'string' && part.trim() !== '')
}

/**
 * What to show in place of the mail's own body, or `null` while there is
 * nothing readable yet (not decrypted, not verified).
 *
 * `text` is only what the PGP block vouches for. The text around the block goes
 * in `outside`, apart from it: it must never be shown under the signature
 * verdict, where it would read as signed.
 *
 * @param {object} message
 * @param {PgpInfo} info `pgpMessageInfo(message)`
 * @param {{ plaintext: object, signed: object }} views the store's decrypted and
 *   verified views by email id
 * @returns {{ text: string, html: string, signature: object, attachments: object[], outside: string[] } | null}
 */
export function pgpView(message, info, { plaintext = {}, signed = {} } = {}) {
  const emailId = message?.emailId
  if (!emailId) return null

  if (info.kind === 'encrypted') {
    const view = plaintext[emailId]
    if (!view || typeof view.text !== 'string') return null
    return { text: view.text, html: '', signature: view.signature, attachments: [], outside: outsideText(info.block) }
  }
  if (info.kind === 'mime') {
    const view = plaintext[emailId]
    if (!view) return null
    return {
      text: view.text || '',
      html: view.html || '',
      signature: view.signature,
      attachments: view.attachments || [],
      outside: [],
    }
  }
  if (info.kind === 'signed') {
    const view = signed[emailId]
    if (!view || typeof view.text !== 'string') return null
    return { text: view.text, html: '', signature: view.signature, attachments: [], outside: outsideText(info.block) }
  }
  return null
}

/** `report.pdf.pgp` → `report.pdf`; a name that is only the extension is kept. */
export function plainFileName(name) {
  const stripped = String(name || '').replace(ENCRYPTED_FILE_NAME, '')
  return stripped || String(name || '')
}

/**
 * The attachment list to show for a mail.
 *
 *  - an encrypted attachment (`name.pgp`) is listed under its real name and is
 *    decrypted when it is opened (`pgp.source === 'file'`);
 *  - the files found inside a decrypted PGP/MIME mail are listed too, straight
 *    from memory (`pgp.source === 'memory'`);
 *  - the PGP/MIME payload itself, and its "Version: 1" companion, are plumbing:
 *    hidden once the mail is decrypted (the payload stays listed before that, so
 *    the raw message can still be downloaded).
 *
 * Each file of the mail itself also carries `textSignature`, the signature on
 * the text (once there is one): that is what `attachmentTrust` judges it against.
 *
 * @param {object} message
 * @param {PgpInfo} info
 * @param {ReturnType<typeof pgpView>} view
 */
export function pgpAttachments(message, info, view) {
  const textSignature = view?.signature
  const withText = (attachment) => (textSignature ? { ...attachment, textSignature } : attachment)
  const list = []
  for (const attachment of message?.attachments || []) {
    if (info.kind === 'mime' && PGP_MIME_CONTROL_TYPE.test(String(attachment?.mimeType || ''))) continue
    if (info.kind === 'mime' && attachment === info.mimeAttachment) {
      if (!view) list.push(attachment)
      continue
    }
    if (ENCRYPTED_FILE_NAME.test(String(attachment?.filename || ''))) {
      list.push(
        withText({
          ...attachment,
          filename: plainFileName(attachment.filename),
          pgp: { source: 'file', senderEmail: message.from?.email || '' },
        }),
      )
      continue
    }
    list.push(withText(attachment))
  }
  ;(view?.attachments || []).forEach((attachment, index) => {
    list.push({
      key: `pgp-${index}`,
      filename: attachment.filename,
      size: attachment.content.length,
      mimeType: attachment.mimeType,
      pgp: { source: 'memory', content: attachment.content },
    })
  })
  return list
}

/**
 * How an attachment stands against the signature on the text of its mail.
 *
 * The badge on a mail speaks for its text. A file is a separate thing: nothing
 * ties it to that signature unless the file carries one of its own, made by the
 * same key. Whoever can change a mail on its way can swap an attachment and leave
 * the text, and its valid badge, alone.
 */
export const ATTACHMENT_TRUST = Object.freeze({
  /** Signed, and when the text is signed too, by the same key. */
  SIGNED: 'signed',
  /** Signed, but not by the key that signed the text (one the user has or not). */
  OTHER_SIGNER: 'other-signer',
  /** Signed by a key the user does not have, and there is no signed text to compare with. */
  UNKNOWN_SIGNER: 'unknown-signer',
  /** Carries no signature, or is a plain file, which can not carry one. */
  UNSIGNED: 'unsigned',
  /** Has a signature that does not match the file. */
  INVALID: 'invalid',
  /** An encrypted file that has not been opened: its signature is inside it. */
  UNCHECKED: 'unchecked',
})

/**
 * What to say about one attachment of a PGP mail, or `null` when there is nothing
 * to add to the badge above the text.
 *
 *  - the files inside a decrypted PGP/MIME mail were signed together with its
 *    text, so the badge covers them: `null`;
 *  - a plain attachment can not carry a signature, so under a valid signature on
 *    the text it is the one thing that is not vouched for: `UNSIGNED`;
 *  - an encrypted file (`name.pgp`) has a signature of its own, inside it. That is
 *    `fileSignature`, known once the file has been opened. It is compared with the
 *    signature on the text by the key that made it.
 *
 * @param {object} attachment an entry of `pgpAttachments`
 * @param {{ status?: string, fingerprint?: string } | null} [fileSignature]
 * @returns {string | null} one of `ATTACHMENT_TRUST`
 */
export function attachmentTrust(attachment, fileSignature = null) {
  const source = attachment?.pgp?.source
  if (source === 'memory') return null

  const text = attachment?.textSignature
  const vouched = text?.status === SIGNATURE_STATUS.VALID
  if (source !== 'file') return vouched ? ATTACHMENT_TRUST.UNSIGNED : null
  if (!fileSignature) return vouched ? ATTACHMENT_TRUST.UNCHECKED : null

  switch (fileSignature.status) {
    case SIGNATURE_STATUS.INVALID:
      return ATTACHMENT_TRUST.INVALID
    case SIGNATURE_STATUS.VALID:
      // Two signatures are by the same key only if both say which key it was.
      return !vouched || (text.fingerprint && text.fingerprint === fileSignature.fingerprint)
        ? ATTACHMENT_TRUST.SIGNED
        : ATTACHMENT_TRUST.OTHER_SIGNER
    case SIGNATURE_STATUS.UNKNOWN:
      return vouched ? ATTACHMENT_TRUST.OTHER_SIGNER : ATTACHMENT_TRUST.UNKNOWN_SIGNER
    default:
      // No signature at all, or one this can not place: never the same signer.
      return ATTACHMENT_TRUST.UNSIGNED
  }
}

/**
 * What to ask the reader before an attachment is opened: the i18n key of the
 * question, or `''` when it can go straight ahead.
 *
 * A signature that does not match the file always asks. Under a valid signature
 * on the text so does a file that is not signed by the same key; with no valid
 * signature on the text the badge above it already says "not verified", so there
 * is nothing the file could borrow.
 *
 * @param {object} attachment an entry of `pgpAttachments`
 * @param {{ status?: string, fingerprint?: string } | null} [fileSignature]
 */
export function attachmentWarning(attachment, fileSignature = null) {
  const trust = attachmentTrust(attachment, fileSignature)
  if (trust === ATTACHMENT_TRUST.INVALID) return 'pgpAttachmentSigInvalid'
  if (attachment?.textSignature?.status !== SIGNATURE_STATUS.VALID) return ''
  return trust === ATTACHMENT_TRUST.UNSIGNED || trust === ATTACHMENT_TRUST.OTHER_SIGNER ? 'pgpAttachmentNotSigner' : ''
}

/**
 * The blob type a decrypted file is opened with. Only what the reader can show
 * in place (images, PDF) gets a real type; everything else is an opaque download,
 * whatever the sender claimed, so a decrypted "text/html" is never rendered.
 */
const BLOB_TYPES = {
  pdf: 'application/pdf',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  bmp: 'image/bmp',
}

export function blobTypeFor(filename) {
  const extension = String(filename || '').split('.').pop().toLowerCase()
  return BLOB_TYPES[extension] || 'application/octet-stream'
}
