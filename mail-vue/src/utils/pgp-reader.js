/**
 * What the reader makes of a PGP mail.
 *
 * Pure functions: nothing here decrypts or talks to the network. The store does
 * that; the reader hands in what it has (`plaintext`, `signed`) and gets back
 * what to put on screen.
 */
import { findPgpBlock } from '@/utils/pgp.js'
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
 * @param {object} message
 * @param {PgpInfo} info
 * @param {ReturnType<typeof pgpView>} view
 */
export function pgpAttachments(message, info, view) {
  const list = []
  for (const attachment of message?.attachments || []) {
    if (info.kind === 'mime' && PGP_MIME_CONTROL_TYPE.test(String(attachment?.mimeType || ''))) continue
    if (info.kind === 'mime' && attachment === info.mimeAttachment) {
      if (!view) list.push(attachment)
      continue
    }
    if (ENCRYPTED_FILE_NAME.test(String(attachment?.filename || ''))) {
      list.push({
        ...attachment,
        filename: plainFileName(attachment.filename),
        pgp: { source: 'file', senderEmail: message.from?.email || '' },
      })
      continue
    }
    list.push(attachment)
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
