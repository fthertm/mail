/**
 * How a reply or a forward quotes a PGP message.
 *
 * A mail that arrived encrypted holds armored ciphertext as its body; quoting it
 * would paste a block of random-looking text into the reply. What the reply should
 * quote is what the user read: the decrypted text, when the reader has decrypted it
 * in this session. A clear-signed mail is quoted without its signature armor.
 *
 * Only the text the PGP block vouches for is ever quoted. Whatever stands before
 * or after the block is neither encrypted nor signed (the reader shows it apart,
 * under "Not signed or encrypted"), so a reply must not carry it into the
 * conversation as if the signer had said it.
 */
import { clearsignedBody, findPgpBlock } from '@/utils/pgp.js'
import { htmlToPlainText } from '@/utils/quoted-text.js'

/** The text of a mail as the reader's PGP detection sees it. */
export function mailBodyText(email) {
  if (email?.text) return String(email.text)
  return email?.content ? htmlToPlainText(String(email.content), { dropQuotes: false }) : ''
}

/**
 * @param {object} email the mail being answered (`text` and/or `content`)
 * @param {{ text?: string } | null} [view] what the reader decrypted for this
 *   mail in this session (`usePgpStore().plaintext[emailId]`), if anything
 * @returns {{ kind: 'none' | 'signed' | 'encrypted', text: string | null }}
 *   `kind` says what the mail is; `text` is what to quote *instead of* its own
 *   body (`null`: quote the body as usual for `none`, quote nothing for an
 *   encrypted mail that was not decrypted)
 */
export function pgpQuoteFor(email, view = null) {
  if (view && typeof view.text === 'string') return { kind: 'encrypted', text: view.text }
  const block = findPgpBlock(mailBodyText(email))
  if (!block) return { kind: 'none', text: null }
  if (block.kind === 'signed') return { kind: 'signed', text: clearsignedBody(block.armored) }
  return { kind: 'encrypted', text: null }
}

const squash = (text) => String(text ?? '').replace(/\s+/g, ' ').trim()

/**
 * Does the message being written still carry text the user decrypted?
 *
 * A reply (or forward) quotes what the reader decrypted. That is safe while the
 * message goes out encrypted; with encryption switched off the same quote would
 * travel in the clear, and the composer asks before it lets that happen.
 *
 * Some of the longest lines of the decrypted text are looked for in the composed
 * text, ignoring line breaks and runs of spaces, so a quote that the editor
 * prefixed with `> ` or re-flowed is still found, while a quote the user deleted
 * is not.
 *
 * @param {string} composedText the message as plain text
 * @param {string} decryptedText what was decrypted and quoted
 */
export function quotesDecryptedText(composedText, decryptedText) {
  const composed = squash(composedText)
  if (!composed) return false
  const lines = String(decryptedText ?? '')
    .split(/\r?\n/)
    .map(squash)
    .filter((line) => line.length >= 3)
  const significant = lines.filter((line) => line.length >= 8)
  const probes = (significant.length ? significant : lines).sort((a, b) => b.length - a.length).slice(0, 12)
  return probes.some((line) => composed.includes(line))
}

/**
 * What the quoted blocks of a message being written say: the `.nova-quoted` wrapper
 * the composer puts around the quote of a reply or a forward.
 *
 * A draft that was saved while quoting decrypted text is read this way when it is
 * opened again: the decrypted text itself is not kept apart from the message, but the
 * quote in the message is what would be sent.
 *
 * @param {string} html the message as the editor holds it
 * @returns {string} the text of the blocks, or '' when there are none
 */
export function quotedTextIn(html) {
  const source = String(html ?? '')
  if (!source) return ''
  const doc = new DOMParser().parseFromString(source, 'text/html')
  // What `htmlToMailText` leaves out of the text that is sent is not part of the quote.
  doc.querySelectorAll('script, style, template, noscript').forEach((node) => node.remove())
  return Array.from(doc.querySelectorAll('.nova-quoted'), (node) => node.textContent).join('\n').trim()
}

const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
const escapeHtml = (text) => String(text ?? '').replace(/[&<>"']/g, (character) => ESCAPES[character])

/** Plain text as the editor's quoted block: preformatted, and escaped. */
export function quoteTextToHtml(text) {
  return `<pre style="font-family: inherit;word-break: break-word;white-space: pre-wrap;margin: 0">${escapeHtml(text)}</pre>`
}

/**
 * The quoted block for a PGP mail, or '' when the mail is not a PGP mail and the
 * caller quotes it the usual way.
 *
 * @param {{ kind: string, text: string | null }} quote the result of `pgpQuoteFor`
 * @param {string} omittedNote what to say when there is nothing readable to quote
 */
export function pgpQuoteHtml(quote, omittedNote) {
  if (quote.kind === 'none') return ''
  return quote.text === null ? `<p><em>${escapeHtml(omittedNote)}</em></p>` : quoteTextToHtml(quote.text)
}
