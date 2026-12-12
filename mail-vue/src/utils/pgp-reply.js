/**
 * How a reply or a forward quotes a PGP message.
 *
 * A mail that arrived encrypted holds armored ciphertext as its body; quoting it
 * would paste a block of random-looking text into the reply. What the reply should
 * quote is what the user read: the decrypted text, when the reader has decrypted it
 * in this session. A clear-signed mail is quoted without its signature armor.
 */
import { clearsignedBody, findPgpBlock } from '@/utils/pgp.js'
import { htmlToPlainText } from '@/utils/quoted-text.js'

/** The text of a mail as the reader's PGP detection sees it. */
export function mailBodyText(email) {
  if (email?.text) return String(email.text)
  return email?.content ? htmlToPlainText(String(email.content), { dropQuotes: false }) : ''
}

/** `inner` with the text that stood before and after the PGP block in the mail. */
export const withSurroundingText = (block, inner) => [block?.before, inner, block?.after].filter(Boolean).join('\n\n')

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
  const block = findPgpBlock(mailBodyText(email))
  if (view && typeof view.text === 'string') {
    return { kind: 'encrypted', text: block?.kind === 'message' ? withSurroundingText(block, view.text) : view.text }
  }
  if (!block) return { kind: 'none', text: null }
  if (block.kind === 'signed') return { kind: 'signed', text: withSurroundingText(block, clearsignedBody(block.armored)) }
  return { kind: 'encrypted', text: null }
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
