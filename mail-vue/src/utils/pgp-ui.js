/**
 * Small helpers shared by the PGP screens (key manager, composer, reader):
 * turning errors into sentences, and getting key files in and out of the page.
 */
import { PGP_ERROR, PGP_MIN_PASSPHRASE_LENGTH, PgpError } from '@/utils/pgp.js'
import { ATTACHMENT_TRUST } from '@/utils/pgp-reader.js'

/** A key file (a few KB) is never larger than this; refuse anything else before reading it. */
export const MAX_KEY_FILE_BYTES = 1024 * 1024

/** A recipient the composer can not encrypt to, as a sentence. */
export function recipientProblemText(problem, t) {
  if (problem?.state === 'unusable' && problem.reason) {
    return t('pgpRecipientUnusable', { email: problem.email, reason: t(problem.reason) })
  }
  return t('pgpRecipientMissing', { email: problem?.email || '' })
}

/**
 * The message to show for something that went wrong. `PgpError.code` is an i18n
 * key; a few errors name the address they are about.
 *
 * @param {unknown} error
 * @param {(key: string, params?: object) => string} t the vue-i18n translate function
 */
export function pgpErrorMessage(error, t) {
  if (!(error instanceof PgpError)) return t('pgpErrUnknown')
  const detail = error.detail && typeof error.detail === 'object' ? error.detail : {}
  switch (error.code) {
    case PGP_ERROR.RECIPIENTS_NOT_READY:
      return t(error.code, { list: (detail.problems || []).map((problem) => problem.email).join(', ') })
    case PGP_ERROR.NO_SENDER_KEY:
      return t(error.code, { email: detail.email || '' })
    case PGP_ERROR.PASSPHRASE_SHORT:
      return t(error.code, { count: PGP_MIN_PASSPHRASE_LENGTH })
    case PGP_ERROR.RECIPIENT_KEY_UNUSABLE:
      return t(error.code, {
        email: (detail.emails || [])[0] || '',
        reason: detail.reason ? t(detail.reason) : '',
      })
    default:
      return t(error.code)
  }
}

/**
 * The line under an attachment's name: how it stands against the signature on the
 * text of its mail (see `attachmentTrust`), or `null` when there is nothing to add.
 *
 * @param {string | null} trust one of `ATTACHMENT_TRUST`
 * @param {{ email?: string, vouched?: boolean }} context `email`: the sender;
 *   `vouched`: the text carries a valid signature
 * @param {(key: string, params?: object) => string} t the vue-i18n translate function
 * @returns {{ tone: 'ok' | 'warning' | 'danger' | 'muted', text: string } | null}
 */
export function attachmentTrustLine(trust, { email = '', vouched = false } = {}, t) {
  switch (trust) {
    case ATTACHMENT_TRUST.SIGNED:
      return { tone: 'ok', text: t('pgpSigValid', { email }) }
    case ATTACHMENT_TRUST.OTHER_SIGNER:
      return { tone: 'warning', text: t('pgpAttOtherSigner') }
    case ATTACHMENT_TRUST.UNKNOWN_SIGNER:
      return { tone: 'warning', text: t('pgpSigUnknown', { email }) }
    case ATTACHMENT_TRUST.UNSIGNED:
      return { tone: 'warning', text: vouched ? t('pgpAttUnsigned') : t('pgpSigNone') }
    case ATTACHMENT_TRUST.INVALID:
      return { tone: 'danger', text: t('pgpAttInvalid') }
    case ATTACHMENT_TRUST.UNCHECKED:
      return { tone: 'muted', text: t('pgpAttUnchecked') }
    default:
      return null
  }
}

/** True for the "user closed the passphrase prompt" outcome, which is not worth an error toast. */
export const isCancelled = (error) => error instanceof PgpError && error.code === PGP_ERROR.CANCELLED

/** A file name for a key export: letters, digits, `.`, `_` and `-` only. */
export function keyFileName({ emails = [], fingerprint = '' } = {}, suffix = 'public') {
  const owner =
    String(emails[0] || 'key')
      .replace(/[^\p{L}\p{N}._-]+/gu, '_')
      .replace(/^[._-]+/, '')
      .slice(0, 60) || 'key'
  const id = String(fingerprint).replace(/\s+/g, '').slice(-8).toUpperCase()
  return `${owner}${id ? `-${id}` : ''}-${suffix}.asc`
}

/** Offer `text` to the user as a download. */
export function downloadTextFile(filename, text, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.rel = 'noopener'
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/** Read a key file chosen by the user. */
export async function readKeyFile(file) {
  if (!file) return ''
  if (file.size > MAX_KEY_FILE_BYTES) throw new PgpError(PGP_ERROR.KEY_PARSE)
  return file.text()
}
