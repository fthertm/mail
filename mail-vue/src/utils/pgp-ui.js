/**
 * Small helpers shared by the PGP screens (key manager, composer, reader):
 * turning errors into sentences, and getting key files in and out of the page.
 */
import { PGP_ERROR, PGP_MIN_PASSPHRASE_LENGTH, PgpError, formatFingerprint, shortKeyId } from '@/utils/pgp.js'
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

/** At most this many shared addresses are spelled out in one line; the rest are counted. */
const MAX_SHARED_LISTED = 3

const keyKindText = (kind, t) => t(kind === 'own' ? 'pgpOwnKeyShort' : 'pgpContactKeyShort')

/**
 * What the import dialog says about the addresses of a new key that stored keys
 * carry too, one line per address (see `sharedAddresses`): the address, and each
 * other key by its full fingerprint, so it can be compared with the one being added.
 *
 * @param {Array<{ email: string, keys: Array<{ fingerprint: string, kind: string }> }>} shared
 * @param {(key: string, params?: object) => string} t the vue-i18n translate function
 * @returns {string[]}
 */
export function sharedAddressLines(shared, t) {
  return (shared || []).map(({ email, keys }) =>
    t('pgpOverlapLine', {
      email,
      keys: keys.map((key) => `${formatFingerprint(key.fingerprint)} (${keyKindText(key.kind, t)})`).join(', '),
    }),
  )
}

/**
 * The line under a key in the key manager when other keys carry its addresses:
 * each address with the long key IDs of the other keys, at most a few addresses.
 * Empty when nothing is shared.
 */
export function sharedAddressSummary(shared, t) {
  if (!shared?.length) return ''
  const listed = shared.slice(0, MAX_SHARED_LISTED).map(({ email, keys }) => `${email} (${keys.map((key) => shortKeyId(key.fingerprint)).join(', ')})`)
  const more = shared.length - listed.length
  return t('pgpKeyShared', { list: listed.join('; ') + (more > 0 ? `; +${more}` : '') })
}

/** The composer's line for a recipient that has several keys: which keys, and that all get the message. */
export function manyKeysText({ email, keys }, t) {
  return t('pgpRecipientManyKeys', { email, count: keys.length, keys: keys.map((key) => shortKeyId(key.fingerprint)).join(', ') })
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
 * What to add under a signature whose key is not in good standing now (review L2),
 * or `null` when there is nothing to add. The status of the signature itself is
 * not changed by it: a key retired by its owner or expired since still verifies
 * what it signed before, but the reader should be told.
 *
 * @param {{ signerKey?: { revoked: boolean, expired: boolean, expiresAt: string } } | null} signature
 *   a signature summary (see `decryptMessage`)
 * @param {(key: string, params?: object) => string} t the vue-i18n translate function
 * @param {(time: string) => string} formatDate how a date is shown to the reader
 * @returns {{ tone: 'warning' | 'danger', text: string } | null}
 */
export function signerKeyNote(signature, t, formatDate) {
  const problem = signature?.signerKey
  if (!problem) return null
  if (problem.revoked) return { tone: 'danger', text: t('pgpSigKeyRevoked') }
  if (problem.expired) return { tone: 'warning', text: t('pgpSigKeyExpired', { date: formatDate(problem.expiresAt) }) }
  return null
}

/**
 * The line under an attachment's name: how it stands against the signature on the
 * text of its mail (see `attachmentTrust`), or `null` when there is nothing to add.
 *
 * @param {string | null} trust one of `ATTACHMENT_TRUST`
 * @param {{ email?: string, vouched?: boolean, signerKey?: object | null, formatDate?: Function }} context
 *   `email`: the sender; `vouched`: the text carries a valid signature;
 *   `signerKey`: what is wrong with the key that signed the file, if anything (see
 *   `signerKeyNote`; `formatDate` shows its date)
 * @param {(key: string, params?: object) => string} t the vue-i18n translate function
 * @returns {{ tone: 'ok' | 'warning' | 'danger' | 'muted', text: string } | null}
 */
export function attachmentTrustLine(trust, { email = '', vouched = false, signerKey = null, formatDate = String } = {}, t) {
  switch (trust) {
    case ATTACHMENT_TRUST.SIGNED: {
      const note = signerKeyNote({ signerKey }, t, formatDate)
      const text = t('pgpSigValid', { email })
      return note ? { tone: note.tone, text: `${text}. ${note.text}` } : { tone: 'ok', text }
    }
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
