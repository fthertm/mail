/**
 * Turn a composed mail into the payload that is sent when it has to be
 * encrypted and/or signed.
 *
 * The Worker sends structured fields (text, html, attachments), not raw MIME, so
 * PGP mail is *inline* PGP: the whole body is one armored block in the plain-text
 * part and the HTML part is empty. This module does the browser-side work —
 * choosing keys, encrypting, signing — and returns just the fields that replace
 * the editor's own: `{ text, attachments }`.
 *
 * Design rules:
 *  - No partial encryption. If any recipient has no usable key, nothing is sent.
 *    A mail that silently leaves one reader out (or goes to them in the clear)
 *    is worse than one that does not go at all.
 *  - An address with more than one usable key gets all of them, but only after
 *    the user has seen the keys (`confirmKeys`).
 *  - The sender is always among the recipients, so the copy kept in Sent can be
 *    read; Bcc recipients are added with hidden key IDs.
 *  - Signing happens inside the encryption (the signature is not visible to
 *    anyone who can not decrypt), and signing alone clear-signs the text.
 *  - The subject and the addresses are NOT encrypted — they are what mail
 *    delivery needs. Attachments are encrypted when the mail is.
 */
import {
  PGP_ERROR,
  PgpError,
  encryptBytes,
  encryptText,
  normalizeKeyEmail,
  signText,
} from '@/utils/pgp.js'

/** Mirrors `MAIL_LIMITS.MAX_OUTBOUND_BODY_BYTES` in the Worker. */
export const PGP_MAX_BODY_BYTES = 1024 * 1024

export function base64ToBytes(base64) {
  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index)
  return bytes
}

export function bytesToBase64(bytes) {
  let binary = ''
  const chunk = 0x8000
  for (let index = 0; index < bytes.length; index += chunk) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunk))
  }
  return btoa(binary)
}

/** The distinct, lower-cased addresses of a message, in the order they were given. */
export function allRecipientAddresses({ to = [], cc = [], bcc = [] } = {}) {
  return [...new Set([...to, ...cc, ...bcc].map(normalizeKeyEmail).filter(Boolean))]
}

/**
 * What stops a message from being encrypted, per recipient.
 *
 * @param {Record<string, { state: string, reason?: string }>} status the result
 *   of the store's `recipientStatus`
 * @param {string[]} [wanted] every address the message goes to. An address the
 *   store did not answer for (it is not a valid mailbox, so there is no key to
 *   look up) counts as missing: it must never be left out of the encryption
 *   without anyone noticing.
 * @returns {Array<{ email: string, state: string, reason?: string }>}
 */
export function recipientProblems(status, wanted = Object.keys(status || {})) {
  return wanted
    .map((email) => [email, status?.[email]])
    .filter(([, entry]) => entry?.state !== 'ready')
    .map(([email, entry]) => ({ email, state: entry?.state || 'missing', reason: entry?.reason }))
}

/**
 * The recipients that have more than one usable key. The message goes to every
 * one of them (see `confirmAmbiguousKeys`), so the composer says so before the
 * user presses Send (review L1).
 *
 * @param {Record<string, { state: string, candidates?: Array<{ fingerprint: string, kind: string, createTime: string }> }>} status
 *   the result of the store's `recipientStatus`
 * @returns {Array<{ email: string, keys: Array<{ fingerprint: string, kind: string, createTime: string }> }>}
 */
export function recipientMultiKeys(status) {
  return Object.entries(status || {})
    .filter(([, entry]) => entry?.state === 'ready' && (entry.candidates?.length || 0) > 1)
    .map(([email, entry]) => ({ email, keys: entry.candidates }))
}

/**
 * Pick which of the user's own keys belongs to a sender address: an unlocked one
 * when there is one (no passphrase needed), otherwise the newest.
 */
function ownKeysForSender(store, fromEmail) {
  const keys = store.ownKeysFor(fromEmail)
  if (!keys.length) throw new PgpError(PGP_ERROR.NO_SENDER_KEY, { detail: { email: normalizeKeyEmail(fromEmail) } })
  return [...keys].sort((a, b) => Number(store.isUnlocked(b.fingerprint)) - Number(store.isUnlocked(a.fingerprint)))
}

/**
 * @param {object} options
 * @param {boolean} options.encrypt
 * @param {boolean} options.sign
 * @param {string} options.fromEmail the address the mail is sent from
 * @param {string[]} options.to
 * @param {string[]} [options.cc]
 * @param {string[]} [options.bcc]
 * @param {string} options.text the plain-text body (see `htmlToMailText`)
 * @param {Array<{ content: string, filename: string, size: number, contentType: string }>} [options.attachments]
 *   base64 attachments as the composer holds them
 * @param {object} options.store the PGP store (`usePgpStore()`)
 * @param {(ambiguous: Array<{ email: string, keys: Array<{ fingerprint: string, createTime: string }> }>) => Promise<boolean>} [options.confirmKeys]
 *   asked once for the recipients that have more than one usable key, before
 *   anything is encrypted: the message goes to every one of those keys, so each
 *   key's holder can read it. It resolves `false` to stop. Without it, such a
 *   message is not prepared at all.
 * @returns {Promise<{ text: string, attachments: object[], encrypted: boolean, signed: boolean, recipientKeys: string[] }>}
 *   `recipientKeys` are the public keys the message was encrypted to (empty when
 *   it was only signed); callers use them to recognise an unchanged re-send.
 * @throws {PgpError} `CANCELLED` when the user dismisses the passphrase prompt
 *   or declines the keys, otherwise a code from PGP_ERROR
 */
export async function preparePgpMessage({
  encrypt,
  sign,
  fromEmail,
  to,
  cc = [],
  bcc = [],
  text,
  attachments = [],
  store,
  confirmKeys = null,
}) {
  if (!encrypt && !sign) throw new Error('preparePgpMessage needs encrypt and/or sign')
  if (!String(text ?? '').trim()) throw new PgpError(PGP_ERROR.EMPTY_TEXT)

  await store.load()
  const senderKeys = ownKeysForSender(store, fromEmail)

  // Recipients first: a missing key is a problem the user can see before being
  // asked for a passphrase.
  let recipientKeys = []
  if (encrypt) {
    const wanted = allRecipientAddresses({ to, cc, bcc })
    const status = await store.recipientStatus(wanted)
    const problems = recipientProblems(status, wanted)
    if (problems.length) throw new PgpError(PGP_ERROR.RECIPIENTS_NOT_READY, { detail: { problems } })
    await confirmAmbiguousKeys({ wanted, status, store, confirmKeys })
    recipientKeys = wanted.flatMap((email) => status[email].keys)
  }

  let signingKey = null
  if (sign) {
    const unlocked = await store.ensureUnlocked({ fingerprints: senderKeys.map((key) => key.fingerprint) })
    signingKey = unlocked[0].key
  }

  if (!encrypt) {
    const signed = await signText({ text, signingKey })
    assertBodySize(signed)
    return { text: signed, attachments, encrypted: false, signed: true, recipientKeys: [] }
  }

  // The sender's own key, so the Sent copy stays readable: the unlocked key
  // when signing (derived from the private key, not taken from the server),
  // otherwise the stored public key.
  const selfKey = signingKey || senderKeys[0].publicKey
  const publicKeys = [...recipientKeys, selfKey]
  const wildcard = bcc.length > 0

  const armored = await encryptText({ text, publicKeys, signingKey, wildcard })
  assertBodySize(armored)

  const encryptedAttachments = []
  for (const attachment of attachments) {
    const encrypted = await encryptBytes({
      data: base64ToBytes(attachment.content),
      filename: attachment.filename,
      publicKeys,
      signingKey,
      wildcard,
    })
    encryptedAttachments.push({
      filename: `${attachment.filename}.pgp`,
      contentType: 'application/octet-stream',
      size: encrypted.length,
      content: bytesToBase64(encrypted),
    })
  }

  store.touch()
  return { text: armored, attachments: encryptedAttachments, encrypted: true, signed: Boolean(signingKey), recipientKeys }
}

function assertBodySize(text) {
  if (new TextEncoder().encode(text).length > PGP_MAX_BODY_BYTES) throw new PgpError(PGP_ERROR.BODY_TOO_LARGE)
}

/**
 * An address with several usable keys gets all of them. That is right for
 * someone who has an old and a new key, and it is also what a key slipped into
 * the directory under their address looks like — so the user is shown the keys
 * and decides before anything is encrypted. The answer is remembered for the
 * session, for exactly that set of keys: a key added later asks again.
 */
async function confirmAmbiguousKeys({ wanted, status, store, confirmKeys }) {
  const ambiguous = wanted
    .map((email) => ({ email, keys: status[email].candidates || [] }))
    .filter(({ email, keys }) => keys.length > 1 && !store.isKeySetConfirmed(email, keys.map((key) => key.fingerprint)))
  if (!ambiguous.length) return
  if (!confirmKeys || !(await confirmKeys(ambiguous))) throw new PgpError(PGP_ERROR.CANCELLED)
  for (const { email, keys } of ambiguous) {
    store.rememberKeySet(
      email,
      keys.map((key) => key.fingerprint),
    )
  }
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

/**
 * A digest of everything that decides what `preparePgpMessage` produces, other
 * than the keys: the options, the sender, the recipients, the text and the
 * attachments' bytes. The composer keeps the prepared message under this digest,
 * so sending the very same message again (after a failed attempt, say) reuses it
 * instead of encrypting anew. A new encryption is never byte-identical to the
 * last, and the Worker answers a repeated idempotency key with a different body
 * by refusing it.
 */
export async function pgpInputDigest({ encrypt, sign, fromEmail, to = [], cc = [], bcc = [], text = '', attachments = [] }) {
  const normalize = (list) => list.map(normalizeKeyEmail)
  const files = []
  for (const attachment of attachments) {
    files.push([attachment.filename, attachment.contentType, attachment.size, await sha256Hex(attachment.content)])
  }
  return sha256Hex(
    JSON.stringify([Boolean(encrypt), Boolean(sign), normalizeKeyEmail(fromEmail), normalize(to), normalize(cc), normalize(bcc), text, files]),
  )
}
