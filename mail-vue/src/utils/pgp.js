/**
 * OpenPGP helpers (browser side).
 *
 * Every cryptographic operation of the PGP feature happens here, in the user's
 * browser. The Worker only stores armored keys it can not read (see
 * `mail-worker/src/service/pgp-key-service.js`), so it never sees a passphrase
 * or a usable private key.
 *
 * This module is stateless on purpose: it never keeps an unlocked key. The Pinia
 * store (`store/pgp.js`) owns those and wipes them on lock and on logout.
 *
 * Failures are `PgpError`s whose `code` is an i18n key — the same convention as
 * `compose-validate.js` — so this file stays free of the translation layer and
 * the UI decides how to word them.
 *
 * OpenPGP.js is large, so it is imported lazily: it only loads once the user
 * opens the key manager, composes an encrypted/signed mail or reads a PGP mail.
 */

/** Shortest passphrase accepted for a stored private key (the backup lives in D1). */
export const PGP_MIN_PASSPHRASE_LENGTH = 10

/** Mirrors the Worker's per-key address cap (`PGP_LIMITS.MAX_KEY_EMAILS`). */
export const PGP_MAX_KEY_EMAILS = 20

/**
 * Mirrors the Worker's cap on an armored public key (`PGP_LIMITS.MAX_PUBLIC_KEY_CHARS`).
 * A key is 1-7 KiB (third-party certifications are dropped before it is uploaded,
 * see `describeKey`); only a photo or hundreds of user IDs make one larger.
 */
export const PGP_MAX_PUBLIC_KEY_CHARS = 64 * 1024

// Strongest iterated-S2K count RFC 4880 can express (~65 MB hashed per try). The
// private key is a backup stored server-side, so make guessing it as slow as the
// format allows. Argon2 would be stronger still, but it needs WebAssembly and
// the app's CSP does not allow `wasm-unsafe-eval`.
const S2K_ITERATION_COUNT_BYTE = 255

// Refuse to parse absurd pastes. A key (even with many certifications) is far
// below this; the Worker caps what it stores much lower.
const MAX_KEY_INPUT_CHARS = 1024 * 1024

// Hard line limit of RFC 5322 is 998 octets; stay well below it when a text has
// to survive a signature (see `wrapLongLines`).
const MAX_SIGNED_LINE_OCTETS = 900

// A message of a few KB can be built to expand to gigabytes (compression), and
// the reader pays for it in memory and time. OpenPGP.js stops as soon as the
// *decompressed* data passes the limit it is given:
//  - text: a mail body. The composer sends at most 1 MiB (`PGP_MAX_BODY_BYTES`).
//  - file: an encrypted attachment, or the encrypted part of a PGP/MIME mail (a
//    MIME entity that holds the attachments). The Worker takes at most 25 MiB for
//    a whole mail (`MAIL_LIMITS.MAX_RAW_INBOUND_BYTES`); the limit leaves room for
//    a sender whose own compression saved a lot.
export const PGP_MAX_TEXT_BYTES = 8 * 1024 * 1024
export const PGP_MAX_FILE_BYTES = 64 * 1024 * 1024

export const PGP_ERROR = Object.freeze({
  LOAD_FAILED: 'pgpErrLoadFailed',
  KEY_PARSE: 'pgpErrKeyParse',
  KEY_MULTIPLE: 'pgpErrKeyMultiple',
  KEY_NOT_PUBLIC: 'pgpErrKeyNotPublic',
  KEY_NOT_PRIVATE: 'pgpErrKeyNotPrivate',
  KEY_EXPIRED: 'pgpErrKeyExpired',
  KEY_REVOKED: 'pgpErrKeyRevoked',
  KEY_NO_ENCRYPTION: 'pgpErrKeyNoEncryption',
  KEY_NO_SIGNING: 'pgpErrKeyNoSigning',
  KEY_NO_EMAIL: 'pgpErrKeyNoEmail',
  KEY_PROTECTION_UNSUPPORTED: 'pgpErrKeyProtection',
  KEY_NO_SECRET: 'pgpErrKeyNoSecret',
  KEY_MISMATCH: 'pgpErrKeyMismatch',
  KEY_TOO_LARGE: 'pgpErrKeyTooLarge',
  KEY_PROTECT_FAILED: 'pgpErrKeyProtectFailed',
  KEY_UNLOCK_FAILED: 'pgpErrKeyUnlockFailed',
  KEY_LOCKED: 'pgpErrKeyLocked',
  GENERATE_FAILED: 'pgpErrGenerateFailed',
  EMAIL_INVALID: 'pgpErrEmailInvalid',
  PASSPHRASE_SHORT: 'pgpErrPassphraseShort',
  PASSPHRASE_WRONG: 'pgpErrPassphraseWrong',
  PASSPHRASE_REQUIRED: 'pgpErrPassphraseRequired',
  NO_RECIPIENT_KEY: 'pgpErrNoRecipientKey',
  RECIPIENT_KEY_UNUSABLE: 'pgpErrRecipientKey',
  ENCRYPT_FAILED: 'pgpErrEncryptFailed',
  SIGN_FAILED: 'pgpErrSignFailed',
  MESSAGE_PARSE: 'pgpErrMessageParse',
  NOT_FOR_YOU: 'pgpErrNotForYou',
  DECRYPT_FAILED: 'pgpErrDecryptFailed',
  MESSAGE_DAMAGED: 'pgpErrMessageDamaged',
  MESSAGE_TOO_LARGE: 'pgpErrMessageTooLarge',
  NO_OWN_KEY: 'pgpErrNoOwnKey',
  NO_SENDER_KEY: 'pgpErrNoSenderKey',
  RECIPIENTS_NOT_READY: 'pgpErrRecipientsNotReady',
  BODY_TOO_LARGE: 'pgpErrBodyTooLarge',
  EMPTY_TEXT: 'pgpErrEmptyText',
  CANCELLED: 'pgpErrCancelled',
  SERVER_CONFLICT: 'pgpErrServerConflict',
  SERVER_FAILED: 'pgpErrServerFailed',
})

export const SIGNATURE_STATUS = Object.freeze({
  VALID: 'valid',
  INVALID: 'invalid',
  UNKNOWN: 'unknown',
  NONE: 'none',
})

export class PgpError extends Error {
  /**
   * @param {string} code one of PGP_ERROR (an i18n key)
   * @param {{ cause?: unknown, detail?: unknown }} [extra] `cause` is the
   *   underlying library error (for debugging only, never shown), `detail`
   *   carries data the UI may interpolate (for example the offending recipient).
   */
  constructor(code, { cause, detail } = {}) {
    super(code)
    this.name = 'PgpError'
    this.code = code
    if (cause !== undefined) this.cause = cause
    if (detail !== undefined) this.detail = detail
  }
}

/* ------------------------------------------------------------------------ */
/* Library loading                                                           */
/* ------------------------------------------------------------------------ */

let loading = null

/** Load OpenPGP.js once. A failed load (offline, blocked chunk) can be retried. */
export function loadOpenPgp() {
  if (!loading) {
    loading = import('openpgp')
      .then((module) => (typeof module.readKey === 'function' ? module : module.default))
      .catch((cause) => {
        loading = null
        throw new PgpError(PGP_ERROR.LOAD_FAILED, { cause })
      })
  }
  return loading
}

/* ------------------------------------------------------------------------ */
/* Small pure helpers                                                        */
/* ------------------------------------------------------------------------ */

const CONTROL = /[\u0000-\u001F\u007F-\u009F]/u
const ADDRESS_SPECIALS = /[\s<>(),;:\\"[\]]/u

export function normalizeKeyEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : ''
}

/**
 * Same rules as the Worker's `isMailbox()`. An address the Worker would reject
 * must never be sent as key metadata, or one odd user ID would make the whole
 * key un-importable.
 */
export function isKeyEmail(value) {
  if (typeof value !== 'string' || CONTROL.test(value) || value !== value.trim() || value.length > 254) return false
  const at = value.lastIndexOf('@')
  if (at < 1 || at !== value.indexOf('@') || at > 64 || at === value.length - 1) return false
  const local = value.slice(0, at)
  const domain = value.slice(at + 1)
  return (
    !ADDRESS_SPECIALS.test(local) &&
    !ADDRESS_SPECIALS.test(domain) &&
    domain.includes('.') &&
    !domain.startsWith('.') &&
    !domain.endsWith('.')
  )
}

/** `ABCD1234…` → `ABCD 1234 …` for display and out-of-band comparison. */
export function formatFingerprint(fingerprint) {
  const hex = String(fingerprint || '').replace(/\s+/g, '').toUpperCase()
  return hex.replace(/(.{4})(?=.)/g, '$1 ')
}

/** The 16 hex digits people usually call the "long key ID". */
export function shortKeyId(fingerprint) {
  return String(fingerprint || '').replace(/\s+/g, '').toUpperCase().slice(-16)
}

const fingerprintId = (value) => String(value ?? '').replace(/\s+/g, '').toUpperCase()

/**
 * Which keys carry each address: lower-cased address → the keys, each once, as
 * `{ fingerprint, kind }`. Built once for a whole list, so that asking about
 * every key in it (`sharedAddresses`) stays linear in the number of addresses.
 *
 * @param {Array<{ fingerprint: string, kind?: string, emails: string[] }>} stored
 */
export function addressOwners(stored) {
  const owners = new Map()
  for (const key of stored || []) {
    const fingerprint = fingerprintId(key?.fingerprint)
    if (!fingerprint) continue
    for (const raw of key.emails || []) {
      const email = normalizeKeyEmail(raw)
      if (!email) continue
      const list = owners.get(email) || []
      if (!list.some((owner) => owner.fingerprint === fingerprint)) list.push({ fingerprint, kind: key.kind || '' })
      owners.set(email, list)
    }
  }
  return owners
}

/**
 * The addresses of a key that other keys carry as well (review L1).
 *
 * Mail to an address is encrypted to every usable key that carries it, and any
 * of those keys can sign as it. A key that claims an address another stored key
 * already has is how one person's key ends up under someone else's name, so the
 * user is shown it before the key is added and in the key manager afterwards.
 *
 * @param {string[]} emails the key's own addresses
 * @param {string} fingerprint the key's fingerprint: a stored copy of the same
 *   key is not "another key"
 * @param {Map<string, Array<{ fingerprint: string, kind: string }>>} owners see `addressOwners`
 * @returns {Array<{ email: string, keys: Array<{ fingerprint: string, kind: string }> }>}
 *   one entry per shared address, in the order of `emails`
 */
export function sharedAddresses(emails, fingerprint, owners) {
  const self = fingerprintId(fingerprint)
  const shared = []
  for (const raw of emails || []) {
    const email = normalizeKeyEmail(raw)
    if (!email || shared.some((entry) => entry.email === email)) continue
    const others = (owners?.get(email) || []).filter((owner) => owner.fingerprint !== self)
    if (others.length) shared.push({ email, keys: others })
  }
  return shared
}

const CURVE_LABEL = {
  ed25519Legacy: 'Ed25519',
  curve25519Legacy: 'Curve25519',
  nistP256: 'NIST P-256',
  nistP384: 'NIST P-384',
  nistP521: 'NIST P-521',
  secp256k1: 'secp256k1',
  brainpoolP256r1: 'Brainpool P-256',
  brainpoolP384r1: 'Brainpool P-384',
  brainpoolP512r1: 'Brainpool P-512',
}

function algorithmLabel({ algorithm = '', bits, curve } = {}) {
  if (algorithm.startsWith('rsa')) return `RSA ${bits || ''}`.trim()
  if (algorithm === 'eddsaLegacy' || algorithm === 'ed25519') return 'Ed25519'
  if (algorithm === 'ed448') return 'Ed448'
  if (curve) return CURVE_LABEL[curve] || curve
  return algorithm
}

// A display name goes into the key's user ID, which the OpenPGP.js parser
// treats as an RFC 2822 address: angle brackets, quotes and parentheses would
// change how it is read.
function cleanUserName(value) {
  return String(value ?? '')
    .replace(/[<>()"\\\u0000-\u001F\u007F-\u009F]/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim()
    .slice(0, 100)
}

function assertPassphrase(passphrase) {
  if (typeof passphrase !== 'string' || [...passphrase].length < PGP_MIN_PASSPHRASE_LENGTH) {
    throw new PgpError(PGP_ERROR.PASSPHRASE_SHORT)
  }
}

/**
 * Break lines that are too long for a signed plain-text mail.
 *
 * A cleartext signature covers the text byte for byte, but a mail path that
 * hits the 998-octet line limit may fold the line and silently invalidate it.
 * Only the rare oversized line is touched, and it is broken at a space when it
 * can be, so the text still reads naturally.
 */
export function wrapLongLines(text, maxOctets = MAX_SIGNED_LINE_OCTETS) {
  const encoder = new TextEncoder()
  return String(text ?? '')
    .split('\n')
    .map((line) => (encoder.encode(line).length <= maxOctets ? line : wrapOneLine(line, maxOctets)))
    .join('\n')
}

/** UTF-8 length of one code point, as TextEncoder would write it (a lone surrogate becomes U+FFFD). */
function utf8Length(point) {
  const code = point.codePointAt(0)
  return code <= 0x7f ? 1 : code <= 0x7ff ? 2 : code <= 0xffff ? 3 : 4
}

// One pass over the line: the line is split into code points once and every cut
// continues where the last one stopped. (Re-splitting the remainder for each cut
// made a single 1 MiB line take seconds, on the main thread, while signing.)
function wrapOneLine(line, maxOctets) {
  const points = [...line]
  const sizes = points.map(utf8Length)
  let remaining = sizes.reduce((sum, size) => sum + size, 0)
  const out = []
  let start = 0
  while (remaining > maxOctets) {
    // Longest run of code points that still fits.
    let size = 0
    let count = 0
    while (start + count < points.length && size + sizes[start + count] <= maxOctets) {
      size += sizes[start + count]
      count += 1
    }
    if (count === 0) count = 1 // a limit smaller than one character must still make progress
    let cut = count
    let space = -1
    for (let index = start + count - 1; index >= start; index -= 1) {
      if (points[index] === ' ') {
        space = index - start
        break
      }
    }
    if (space > count / 2) cut = space + 1 // keep the break after the space
    out.push(points.slice(start, start + cut).join('').trimEnd())
    for (let index = start; index < start + cut; index += 1) remaining -= sizes[index]
    start += cut
  }
  if (start < points.length) out.push(points.slice(start).join(''))
  return out.join('\n')
}

/* ------------------------------------------------------------------------ */
/* Armor scanning (no OpenPGP.js needed)                                     */
/* ------------------------------------------------------------------------ */

const BEGIN_MESSAGE = /^-----BEGIN PGP MESSAGE-----[ \t]*$/
const END_MESSAGE = /^-----END PGP MESSAGE-----[ \t]*$/
const BEGIN_SIGNED = /^-----BEGIN PGP SIGNED MESSAGE-----[ \t]*$/
const END_SIGNATURE = /^-----END PGP SIGNATURE-----[ \t]*$/
const ANY_BEGIN = /^-----BEGIN PGP /
const BEGIN_SIGNATURE = /^-----BEGIN PGP SIGNATURE-----[ \t]*$/

/**
 * Find the first inline PGP block of a text body.
 *
 * The scan is line based and anchored at the start of a line, so a quoted copy
 * (`> -----BEGIN…`) and a dash-escaped line inside a signed text
 * (`- -----BEGIN…`) are never mistaken for a block.
 *
 * Lines of an encrypted block are trimmed: armor ignores whitespace, and
 * HTML-to-text conversion likes to add it. The lines of a signed block keep
 * their leading whitespace (it is part of the signed text); only trailing
 * whitespace goes, which OpenPGP.js canonicalizes away anyway.
 *
 * @returns {{ kind: 'message'|'signed', armored: string, before: string, after: string } | null}
 */
export function findPgpBlock(text) {
  if (typeof text !== 'string' || !text.includes('-----BEGIN PGP')) return null
  const lines = text.replace(/\r\n?/g, '\n').split('\n')

  for (let start = 0; start < lines.length; start += 1) {
    const head = lines[start].trimEnd()
    const kind = BEGIN_MESSAGE.test(head) ? 'message' : BEGIN_SIGNED.test(head) ? 'signed' : null
    if (!kind) continue

    const isEnd = kind === 'message' ? END_MESSAGE : END_SIGNATURE
    let end = -1
    let interrupted = -1
    for (let i = start + 1; i < lines.length; i += 1) {
      const line = lines[i].trimEnd()
      if (isEnd.test(line)) {
        end = i
        break
      }
      // Another armor header before the end line: this block was cut short. (A
      // signed block legitimately contains its own SIGNATURE header.)
      if (ANY_BEGIN.test(line) && !(kind === 'signed' && BEGIN_SIGNATURE.test(line))) {
        interrupted = i
        break
      }
    }
    // An unterminated block is not a block; resume the scan where it was cut
    // off, so a complete block after it is still found.
    if (end === -1) {
      if (interrupted !== -1) start = interrupted - 1
      continue
    }

    const body = lines.slice(start, end + 1).map((line) => (kind === 'message' ? line.trim() : line.trimEnd()))
    return {
      kind,
      armored: body.join('\n'),
      before: lines.slice(0, start).join('\n').trim(),
      after: lines.slice(end + 1).join('\n').trim(),
    }
  }
  return null
}

/**
 * The readable text of a clear-signed block, without the armor: for quoting a
 * signed mail in a reply, where the signature would only be noise. This does NOT
 * verify anything — it is the text as written, with dash-escaping undone.
 */
export function clearsignedBody(armored) {
  const lines = String(armored ?? '').replace(/\r\n?/g, '\n').split('\n')
  const begin = lines.findIndex((line) => BEGIN_SIGNED.test(line.trimEnd()))
  if (begin === -1) return ''
  // Armor headers (Hash: …) end at the first blank line.
  let start = begin + 1
  while (start < lines.length && lines[start].trim() !== '') start += 1
  start += 1
  let end = start
  while (end < lines.length && !BEGIN_SIGNATURE.test(lines[end].trimEnd())) end += 1
  return lines
    .slice(start, end)
    .map((line) => (line.startsWith('- ') ? line.slice(2) : line).trimEnd())
    .join('\n')
    .trim()
}

const KEY_BLOCK = /-----BEGIN PGP (PUBLIC|PRIVATE) KEY BLOCK-----[\s\S]*?-----END PGP \1 KEY BLOCK-----/g

/** Exactly one armored key block out of whatever the user pasted or dropped. */
function extractKeyBlock(input) {
  const text = String(input ?? '').replace(/\r\n?/g, '\n')
  if (!text.trim() || text.length > MAX_KEY_INPUT_CHARS) throw new PgpError(PGP_ERROR.KEY_PARSE)
  const blocks = [...text.matchAll(KEY_BLOCK)]
  if (blocks.length === 0) throw new PgpError(PGP_ERROR.KEY_PARSE)
  if (blocks.length > 1) throw new PgpError(PGP_ERROR.KEY_MULTIPLE)
  return { type: blocks[0][1] === 'PRIVATE' ? 'private' : 'public', armored: blocks[0][0] }
}

/* ------------------------------------------------------------------------ */
/* Key parsing and description                                               */
/* ------------------------------------------------------------------------ */

async function readSingleKey(openpgp, input, expected) {
  const { type, armored } = extractKeyBlock(input)
  if (expected === 'public' && type !== 'public') throw new PgpError(PGP_ERROR.KEY_NOT_PUBLIC)
  if (expected === 'private' && type !== 'private') throw new PgpError(PGP_ERROR.KEY_NOT_PRIVATE)

  let keys
  try {
    keys = await openpgp.readKeys({ armoredKeys: armored })
  } catch (cause) {
    throw new PgpError(PGP_ERROR.KEY_PARSE, { cause })
  }
  // One block may still hold several concatenated keys; `readKey` would quietly
  // keep only the first, so the count is checked here.
  if (keys.length > 1) throw new PgpError(PGP_ERROR.KEY_MULTIPLE)
  if (keys.length === 0) throw new PgpError(PGP_ERROR.KEY_PARSE)
  return keys[0]
}

// Only addresses from user IDs whose self-certification is valid (not revoked,
// not expired) are recorded as lookup metadata for the key.
async function collectUserIds(key) {
  const userIds = []
  const emails = []
  for (const user of key.users) {
    const packet = user.userID
    if (!packet) continue // a photo / attribute packet, not an identity
    try {
      await user.verify()
    } catch {
      continue
    }
    userIds.push(packet.userID)
    const email = normalizeKeyEmail(packet.email)
    if (isKeyEmail(email) && !emails.includes(email)) emails.push(email)
  }
  return { userIds: userIds.slice(0, PGP_MAX_KEY_EMAILS), emails: emails.slice(0, PGP_MAX_KEY_EMAILS) }
}

/**
 * Facts about one key, JSON-serializable.
 *
 * `publicKey` is the armored public part with third-party certifications
 * removed: they are irrelevant for encrypting or verifying, and a key with
 * thousands of them would exceed what the Worker stores.
 */
async function describeKey(key) {
  const publicPart = key.toPublic()
  publicPart.users.forEach((user) => {
    user.otherCertifications = []
  })

  let expiry
  try {
    expiry = await key.getExpirationTime()
  } catch (cause) {
    // No valid self-certified user ID at all: the key can not be used.
    throw new PgpError(PGP_ERROR.KEY_PARSE, { cause })
  }
  const expiresAt = expiry instanceof Date ? expiry : null
  const { userIds, emails } = await collectUserIds(key)
  const fingerprint = key.getFingerprint().toUpperCase()

  return {
    fingerprint,
    keyId: shortKeyId(fingerprint),
    emails,
    userIds,
    algorithm: algorithmLabel(key.getAlgorithmInfo()),
    createdAt: key.getCreationTime().toISOString(),
    expiresAt: expiresAt ? expiresAt.toISOString() : null,
    expired: Boolean(expiresAt && expiresAt.getTime() <= Date.now()),
    revoked: await key.isRevoked().catch(() => false),
    canEncrypt: await key.getEncryptionKey().then(() => true, () => false),
    canSign: await key.getSigningKey().then(() => true, () => false),
    publicKey: publicPart.armor(),
  }
}

/** Read and describe one public key. Does not judge whether it may be imported. */
export async function describePublicKey(input) {
  const openpgp = await loadOpenPgp()
  return describeKey(await readSingleKey(openpgp, input, 'public'))
}

/**
 * What a key the Worker stored really is, read from the armor itself.
 *
 * The Worker keeps a fingerprint and a list of addresses beside every key, but
 * it can not read the key, and a faulty or compromised Worker can put anything
 * in those columns. Whatever the app decides with — which key belongs to an
 * address, which fingerprint the user is shown and compares out of band — is
 * therefore taken from here, never from the columns.
 *
 * It accepts a public key and a (passphrase-protected) private key: the public
 * part of a private key can be read without the passphrase. It is lenient on
 * purpose: a key whose user IDs have all expired still has a fingerprint, still
 * verifies old signatures and still decrypts old mail, so that is no error. The
 * addresses are those of the user IDs whose self-certification is valid now.
 *
 * @param {string} armored one armored key block
 * @returns {Promise<(object & { type: 'public' | 'private' }) | null>} the facts
 *   of `describeKey` (`fingerprint`, `emails`, `publicKey`, `canEncrypt`,
 *   `revoked`, `expired`, …) and the kind of block, or `null` when the input is
 *   not exactly one readable key
 * @throws {PgpError} `LOAD_FAILED` when OpenPGP.js itself can not be loaded —
 *   that says nothing about the key
 */
export async function readStoredKey(armored) {
  const openpgp = await loadOpenPgp()
  try {
    const { type } = extractKeyBlock(armored)
    const key = await readSingleKey(openpgp, armored, type)
    return { ...(await describeKey(key)), type }
  } catch {
    return null
  }
}

/**
 * Validate a correspondent's key for the contact directory.
 *
 * A private key is refused (it would be pasted by mistake and must never reach
 * the server in that role), as is a key with no usable address. An expired key
 * is accepted — the sender may renew it later — and the caller warns about it.
 * A revoked key is refused unless `acceptRevoked` is set: the store sets it to
 * take the revocation of a key it already holds, which is how the owner tells
 * everyone to stop using it (review L2).
 *
 * @param {string} input an armored public key
 * @param {{ acceptRevoked?: boolean }} [options]
 */
export async function importPublicKey(input, { acceptRevoked = false } = {}) {
  const info = await describePublicKey(input)
  if (info.revoked && !acceptRevoked) throw new PgpError(PGP_ERROR.KEY_REVOKED)
  if (!info.emails.length) throw new PgpError(PGP_ERROR.KEY_NO_EMAIL)
  // A revoked key can neither encrypt nor sign any more: it is kept to say so.
  if (!info.canEncrypt && !info.canSign && !info.expired && !info.revoked) throw new PgpError(PGP_ERROR.KEY_NO_ENCRYPTION)
  return info
}

/**
 * What a `/pgp/add` request carries for a key.
 *
 * A key the Worker would refuse for its size is refused here, with a message that
 * says what to do, instead of a failed request the user can only retry.
 */
export function toKeyPayload(info, kind, privateKey = '') {
  if (info.publicKey.length > PGP_MAX_PUBLIC_KEY_CHARS) throw new PgpError(PGP_ERROR.KEY_TOO_LARGE)
  const payload = { kind, fingerprint: info.fingerprint, emails: info.emails, publicKey: info.publicKey }
  if (kind === 'own') payload.privateKey = privateKey
  return payload
}

/* ------------------------------------------------------------------------ */
/* Own keys: generate, import, unlock, re-protect                            */
/* ------------------------------------------------------------------------ */

function secretPackets(key) {
  return [key.keyPacket, ...key.subkeys.map((subkey) => subkey.keyPacket)]
}

// GnuPG can export a secret key whose primary key is only a stub ("gnu-dummy",
// the usual layout when the primary key lives offline). The subkeys are what
// decrypts and signs, so a stub is skipped rather than refused.
const isStub = (packet) => packet.s2k?.type === 'gnu-dummy'

function liveSecretPackets(key) {
  return secretPackets(key).filter((packet) => !isStub(packet))
}

function assertUsableSecretMaterial(key) {
  const live = liveSecretPackets(key)
  if (live.length === 0) throw new PgpError(PGP_ERROR.KEY_NO_SECRET)
  // Argon2 needs WebAssembly, which the CSP does not allow. Say so up front
  // instead of failing deep inside the library with an opaque error.
  if (live.some((packet) => packet.s2k?.type === 'argon2')) {
    throw new PgpError(PGP_ERROR.KEY_PROTECTION_UNSUPPORTED)
  }
}

async function decryptPrivateKey(openpgp, key, passphrase) {
  if (typeof passphrase !== 'string' || passphrase === '') throw new PgpError(PGP_ERROR.PASSPHRASE_REQUIRED)
  try {
    return await openpgp.decryptKey({ privateKey: key, passphrase })
  } catch (cause) {
    if (/Incorrect key passphrase/i.test(String(cause?.message))) {
      throw new PgpError(PGP_ERROR.PASSPHRASE_WRONG, { cause })
    }
    throw new PgpError(PGP_ERROR.KEY_UNLOCK_FAILED, { cause })
  }
}

/**
 * Encrypt a decrypted private key under `passphrase` and return its armor.
 *
 * The server can not tell a protected key from a bare one, so this is the
 * last line of defence: the armor is parsed again and every real secret
 * packet must be protected before it is handed back for upload.
 */
async function armorProtected(openpgp, privateKey, passphrase) {
  let armored
  try {
    const protectedKey = await openpgp.encryptKey({
      privateKey,
      passphrase,
      config: { s2kIterationCountByte: S2K_ITERATION_COUNT_BYTE },
    })
    armored = protectedKey.armor()
    const check = await openpgp.readPrivateKeys({ armoredKeys: armored })
    if (check.length !== 1 || liveSecretPackets(check[0]).some((packet) => packet.isDecrypted())) {
      throw new Error('private key is not protected')
    }
  } catch (cause) {
    throw new PgpError(PGP_ERROR.KEY_PROTECT_FAILED, { cause })
  }
  return armored
}

/**
 * Create a key pair for `email`.
 *
 * `ecc` makes a classic (RFC 4880) Ed25519 + Curve25519 key, which GnuPG,
 * Thunderbird and every other client understands; OpenPGP.js's own
 * `curve25519` type would produce RFC 9580 keys that older software rejects.
 * `rsa` makes a 4096-bit key for people who need it.
 *
 * @returns the payload for `/pgp/add` plus the unlocked key (never upload it),
 *   the revocation certificate (offer it for download) and the key facts.
 */
export async function generateOwnKey({ name = '', email, passphrase, algorithm = 'ecc' } = {}) {
  const address = normalizeKeyEmail(email)
  if (!isKeyEmail(address)) throw new PgpError(PGP_ERROR.EMAIL_INVALID)
  assertPassphrase(passphrase)

  const openpgp = await loadOpenPgp()
  const userID = { email: address }
  const displayName = cleanUserName(name)
  if (displayName) userID.name = displayName

  let generated
  try {
    generated = await openpgp.generateKey({
      ...(algorithm === 'rsa' ? { type: 'rsa', rsaBits: 4096 } : { type: 'ecc', curve: 'curve25519Legacy' }),
      userIDs: [userID],
      format: 'object',
    })
  } catch (cause) {
    throw new PgpError(PGP_ERROR.GENERATE_FAILED, { cause })
  }

  const unlocked = generated.privateKey
  const info = await describeKey(unlocked)
  const privateKey = await armorProtected(openpgp, unlocked, passphrase)
  return {
    payload: toKeyPayload(info, 'own', privateKey),
    info,
    unlocked,
    revocationCertificate: generated.revocationCertificate,
  }
}

/**
 * Bring an existing private key (for example exported from GnuPG).
 *
 * The key is always re-protected before it leaves the browser: with
 * `passphrase` if given, otherwise with the passphrase it already had. That
 * makes every stored key use the same WebAssembly-free protection and enforces
 * the minimum passphrase length even for a key that arrived with a weak one or
 * with none.
 */
export async function importOwnKey({ armoredKey, currentPassphrase = '', passphrase = '' } = {}) {
  const openpgp = await loadOpenPgp()
  const key = await readSingleKey(openpgp, armoredKey, 'private')
  assertUsableSecretMaterial(key)

  const live = liveSecretPackets(key)
  const protectedCount = live.filter((packet) => !packet.isDecrypted()).length
  let unlocked = key
  if (protectedCount === live.length) {
    unlocked = await decryptPrivateKey(openpgp, key, currentPassphrase)
  } else if (protectedCount !== 0) {
    // Some packets protected, some not: the library can not unlock that.
    throw new PgpError(PGP_ERROR.KEY_PROTECTION_UNSUPPORTED)
  }

  const next = passphrase || currentPassphrase
  assertPassphrase(next)

  const info = await describeKey(unlocked)
  if (!info.emails.length) throw new PgpError(PGP_ERROR.KEY_NO_EMAIL)
  // Decrypting old mail must keep working with an expired key, so the date is
  // ignored here; what matters is that some key can decrypt at all.
  try {
    await unlocked.getDecryptionKeys(undefined, null)
  } catch (cause) {
    throw new PgpError(PGP_ERROR.KEY_NO_ENCRYPTION, { cause })
  }

  const privateKey = await armorProtected(openpgp, unlocked, next)
  return { payload: toKeyPayload(info, 'own', privateKey), info, unlocked }
}

/**
 * Unlock a stored private key. The returned key object holds secret material:
 * keep it out of reactive state and call `wipeUnlockedKey` when done.
 */
export async function unlockOwnKey({ privateKey, passphrase }) {
  const openpgp = await loadOpenPgp()
  const key = await readSingleKey(openpgp, privateKey, 'private')
  assertUsableSecretMaterial(key)
  return decryptPrivateKey(openpgp, key, passphrase)
}

/** Re-encrypt a stored private key under a new passphrase. */
export async function changeKeyPassphrase({ privateKey, currentPassphrase, newPassphrase }) {
  assertPassphrase(newPassphrase)
  const openpgp = await loadOpenPgp()
  const key = await readSingleKey(openpgp, privateKey, 'private')
  assertUsableSecretMaterial(key)
  const unlocked = await decryptPrivateKey(openpgp, key, currentPassphrase)
  return { privateKey: await armorProtected(openpgp, unlocked, newPassphrase), unlocked }
}

/** Best-effort zeroing of a key's secret parameters (idle lock, logout). */
export function wipeUnlockedKey(key) {
  if (!key) return
  try {
    for (const packet of secretPackets(key)) packet.clearPrivateParams?.()
  } catch {
    // The key object is about to be dropped; failing to scrub it must not block that.
  }
}

/* ------------------------------------------------------------------------ */
/* Encrypting and signing                                                    */
/* ------------------------------------------------------------------------ */

// A recipient may be an armored public key (from the directory) or an OpenPGP.js
// key object (the user's own unlocked key, for the copy kept in Sent).
async function toPublicKeyObject(openpgp, item) {
  if (item && typeof item === 'object' && typeof item.toPublic === 'function') return item.toPublic()
  return readSingleKey(openpgp, item, 'public')
}

async function loadEncryptionKeys(openpgp, publicKeys) {
  const seen = new Set()
  const keys = []
  for (const item of publicKeys || []) {
    const key = await toPublicKeyObject(openpgp, item)
    const fingerprint = key.getFingerprint()
    if (seen.has(fingerprint)) continue
    seen.add(fingerprint)
    try {
      await key.getEncryptionKey()
    } catch (cause) {
      const info = await describeKey(key).catch(() => null)
      throw new PgpError(PGP_ERROR.RECIPIENT_KEY_UNUSABLE, {
        cause,
        detail: {
          fingerprint: fingerprint.toUpperCase(),
          emails: info?.emails || [],
          reason: info?.revoked
            ? PGP_ERROR.KEY_REVOKED
            : info?.expired
              ? PGP_ERROR.KEY_EXPIRED
              : PGP_ERROR.KEY_NO_ENCRYPTION,
        },
      })
    }
    keys.push(key)
  }
  if (!keys.length) throw new PgpError(PGP_ERROR.NO_RECIPIENT_KEY)
  return keys
}

async function assertSigningKey(signingKey) {
  if (!signingKey || !signingKey.isDecrypted?.()) throw new PgpError(PGP_ERROR.KEY_LOCKED)
  try {
    await signingKey.getSigningKey()
  } catch (cause) {
    throw new PgpError(PGP_ERROR.KEY_NO_SIGNING, { cause })
  }
}

/**
 * Whether a public key can receive encrypted mail right now, without throwing.
 * Used by the composer to show a status next to every recipient.
 *
 * @returns {Promise<{ usable: boolean, reason?: string, info?: object }>}
 */
export async function checkEncryptionKey(armoredPublicKey) {
  try {
    const info = await describePublicKey(armoredPublicKey)
    return { ...encryptionVerdict(info), info }
  } catch (error) {
    return { usable: false, reason: error instanceof PgpError ? error.code : PGP_ERROR.KEY_PARSE }
  }
}

/**
 * Whether a described key can receive encrypted mail, and if not, why.
 * @param {{ canEncrypt: boolean, revoked: boolean, expired: boolean }} info the
 *   facts of `describeKey` / `readStoredKey`
 * @returns {{ usable: boolean, reason?: string }} `reason` is a PGP_ERROR code
 */
export function encryptionVerdict(info) {
  if (info.canEncrypt) return { usable: true }
  return {
    usable: false,
    reason: info.revoked ? PGP_ERROR.KEY_REVOKED : info.expired ? PGP_ERROR.KEY_EXPIRED : PGP_ERROR.KEY_NO_ENCRYPTION,
  }
}

/**
 * Encrypt (and optionally sign) a text for several recipients.
 *
 * Nobody is skipped: if any recipient key is unusable the whole call fails with
 * `RECIPIENT_KEY_UNUSABLE`, because a message that quietly leaves one reader
 * out — or worse, goes to them in the clear — is the wrong default.
 * `wildcard` hides the recipients' key IDs, which is what Bcc needs.
 */
export async function encryptText({ text, publicKeys, signingKey = null, wildcard = false }) {
  const openpgp = await loadOpenPgp()
  const encryptionKeys = await loadEncryptionKeys(openpgp, publicKeys)
  if (signingKey) await assertSigningKey(signingKey)
  try {
    return await openpgp.encrypt({
      message: await openpgp.createMessage({ text: String(text ?? '') }),
      encryptionKeys,
      signingKeys: signingKey || undefined,
      wildcard,
      format: 'armored',
    })
  } catch (cause) {
    throw new PgpError(PGP_ERROR.ENCRYPT_FAILED, { cause })
  }
}

/** Encrypt raw bytes (an attachment). The result is a binary `.pgp` file. */
export async function encryptBytes({ data, filename = '', publicKeys, signingKey = null, wildcard = false }) {
  const openpgp = await loadOpenPgp()
  const encryptionKeys = await loadEncryptionKeys(openpgp, publicKeys)
  if (signingKey) await assertSigningKey(signingKey)
  try {
    return await openpgp.encrypt({
      message: await openpgp.createMessage({ binary: data, filename: filename || undefined }),
      encryptionKeys,
      signingKeys: signingKey || undefined,
      wildcard,
      format: 'binary',
    })
  } catch (cause) {
    throw new PgpError(PGP_ERROR.ENCRYPT_FAILED, { cause })
  }
}

/** Clear-sign a text (readable by anyone, verifiable by whoever has the key). */
export async function signText({ text, signingKey }) {
  const openpgp = await loadOpenPgp()
  await assertSigningKey(signingKey)
  try {
    return await openpgp.sign({
      message: await openpgp.createCleartextMessage({ text: wrapLongLines(String(text ?? '')) }),
      signingKeys: signingKey,
      format: 'armored',
    })
  } catch (cause) {
    throw new PgpError(PGP_ERROR.SIGN_FAILED, { cause })
  }
}

/* ------------------------------------------------------------------------ */
/* Decrypting and verifying                                                  */
/* ------------------------------------------------------------------------ */

async function parseVerificationKeys(openpgp, items) {
  const keys = []
  for (const item of items || []) {
    try {
      keys.push(await toPublicKeyObject(openpgp, item))
    } catch {
      // A contact key that no longer parses must not stop a message being read;
      // the signature just ends up "unknown".
    }
  }
  return keys
}

function fingerprintForKeyId(keys, keyID) {
  for (const key of keys) {
    if (key.getKeys(keyID).length) return key.getFingerprint().toUpperCase()
  }
  return ''
}

const STATUS_RANK = { [SIGNATURE_STATUS.INVALID]: 3, [SIGNATURE_STATUS.VALID]: 2, [SIGNATURE_STATUS.UNKNOWN]: 1 }

/**
 * When the signer says the signature was made, as an ISO string ('' when it can
 * not be read). The time is inside the signed data, so only the key holder can
 * set it, but it tells an old message that is sent again from a new one.
 */
async function signatureTime(signature) {
  try {
    const created = (await signature.signature)?.packets?.[0]?.created
    return created instanceof Date && !Number.isNaN(created.getTime()) ? created.toISOString() : ''
  } catch {
    return ''
  }
}

/**
 * Is the key that made a signature in good standing now? (review L2)
 *
 * OpenPGP.js judges a signature by the key as it was when the signature says it
 * was made. A key that has expired since still verifies signatures dated inside
 * its validity — a date whoever holds the key can choose — and a key its owner
 * retired or superseded still verifies what it signed before that. Both are right
 * to accept, and neither is right to show as plainly valid.
 *
 * It looks at the primary key and, when a subkey made the signature, at the
 * subkey too: either one revoked or expired puts the signature in doubt.
 *
 * @param {object[]} keys the verification keys (OpenPGP.js key objects)
 * @param {object} keyID the issuer key ID of the signature
 * @returns {Promise<{ revoked: boolean, expired: boolean, expiresAt: string } | null>}
 *   what is wrong with the key (`expiresAt` is the ISO time its validity ended, ''
 *   unless `expired`), or `null` when the key is fine or is not among `keys`
 */
async function signerKeyProblem(keys, keyID) {
  const now = new Date()
  for (const key of keys) {
    const [signing] = key.getKeys(keyID)
    if (!signing) continue
    const subkey = signing === key ? null : signing
    const revoked =
      (await key.isRevoked().catch(() => false)) || (subkey ? await subkey.isRevoked(null, null, now).catch(() => false) : false)
    const ended = [await key.getExpirationTime().catch(() => null)]
    if (subkey) ended.push(await subkey.getExpirationTime(now).catch(() => null))
    const times = ended.filter((time) => time instanceof Date && time.getTime() <= now.getTime()).map((time) => time.getTime())
    if (!revoked && !times.length) return null
    return { revoked, expired: times.length > 0, expiresAt: times.length ? new Date(Math.min(...times)).toISOString() : '' }
  }
  return null
}

/**
 * Collapse the signatures of a message into one verdict.
 *
 * Priority is invalid > valid > unknown > none: a single bad signature taints
 * the message even if another one checks out, and a signature by a key the user
 * does not have is "unknown", never "valid". Among equals the one whose key is
 * not in good standing (`signerKey`, see `signerKeyProblem`) is the one reported,
 * so a warning is not hidden behind a signature that has none.
 */
async function summarizeSignatures(signatures, verificationKeys) {
  if (!signatures?.length) return { status: SIGNATURE_STATUS.NONE }
  let summary = null
  for (const signature of signatures) {
    const keyId = signature.keyID?.toHex?.() || ''
    let entry
    try {
      await signature.verified
      entry = {
        status: SIGNATURE_STATUS.VALID,
        keyId,
        fingerprint: fingerprintForKeyId(verificationKeys, signature.keyID),
        created: await signatureTime(signature),
      }
    } catch (error) {
      const reason = String(error?.message || error)
      // OpenPGP.js reports "no matching verification key" as a failed signature;
      // tell that apart from a signature that really does not match.
      entry = {
        status: /Could not find signing key/i.test(reason) ? SIGNATURE_STATUS.UNKNOWN : SIGNATURE_STATUS.INVALID,
        keyId,
        reason,
      }
    }
    const signerKey = await signerKeyProblem(verificationKeys, signature.keyID)
    if (signerKey) entry.signerKey = signerKey
    const better =
      !summary ||
      STATUS_RANK[entry.status] > STATUS_RANK[summary.status] ||
      (entry.status === summary.status && entry.signerKey && !summary.signerKey)
    if (better) summary = entry
  }
  return summary
}

// How much a message may expand to: a mail body is text, everything opened as
// bytes (an attachment, a PGP/MIME part) is a file.
const decompressionLimit = (binary) => (binary ? PGP_MAX_FILE_BYTES : PGP_MAX_TEXT_BYTES)
// What OpenPGP.js throws once the decompressed data passes `maxDecompressedMessageSize`.
const isSizeLimitError = (cause) => /Maximum decompressed message size exceeded/i.test(String(cause?.message || cause))

function classifyDecryptError(cause) {
  const reason = String(cause?.message || cause)
  if (isSizeLimitError(cause)) {
    return new PgpError(PGP_ERROR.MESSAGE_TOO_LARGE, { cause })
  }
  if (/No decryption key packets found|Session key decryption failed/i.test(reason)) {
    return new PgpError(PGP_ERROR.NOT_FOR_YOU, { cause })
  }
  if (/Modification detected|Integrity|authentication/i.test(reason)) {
    return new PgpError(PGP_ERROR.MESSAGE_DAMAGED, { cause })
  }
  return new PgpError(PGP_ERROR.DECRYPT_FAILED, { cause })
}

// Inline mail carries armor (text); an encrypted attachment (`.pgp`) is raw bytes.
// A message that is only compressed (not encrypted) is unpacked right here, while
// it is read, without any key: so reading has the same limit as decrypting.
async function readArmoredMessage(openpgp, input, maxBytes) {
  const config = { maxDecompressedMessageSize: maxBytes }
  try {
    return input instanceof Uint8Array
      ? await openpgp.readMessage({ binaryMessage: input, config })
      : await openpgp.readMessage({ armoredMessage: String(input ?? ''), config })
  } catch (cause) {
    throw new PgpError(isSizeLimitError(cause) ? PGP_ERROR.MESSAGE_TOO_LARGE : PGP_ERROR.MESSAGE_PARSE, { cause })
  }
}

/**
 * Which of the candidate keys could open `armored`.
 *
 * @param {string|Uint8Array} armored an encrypted message
 * @param {Array<{ id: unknown, publicKey: string }>} candidates
 * @param {{ binary?: boolean }} [options] `binary`: it will be opened as a file
 *   (see `decryptMessage`), which sets how much it may expand to
 * @returns {Promise<unknown[]>} the `id`s of the keys the message is addressed
 *   to. A message with hidden recipients (Bcc) matches every candidate, since
 *   there is no way to tell which one it is for without trying.
 */
export async function selectKeysForMessage(armored, candidates, { binary = false } = {}) {
  const openpgp = await loadOpenPgp()
  const message = await readArmoredMessage(openpgp, armored, decompressionLimit(binary))
  const keyIds = message.getEncryptionKeyIDs()
  const matches = []
  for (const candidate of candidates || []) {
    try {
      const key = await readSingleKey(openpgp, candidate.publicKey, 'public')
      // `getKeys` treats an all-zero (hidden) key ID as matching every key.
      if (keyIds.some((keyId) => key.getKeys(keyId).length > 0)) matches.push(candidate.id)
    } catch {
      // An unreadable stored key just can not be matched.
    }
  }
  return matches
}

/**
 * Decrypt an armored message.
 *
 * @param {object} options
 * @param {string|Uint8Array} options.armored the `-----BEGIN PGP MESSAGE-----`
 *   block, or the raw bytes of an encrypted file
 * @param {object[]} options.privateKeys unlocked OpenPGP.js private keys
 * @param {Array<string|object>} [options.verificationKeys] public keys of the
 *   expected signer (armored or key objects)
 * @param {boolean} [options.binary] return bytes instead of text (PGP/MIME,
 *   attachments). The message may then expand to `PGP_MAX_FILE_BYTES`, as text
 *   only to `PGP_MAX_TEXT_BYTES`; past that it fails with `MESSAGE_TOO_LARGE`.
 * @returns {Promise<{ data: string|Uint8Array, filename: string, signature: object }>}
 */
export async function decryptMessage({ armored, privateKeys, verificationKeys = [], binary = false }) {
  const openpgp = await loadOpenPgp()
  const keys = (privateKeys || []).filter((key) => key?.isDecrypted?.())
  if (!keys.length) throw new PgpError(PGP_ERROR.KEY_LOCKED)

  const maxBytes = decompressionLimit(binary)
  const message = await readArmoredMessage(openpgp, armored, maxBytes)
  const verifiers = await parseVerificationKeys(openpgp, verificationKeys)
  let result
  try {
    result = await openpgp.decrypt({
      message,
      decryptionKeys: keys,
      verificationKeys: verifiers,
      format: binary ? 'binary' : 'utf8',
      config: { maxDecompressedMessageSize: maxBytes },
    })
  } catch (cause) {
    throw classifyDecryptError(cause)
  }
  return {
    data: result.data,
    filename: result.filename || '',
    signature: await summarizeSignatures(result.signatures, verifiers),
  }
}

/**
 * Verify a clear-signed block. `text` is the signed text with dash-escaping
 * undone — what the sender actually wrote — whatever the verdict.
 *
 * @returns {Promise<{ text: string, signature: object }>}
 */
export async function verifyCleartext({ armored, verificationKeys = [] }) {
  const openpgp = await loadOpenPgp()
  let message
  try {
    message = await openpgp.readCleartextMessage({ cleartextMessage: String(armored ?? '') })
  } catch (cause) {
    throw new PgpError(PGP_ERROR.MESSAGE_PARSE, { cause })
  }
  const verifiers = await parseVerificationKeys(openpgp, verificationKeys)
  let result
  try {
    result = await openpgp.verify({ message, verificationKeys: verifiers })
  } catch (cause) {
    throw new PgpError(PGP_ERROR.MESSAGE_PARSE, { cause })
  }
  return { text: message.getText(), signature: await summarizeSignatures(result.signatures, verifiers) }
}
