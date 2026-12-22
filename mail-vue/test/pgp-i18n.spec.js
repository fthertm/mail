import { describe, expect, it } from 'vitest'
import en from '../src/i18n/en.js'
import { PGP_ERROR, PgpError, formatFingerprint, shortKeyId } from '../src/utils/pgp.js'
import { ATTACHMENT_TRUST, attachmentWarning } from '../src/utils/pgp-reader.js'
import {
  attachmentTrustLine,
  manyKeysText,
  pgpErrorMessage,
  recipientProblemText,
  sharedAddressLines,
  sharedAddressSummary,
  signerKeyNote,
} from '../src/utils/pgp-ui.js'

/**
 * Guards the PGP strings: a key the UI asks for must exist (a missing key is
 * rendered as its raw name), a message with placeholders must be given its
 * values, and nothing in the file may be left over from a screen that no longer
 * exists.
 */

const sources = import.meta.glob('../src/**/*.{vue,js}', { query: '?raw', import: 'default', eager: true })

const CALL = /(?:\$t|\bt)\(\s*(['"`])(pgp[A-Za-z0-9]+)\1\s*(\))?/g
// A key can also travel as data (a route title, a list of settings entries).
const QUOTED = /(['"`])(pgp[A-Za-z0-9]+)\1/g
const PLACEHOLDER = /\{([A-Za-z]+)\}/g

const calledKeys = new Set()
const calledWithoutParams = new Set()
const mentionedKeys = new Set()
for (const [file, text] of Object.entries(sources)) {
  if (file.includes('/i18n/')) continue
  for (const [, , key, closing] of text.matchAll(CALL)) {
    calledKeys.add(key)
    if (closing) calledWithoutParams.add(key)
  }
  for (const [, , key] of text.matchAll(QUOTED)) mentionedKeys.add(key)
}

const pgpKeys = Object.keys(en).filter((key) => key.startsWith('pgp'))
const placeholders = (key) => [...String(en[key]).matchAll(PLACEHOLDER)].map((match) => match[1])

// What `t` would return, with a placeholder left in place when no value is given.
function translate(key, params = {}) {
  return String(en[key] ?? `MISSING:${key}`).replace(PLACEHOLDER, (whole, name) =>
    params[name] === undefined ? whole : String(params[name]),
  )
}

describe('PGP strings', () => {
  it('has a message for every key the UI asks for', () => {
    expect(calledKeys.size).toBeGreaterThan(50)
    expect([...calledKeys].filter((key) => !(key in en))).toEqual([])
  })

  it('has a message for every PGP error code', () => {
    expect(Object.values(PGP_ERROR).filter((key) => !(key in en))).toEqual([])
  })

  it('has no message that nothing uses', () => {
    const used = new Set([...calledKeys, ...mentionedKeys, ...Object.values(PGP_ERROR)])
    expect(pgpKeys.filter((key) => !used.has(key))).toEqual([])
  })

  it('never asks for a message with placeholders without giving values', () => {
    expect([...calledWithoutParams].filter((key) => placeholders(key).length > 0)).toEqual([])
  })

  it('sticks to the plain {name} syntax of vue-i18n', () => {
    const odd = pgpKeys.filter((key) => /[{}@|$%]/.test(String(en[key]).replace(PLACEHOLDER, '')))
    expect(odd).toEqual([])
  })

  it('fills every placeholder of an error message', () => {
    const detail = {
      problems: [{ email: 'alice@example.com' }, { email: 'bob@example.com' }],
      email: 'alice@example.com',
      emails: ['alice@example.com'],
      reason: PGP_ERROR.KEY_EXPIRED,
    }
    for (const code of Object.values(PGP_ERROR)) {
      const message = pgpErrorMessage(new PgpError(code, { detail }), translate)
      expect(message, code).toBeTruthy()
      expect(message, code).not.toMatch(PLACEHOLDER)
      expect(message, code).not.toContain('MISSING:')
    }
  })

  it('names the recipient and the reason when a key can not be used', () => {
    const unusable = recipientProblemText(
      { email: 'alice@example.com', state: 'unusable', reason: PGP_ERROR.KEY_REVOKED },
      translate,
    )
    expect(unusable).toContain('alice@example.com')
    expect(unusable).toContain(en.pgpErrKeyRevoked)
    expect(recipientProblemText({ email: 'bob@example.com', state: 'missing' }, translate)).toContain('bob@example.com')
  })

  it('lists every recipient that is not ready', () => {
    const detail = { problems: [{ email: 'alice@example.com' }, { email: 'bob@example.com' }] }
    const message = pgpErrorMessage(new PgpError(PGP_ERROR.RECIPIENTS_NOT_READY, { detail }), translate)
    expect(message).toContain('alice@example.com, bob@example.com')
  })

  it('tells how long a passphrase must be', () => {
    const message = pgpErrorMessage(new PgpError(PGP_ERROR.PASSPHRASE_SHORT), translate)
    expect(message).toMatch(/\b\d+\b/)
  })

  // Review M3: what the list says about an attachment, and what it asks before one is opened.
  it('has a line for every attachment state that needs one, with its placeholders filled', () => {
    const tones = new Set()
    for (const trust of Object.values(ATTACHMENT_TRUST)) {
      for (const vouched of [true, false]) {
        const line = attachmentTrustLine(trust, { email: 'bob@example.com', vouched }, translate)
        expect(line, trust).not.toBeNull()
        expect(line.text, trust).toBeTruthy()
        expect(line.text, trust).not.toMatch(PLACEHOLDER)
        expect(line.text, trust).not.toContain('MISSING:')
        tones.add(line.tone)
      }
    }
    expect([...tones].sort()).toEqual(['danger', 'muted', 'ok', 'warning'])
    expect(attachmentTrustLine(null, {}, translate)).toBeNull()
    // Said as the sender's own signature, so it reads like the badge above the text.
    expect(attachmentTrustLine(ATTACHMENT_TRUST.SIGNED, { email: 'bob@example.com' }, translate).text).toContain('bob@example.com')
  })

  it('asks about a file with a question that names it', () => {
    const asked = new Set()
    for (const signature of [{ status: 'none' }, { status: 'unknown' }, { status: 'invalid' }, { status: 'valid', fingerprint: 'B' }]) {
      const key = attachmentWarning({ pgp: { source: 'file' }, textSignature: { status: 'valid', fingerprint: 'A' } }, signature)
      if (key) asked.add(key)
    }
    expect([...asked].sort()).toEqual(['pgpAttachmentNotSigner', 'pgpAttachmentSigInvalid'])
    for (const key of asked) {
      expect(key in en, key).toBe(true)
      expect(translate(key, { name: 'invoice.pdf' }), key).toContain('invoice.pdf')
      expect(translate(key, { name: 'invoice.pdf' }), key).not.toMatch(PLACEHOLDER)
    }
  })
})

// Review L1: what the import dialog, the key manager and the composer say when
// keys carry the same address.
describe('texts about keys that share an address', () => {
  const bob = 'B'.repeat(40)
  const mallory = 'C'.repeat(40)
  const clean = (text) => {
    expect(text).not.toMatch(PLACEHOLDER)
    expect(text).not.toContain('MISSING:')
    return text
  }

  it('names the address and each other key in full for the import dialog', () => {
    const lines = sharedAddressLines(
      [
        { email: 'bob@example.com', keys: [{ fingerprint: bob, kind: 'contact' }, { fingerprint: mallory, kind: 'own' }] },
        { email: 'bobby@example.com', keys: [{ fingerprint: bob, kind: 'contact' }] },
      ],
      translate,
    )

    expect(lines).toHaveLength(2)
    expect(clean(lines[0])).toContain('bob@example.com')
    expect(lines[0]).toContain(formatFingerprint(bob))
    expect(lines[0]).toContain(formatFingerprint(mallory))
    expect(lines[0]).toContain(en.pgpContactKeyShort)
    expect(lines[0]).toContain(en.pgpOwnKeyShort)
    expect(clean(lines[1])).toContain('bobby@example.com')
    expect(sharedAddressLines([], translate)).toEqual([])
    expect(sharedAddressLines(undefined, translate)).toEqual([])
  })

  it('gives the key manager a short line: key IDs, a few addresses, a count of the rest', () => {
    expect(sharedAddressSummary([], translate)).toBe('')
    expect(sharedAddressSummary(undefined, translate)).toBe('')

    const one = clean(sharedAddressSummary([{ email: 'bob@example.com', keys: [{ fingerprint: bob, kind: 'contact' }] }], translate))
    expect(one).toContain('bob@example.com')
    expect(one).toContain(shortKeyId(bob))
    expect(one).not.toContain(bob)

    const many = Array.from({ length: 5 }, (_, index) => ({ email: `user${index}@example.com`, keys: [{ fingerprint: bob, kind: 'contact' }] }))
    const line = clean(sharedAddressSummary(many, translate))
    expect(line).toContain('user0@example.com')
    expect(line).toContain('user2@example.com')
    expect(line).not.toContain('user3@example.com')
    expect(line).toContain('+2')
  })

  it('tells the composer which keys a recipient has', () => {
    const text = clean(manyKeysText({ email: 'bob@example.com', keys: [{ fingerprint: bob }, { fingerprint: mallory }] }, translate))

    expect(text).toContain('bob@example.com')
    expect(text).toContain('2 keys')
    expect(text).toContain(shortKeyId(bob))
    expect(text).toContain(shortKeyId(mallory))
  })
})

// Review L2: what the reader adds under a signature whose key has been revoked or has expired.
describe('texts about the key behind a signature', () => {
  const revoked = { revoked: true, expired: false, expiresAt: '' }
  const expired = { revoked: false, expired: true, expiresAt: '2020-12-31T00:00:00.000Z' }
  const day = (time) => time.slice(0, 10)

  it('has a note for a revoked key and one for an expired key, with its date filled in', () => {
    expect(signerKeyNote({ signerKey: revoked }, translate, day)).toEqual({ tone: 'danger', text: en.pgpSigKeyRevoked })

    const note = signerKeyNote({ signerKey: expired }, translate, day)
    expect(note.tone).toBe('warning')
    expect(note.text).toContain('2020-12-31')
    expect(note.text).not.toMatch(PLACEHOLDER)
    // Both at once: the worse one is said.
    expect(signerKeyNote({ signerKey: { ...expired, revoked: true } }, translate, day).tone).toBe('danger')
  })

  it('has nothing to say about a signature whose key is fine', () => {
    for (const signature of [null, undefined, {}, { status: 'valid' }, { signerKey: null }, { signerKey: { revoked: false, expired: false, expiresAt: '' } }]) {
      expect(signerKeyNote(signature, translate, day), JSON.stringify(signature)).toBeNull()
    }
  })

  it('does not call a file signed by a revoked or expired key plainly valid', () => {
    const plain = attachmentTrustLine(ATTACHMENT_TRUST.SIGNED, { email: 'bob@example.com' }, translate)
    expect(plain.tone).toBe('ok')

    const lapsed = attachmentTrustLine(ATTACHMENT_TRUST.SIGNED, { email: 'bob@example.com', signerKey: expired, formatDate: day }, translate)
    expect(lapsed.tone).toBe('warning')
    expect(lapsed.text).toContain('bob@example.com')
    expect(lapsed.text).toContain('2020-12-31')
    expect(lapsed.text).not.toMatch(PLACEHOLDER)

    const burned = attachmentTrustLine(ATTACHMENT_TRUST.SIGNED, { email: 'bob@example.com', signerKey: revoked }, translate)
    expect(burned.tone).toBe('danger')
    expect(burned.text).toContain(en.pgpSigKeyRevoked)
  })

  it('leaves the lines of the other attachment states as they were', () => {
    for (const trust of Object.values(ATTACHMENT_TRUST).filter((state) => state !== ATTACHMENT_TRUST.SIGNED)) {
      expect(attachmentTrustLine(trust, { email: 'bob@example.com', signerKey: revoked }, translate), trust).toEqual(
        attachmentTrustLine(trust, { email: 'bob@example.com' }, translate),
      )
    }
  })
})

