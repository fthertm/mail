// @vitest-environment node
// OpenPGP.js is loaded for real here. Under jsdom, `TextEncoder` and `Uint8Array`
// come from different realms and the library throws while it initialises, so
// this suite runs in plain Node (it needs no DOM).
import { beforeAll, describe, expect, it } from 'vitest'
import {
  PGP_ERROR,
  PGP_MAX_FILE_BYTES,
  PGP_MAX_KEY_EMAILS,
  PGP_MAX_PUBLIC_KEY_CHARS,
  PGP_MAX_TEXT_BYTES,
  PgpError,
  SIGNATURE_STATUS,
  addressOwners,
  changeKeyPassphrase,
  checkEncryptionKey,
  decryptMessage,
  describePublicKey,
  encryptBytes,
  encryptText,
  encryptionVerdict,
  findPgpBlock,
  formatFingerprint,
  generateOwnKey,
  importOwnKey,
  importPublicKey,
  isKeyEmail,
  loadOpenPgp,
  readStoredKey,
  selectKeysForMessage,
  sharedAddresses,
  shortKeyId,
  signText,
  unlockOwnKey,
  verifyCleartext,
  wipeUnlockedKey,
  wrapLongLines,
  toKeyPayload,
} from '@/utils/pgp.js'
import { PGP_MAX_BODY_BYTES } from '@/utils/pgp-compose.js'

const PASS = 'correct horse battery'

async function expectCode(promise, code) {
  const error = await promise.then(
    () => null,
    (caught) => caught,
  )
  expect(error, `expected a PgpError with code ${code}`).toBeInstanceOf(PgpError)
  expect(error.code).toBe(code)
  return error
}

let openpgp
let alice
let bob
let carol

beforeAll(async () => {
  openpgp = await loadOpenPgp()
  alice = await generateOwnKey({ name: 'Alice Example', email: 'Alice@Example.com', passphrase: PASS })
  bob = await generateOwnKey({ name: 'Bob', email: 'bob@example.org', passphrase: PASS })
  carol = await generateOwnKey({ email: 'carol@example.net', passphrase: PASS })
}, 60_000)

// A key made directly with OpenPGP.js, for shapes `generateOwnKey` never produces.
async function rawKey(options = {}) {
  return openpgp.generateKey({
    userIDs: [{ email: 'raw@example.com' }],
    type: 'ecc',
    curve: 'curve25519Legacy',
    format: 'object',
    ...options,
  })
}

describe('small helpers', () => {
  it('accepts only addresses the Worker would accept', () => {
    expect(isKeyEmail('alice@example.com')).toBe(true)
    expect(isKeyEmail('a.b+tag@mail.example.co.uk')).toBe(true)
    for (const bad of ['', 'alice', 'alice@', '@example.com', 'a@b', 'a@@b.com', 'a b@example.com', 'a@exa mple.com', ' a@example.com', 'a@.example.com', 'a@example.com.', '<a@example.com>', `${'x'.repeat(65)}@example.com`]) {
      expect(isKeyEmail(bad), bad).toBe(false)
    }
  })

  it('formats fingerprints and key IDs', () => {
    expect(formatFingerprint('abcd1234abcd1234')).toBe('ABCD 1234 ABCD 1234')
    expect(formatFingerprint('ABCD 1234')).toBe('ABCD 1234')
    expect(shortKeyId('0123456789abcdef0123456789abcdef01234567')).toBe('89ABCDEF01234567')
  })
})

// Review L1: a key can carry an address that another key carries too.
describe('addressOwners and sharedAddresses', () => {
  const alice = { fingerprint: 'AAAA 1111', kind: 'own', emails: ['alice@example.com'] }
  const bob = { fingerprint: 'BBBB2222', kind: 'contact', emails: ['bob@example.com', 'Bobby@Example.com'] }
  const mallory = { fingerprint: 'cccc3333', kind: 'contact', emails: ['mallory@evil.example', 'BOB@example.com'] }
  const stored = [alice, bob, mallory]

  it('lists, for each address, the keys that carry it', () => {
    const owners = addressOwners(stored)

    expect(owners.get('bob@example.com')).toEqual([
      { fingerprint: 'BBBB2222', kind: 'contact' },
      { fingerprint: 'CCCC3333', kind: 'contact' },
    ])
    expect(owners.get('bobby@example.com')).toEqual([{ fingerprint: 'BBBB2222', kind: 'contact' }])
    expect(owners.get('alice@example.com')).toEqual([{ fingerprint: 'AAAA1111', kind: 'own' }])
    expect(owners.has('nobody@example.com')).toBe(false)
  })

  it('reports the addresses of a key that another key carries, in the key\'s own order', () => {
    const owners = addressOwners(stored)

    expect(sharedAddresses(['mallory@evil.example', 'bob@example.com'], 'CCCC3333', owners)).toEqual([
      { email: 'bob@example.com', keys: [{ fingerprint: 'BBBB2222', kind: 'contact' }] },
    ])
    expect(sharedAddresses(['bob@example.com', 'bobby@example.com'], 'BBBB2222', owners)).toEqual([
      { email: 'bob@example.com', keys: [{ fingerprint: 'CCCC3333', kind: 'contact' }] },
    ])
  })

  it('names every other key when more than one carries the address', () => {
    expect(sharedAddresses(['bob@example.com'], 'DDDD4444', addressOwners(stored))).toEqual([
      {
        email: 'bob@example.com',
        keys: [
          { fingerprint: 'BBBB2222', kind: 'contact' },
          { fingerprint: 'CCCC3333', kind: 'contact' },
        ],
      },
    ])
  })

  it('says nothing about an address only this key carries', () => {
    expect(sharedAddresses(['carol@example.net'], 'DDDD4444', addressOwners(stored))).toEqual([])
    expect(sharedAddresses(['alice@example.com'], 'DDDD4444', addressOwners([bob, mallory]))).toEqual([])
  })

  it('does not count a stored copy of the same key as another key', () => {
    const owners = addressOwners(stored)

    expect(sharedAddresses(['alice@example.com'], 'AAAA1111', owners)).toEqual([])
    expect(sharedAddresses(['alice@example.com'], 'aaaa 1111', owners)).toEqual([])
  })

  it('counts an own key like any other, and keeps its kind', () => {
    expect(sharedAddresses(['alice@example.com'], 'EEEE5555', addressOwners(stored))).toEqual([
      { email: 'alice@example.com', keys: [{ fingerprint: 'AAAA1111', kind: 'own' }] },
    ])
  })

  it('compares addresses without regard to case and lists a repeated one once', () => {
    const owners = addressOwners(stored)

    const shared = sharedAddresses(['Bob@Example.com', 'bob@example.com', ' bob@example.com '], 'DDDD4444', owners)
    expect(shared.map((entry) => entry.email)).toEqual(['bob@example.com'])
  })

  it('lists a key once for an address even if the list repeats it', () => {
    const twice = { fingerprint: 'FFFF6666', kind: 'contact', emails: ['x@example.com', 'X@example.com'] }

    expect(addressOwners([twice, twice]).get('x@example.com')).toEqual([{ fingerprint: 'FFFF6666', kind: 'contact' }])
  })

  it('skips rows with no fingerprint or no addresses, and tolerates missing input', () => {
    const owners = addressOwners([{ fingerprint: '', emails: ['bob@example.com'] }, { fingerprint: 'GGGG7777' }, null, undefined])

    expect(owners.size).toBe(0)
    expect(addressOwners(undefined).size).toBe(0)
    expect(sharedAddresses(undefined, 'AAAA', undefined)).toEqual([])
    expect(sharedAddresses(['bob@example.com'], 'AAAA', undefined)).toEqual([])
  })

  it('answers for every key of a long list in one pass', () => {
    // The key manager asks for each row; a scan of the whole list per row would take minutes.
    const keys = Array.from({ length: 3000 }, (_, index) => ({
      fingerprint: index.toString(16).padStart(40, '0'),
      kind: 'contact',
      emails: [...Array.from({ length: 20 }, (_, slot) => `user${index}-${slot}@example.com`), `pair${Math.floor(index / 2)}@example.com`],
    }))

    const started = performance.now()
    const owners = addressOwners(keys)
    const answers = keys.map((key) => sharedAddresses(key.emails, key.fingerprint, owners))
    const elapsed = performance.now() - started

    expect(answers.every((shared) => shared.length === 1 && shared[0].keys.length === 1)).toBe(true)
    expect(elapsed).toBeLessThan(2000)
  })
})

describe('wrapLongLines', () => {
  it('leaves normal text alone', () => {
    const text = 'one\ntwo   \n\n  three'
    expect(wrapLongLines(text)).toBe(text)
  })

  it('breaks an oversized line at a space and loses no words', () => {
    const line = Array.from({ length: 400 }, (_, i) => `word${i}`).join(' ')
    const wrapped = wrapLongLines(line)
    const encoder = new TextEncoder()
    for (const part of wrapped.split('\n')) expect(encoder.encode(part).length).toBeLessThanOrEqual(900)
    expect(wrapped.split('\n').length).toBeGreaterThan(1)
    expect(wrapped.split(/\s+/).join(' ')).toBe(line)
  })

  it('hard-breaks a line without spaces and counts octets, not characters', () => {
    const word = '€'.repeat(1000) // 3 octets each
    const wrapped = wrapLongLines(word)
    const encoder = new TextEncoder()
    for (const part of wrapped.split('\n')) expect(encoder.encode(part).length).toBeLessThanOrEqual(900)
    expect(wrapped.replaceAll('\n', '')).toBe(word)
  })

  it('keeps characters outside the BMP whole', () => {
    const word = '😀'.repeat(500) // 4 octets and two UTF-16 units each
    const wrapped = wrapLongLines(word)
    const encoder = new TextEncoder()
    for (const part of wrapped.split('\n')) {
      expect(encoder.encode(part).length).toBeLessThanOrEqual(900)
      expect([...part].every((character) => character === '😀')).toBe(true)
    }
    expect(wrapped.replaceAll('\n', '')).toBe(word)
  })

  it('still makes progress when the limit is smaller than one character', () => {
    expect(wrapLongLines('€€€', 2)).toBe('€\n€\n€')
  })

  it('wraps one huge line in a single pass', () => {
    const line = `${'lorem ipsum dolor '.repeat(60_000)}end` // ≈ 1 MiB, no line break
    const started = performance.now()
    const wrapped = wrapLongLines(line)
    // This used to take about thirteen seconds: every cut re-split the whole remainder.
    expect(performance.now() - started).toBeLessThan(2000)

    const encoder = new TextEncoder()
    const parts = wrapped.split('\n')
    expect(parts.length).toBeGreaterThan(1000)
    for (const part of parts) expect(encoder.encode(part).length).toBeLessThanOrEqual(900)
    expect(wrapped.split(/\s+/).join(' ')).toBe(line)
  })
})

describe('findPgpBlock', () => {
  const MESSAGE = ['-----BEGIN PGP MESSAGE-----', '', 'wcBMA0abc', '=abcd', '-----END PGP MESSAGE-----'].join('\n')
  const SIGNED = [
    '-----BEGIN PGP SIGNED MESSAGE-----',
    'Hash: SHA512',
    '',
    '  indented line   ',
    '- -----BEGIN PGP MESSAGE-----',
    '-----BEGIN PGP SIGNATURE-----',
    '',
    'wrsEAR',
    '-----END PGP SIGNATURE-----',
  ].join('\n')

  it('returns null when there is nothing to find', () => {
    expect(findPgpBlock('')).toBeNull()
    expect(findPgpBlock(null)).toBeNull()
    expect(findPgpBlock('just a normal mail')).toBeNull()
  })

  it('finds an encrypted block and the text around it', () => {
    const found = findPgpBlock(`Hello\n\n${MESSAGE}\n\n-- \nfooter`)
    expect(found.kind).toBe('message')
    expect(found.armored).toBe(MESSAGE)
    expect(found.before).toBe('Hello')
    expect(found.after).toBe('-- \nfooter')
  })

  it('accepts CRLF, trailing blanks and indentation from HTML-to-text conversion', () => {
    const noisy = MESSAGE.split('\n').map((line) => `   ${line}  `).join('\r\n')
    // The BEGIN line itself must start the line; indentation inside is tolerated.
    expect(findPgpBlock(noisy)).toBeNull()
    const lines = MESSAGE.split('\n')
    lines[0] += '   '
    lines[2] = `   ${lines[2]}   `
    const found = findPgpBlock(lines.join('\r\n'))
    expect(found.armored).toBe(MESSAGE)
  })

  it('ignores quoted copies', () => {
    const quoted = MESSAGE.split('\n').map((line) => `> ${line}`).join('\n')
    expect(findPgpBlock(`On Monday you wrote:\n${quoted}`)).toBeNull()
  })

  it('does not treat an unterminated block as a block, but keeps scanning', () => {
    const broken = '-----BEGIN PGP MESSAGE-----\n\nwcBMA0abc\n'
    expect(findPgpBlock(broken)).toBeNull()
    expect(findPgpBlock(`${broken}\n${MESSAGE}`).armored).toBe(MESSAGE)
  })

  it('keeps the leading whitespace of signed text and ignores its escaped markers', () => {
    const found = findPgpBlock(`intro\n${SIGNED}\nbye`)
    expect(found.kind).toBe('signed')
    expect(found.armored).toContain('\n  indented line\n')
    expect(found.armored).toContain('\n- -----BEGIN PGP MESSAGE-----\n')
    expect(found.armored.endsWith('-----END PGP SIGNATURE-----')).toBe(true)
    expect(found.before).toBe('intro')
    expect(found.after).toBe('bye')
  })
})

describe('generateOwnKey', () => {
  it('builds an upload payload whose private key is protected', async () => {
    const { payload, info, unlocked, revocationCertificate } = alice
    expect(payload.kind).toBe('own')
    expect(payload.fingerprint).toMatch(/^[0-9A-F]{40}$/)
    expect(payload.emails).toEqual(['alice@example.com'])
    expect(payload.publicKey.startsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----')).toBe(true)
    expect(payload.privateKey.startsWith('-----BEGIN PGP PRIVATE KEY BLOCK-----')).toBe(true)
    expect(payload.publicKey).not.toContain('PRIVATE')
    expect(revocationCertificate).toContain('BEGIN PGP PUBLIC KEY BLOCK')

    // The armor sent to the server is encrypted; the key object we keep is not.
    const stored = await openpgp.readPrivateKey({ armoredKey: payload.privateKey })
    expect(stored.isDecrypted()).toBe(false)
    expect(unlocked.isDecrypted()).toBe(true)
    expect(info.algorithm).toBe('Ed25519')
    expect(info.canEncrypt).toBe(true)
    expect(info.canSign).toBe(true)
    expect(info.expired).toBe(false)
    expect(info.revoked).toBe(false)
  })

  it('makes a classic (v4) key that other clients understand', async () => {
    const key = await openpgp.readKey({ armoredKey: alice.payload.publicKey })
    expect(key.keyPacket.version).toBe(4)
    expect(key.getAlgorithmInfo().algorithm).toBe('eddsaLegacy')
    expect(key.subkeys.map((subkey) => subkey.getAlgorithmInfo().algorithm)).toEqual(['ecdh'])
  })

  it('protects the stored key with the strongest iterated S2K', async () => {
    const stored = await openpgp.readPrivateKey({ armoredKey: alice.payload.privateKey })
    for (const packet of [stored.keyPacket, ...stored.subkeys.map((subkey) => subkey.keyPacket)]) {
      expect(packet.s2k.type).toBe('iterated')
      expect(packet.s2k.c).toBe(255)
    }
  })

  it('can generate an RSA key', async () => {
    const rsa = await generateOwnKey({ email: 'rsa@example.com', passphrase: PASS, algorithm: 'rsa' })
    expect(rsa.info.algorithm).toBe('RSA 4096')
  }, 60_000)

  it('keeps characters that would change the user ID out of the display name', async () => {
    const eve = await generateOwnKey({ name: 'Eve <script> "x"', email: 'eve@example.com', passphrase: PASS })
    expect(eve.info.userIds).toEqual(['Eve script x <eve@example.com>'])
    expect(eve.info.emails).toEqual(['eve@example.com'])
  })

  it('validates the address and the passphrase', async () => {
    await expectCode(generateOwnKey({ email: 'not-an-address', passphrase: PASS }), PGP_ERROR.EMAIL_INVALID)
    await expectCode(generateOwnKey({ email: 'a@example.com', passphrase: 'short' }), PGP_ERROR.PASSPHRASE_SHORT)
    await expectCode(generateOwnKey({ email: 'a@example.com' }), PGP_ERROR.PASSPHRASE_SHORT)
  })
})

describe('unlockOwnKey and changeKeyPassphrase', () => {
  it('unlocks with the right passphrase', async () => {
    const key = await unlockOwnKey({ privateKey: alice.payload.privateKey, passphrase: PASS })
    expect(key.isDecrypted()).toBe(true)
    expect(key.getFingerprint().toUpperCase()).toBe(alice.payload.fingerprint)
  })

  it('tells a wrong passphrase from a missing one', async () => {
    await expectCode(unlockOwnKey({ privateKey: alice.payload.privateKey, passphrase: 'wrong passphrase' }), PGP_ERROR.PASSPHRASE_WRONG)
    await expectCode(unlockOwnKey({ privateKey: alice.payload.privateKey, passphrase: '' }), PGP_ERROR.PASSPHRASE_REQUIRED)
  })

  it('refuses what is not a private key', async () => {
    await expectCode(unlockOwnKey({ privateKey: alice.payload.publicKey, passphrase: PASS }), PGP_ERROR.KEY_NOT_PRIVATE)
    await expectCode(unlockOwnKey({ privateKey: 'nonsense', passphrase: PASS }), PGP_ERROR.KEY_PARSE)
  })

  it('re-protects the key under a new passphrase', async () => {
    const next = 'a brand new passphrase'
    const changed = await changeKeyPassphrase({ privateKey: alice.payload.privateKey, currentPassphrase: PASS, newPassphrase: next })
    expect(changed.unlocked.isDecrypted()).toBe(true)
    const reopened = await unlockOwnKey({ privateKey: changed.privateKey, passphrase: next })
    expect(reopened.getFingerprint()).toBe(alice.unlocked.getFingerprint())
    await expectCode(unlockOwnKey({ privateKey: changed.privateKey, passphrase: PASS }), PGP_ERROR.PASSPHRASE_WRONG)
  })

  it('checks both passphrases when changing', async () => {
    await expectCode(changeKeyPassphrase({ privateKey: alice.payload.privateKey, currentPassphrase: PASS, newPassphrase: 'short' }), PGP_ERROR.PASSPHRASE_SHORT)
    await expectCode(changeKeyPassphrase({ privateKey: alice.payload.privateKey, currentPassphrase: 'wrong passphrase', newPassphrase: 'a brand new passphrase' }), PGP_ERROR.PASSPHRASE_WRONG)
  })

  it('wipes an unlocked key', async () => {
    const key = await unlockOwnKey({ privateKey: alice.payload.privateKey, passphrase: PASS })
    wipeUnlockedKey(key)
    expect(key.isDecrypted()).toBe(false)
    // Wiping must not reach the key another part of the app still holds.
    expect(alice.unlocked.isDecrypted()).toBe(true)
    expect(() => wipeUnlockedKey(null)).not.toThrow()
  })
})

describe('importOwnKey', () => {
  it('re-protects a key exported with a weak passphrase under a good one', async () => {
    const { privateKey } = await rawKey({ passphrase: 'weak' })
    const armored = privateKey.armor()

    await expectCode(importOwnKey({ armoredKey: armored, currentPassphrase: 'weak' }), PGP_ERROR.PASSPHRASE_SHORT)
    await expectCode(importOwnKey({ armoredKey: armored, currentPassphrase: 'nope', passphrase: PASS }), PGP_ERROR.PASSPHRASE_WRONG)
    await expectCode(importOwnKey({ armoredKey: armored, passphrase: PASS }), PGP_ERROR.PASSPHRASE_REQUIRED)

    const imported = await importOwnKey({ armoredKey: armored, currentPassphrase: 'weak', passphrase: PASS })
    expect(imported.payload.kind).toBe('own')
    expect(imported.payload.emails).toEqual(['raw@example.com'])
    expect(imported.unlocked.isDecrypted()).toBe(true)
    await unlockOwnKey({ privateKey: imported.payload.privateKey, passphrase: PASS })
    await expectCode(unlockOwnKey({ privateKey: imported.payload.privateKey, passphrase: 'weak' }), PGP_ERROR.PASSPHRASE_WRONG)
  })

  it('keeps a good passphrase the key already had', async () => {
    const { privateKey } = await rawKey({ passphrase: PASS })
    const imported = await importOwnKey({ armoredKey: privateKey.armor(), currentPassphrase: PASS })
    await unlockOwnKey({ privateKey: imported.payload.privateKey, passphrase: PASS })
  })

  it('never lets a key without a passphrase reach the server unprotected', async () => {
    const { privateKey } = await rawKey()
    const armored = privateKey.armor()
    expect(privateKey.isDecrypted()).toBe(true)

    await expectCode(importOwnKey({ armoredKey: armored }), PGP_ERROR.PASSPHRASE_SHORT)
    const imported = await importOwnKey({ armoredKey: armored, passphrase: PASS })
    const stored = await openpgp.readPrivateKey({ armoredKey: imported.payload.privateKey })
    expect(stored.isDecrypted()).toBe(false)
  })

  it('refuses a public key, garbage and several keys', async () => {
    await expectCode(importOwnKey({ armoredKey: alice.payload.publicKey, passphrase: PASS }), PGP_ERROR.KEY_NOT_PRIVATE)
    await expectCode(importOwnKey({ armoredKey: 'nonsense', passphrase: PASS }), PGP_ERROR.KEY_PARSE)
    const two = `${(await rawKey()).privateKey.armor()}\n${(await rawKey()).privateKey.armor()}`
    await expectCode(importOwnKey({ armoredKey: two, passphrase: PASS }), PGP_ERROR.KEY_MULTIPLE)
  })

  it('explains that Argon2-protected keys are not supported here', async () => {
    const { privateKey } = await rawKey({
      passphrase: 'argon-passphrase',
      config: { s2kType: openpgp.enums.s2k.argon2, aeadProtect: true },
    })
    const stored = await openpgp.readPrivateKey({ armoredKey: privateKey.armor() })
    expect(stored.keyPacket.s2k.type).toBe('argon2')
    await expectCode(importOwnKey({ armoredKey: privateKey.armor(), currentPassphrase: 'argon-passphrase', passphrase: PASS }), PGP_ERROR.KEY_PROTECTION_UNSUPPORTED)
    await expectCode(unlockOwnKey({ privateKey: privateKey.armor(), passphrase: 'argon-passphrase' }), PGP_ERROR.KEY_PROTECTION_UNSUPPORTED)
  })

  it('needs an email address to look the key up by', async () => {
    const { privateKey } = await rawKey({ userIDs: [{ name: 'No Mail' }] })
    await expectCode(importOwnKey({ armoredKey: privateKey.armor(), passphrase: PASS }), PGP_ERROR.KEY_NO_EMAIL)
  })
})

describe('describePublicKey and importPublicKey', () => {
  it('describes a public key', async () => {
    const info = await describePublicKey(bob.payload.publicKey)
    expect(info.fingerprint).toBe(bob.payload.fingerprint)
    expect(info.keyId).toBe(bob.payload.fingerprint.slice(-16))
    expect(info.emails).toEqual(['bob@example.org'])
    expect(info.userIds).toEqual(['Bob <bob@example.org>'])
    expect(info.expiresAt).toBeNull()
    expect(info.canEncrypt).toBe(true)
    expect(info.publicKey).toContain('BEGIN PGP PUBLIC KEY BLOCK')
  })

  it('finds the key in a larger paste', async () => {
    const info = await describePublicKey(`Here is my key:\r\n\r\n${bob.payload.publicKey}\r\n\r\nCheers`)
    expect(info.fingerprint).toBe(bob.payload.fingerprint)
  })

  it('refuses a private key, garbage, oversized input and several keys', async () => {
    await expectCode(describePublicKey(bob.payload.privateKey), PGP_ERROR.KEY_NOT_PUBLIC)
    await expectCode(describePublicKey(''), PGP_ERROR.KEY_PARSE)
    await expectCode(describePublicKey('-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----'), PGP_ERROR.KEY_PARSE)
    await expectCode(describePublicKey('x'.repeat(1024 * 1024 + 1)), PGP_ERROR.KEY_PARSE)
    await expectCode(describePublicKey(`${bob.payload.publicKey}\n${carol.payload.publicKey}`), PGP_ERROR.KEY_MULTIPLE)
  })

  it('refuses one block that holds several keys', async () => {
    const [a, b] = [(await rawKey()).publicKey, (await rawKey()).publicKey]
    const merged = await openpgp.armor(openpgp.enums.armor.publicKey, new Uint8Array([...a.write(), ...b.write()]))
    await expectCode(describePublicKey(merged), PGP_ERROR.KEY_MULTIPLE)
  })

  it('drops third-party certifications to keep the key small', async () => {
    const certified = await bob.unlocked.toPublic().signAllUsers([alice.unlocked])
    const before = await openpgp.readKey({ armoredKey: certified.armor() })
    expect(before.users[0].otherCertifications).toHaveLength(1)

    const info = await describePublicKey(certified.armor())
    const after = await openpgp.readKey({ armoredKey: info.publicKey })
    expect(after.users[0].otherCertifications).toHaveLength(0)
    expect(info.publicKey.length).toBeLessThan(certified.armor().length)
    expect(after.getFingerprint()).toBe(before.getFingerprint())
    // The result is still a working key.
    expect(await checkEncryptionKey(info.publicKey)).toMatchObject({ usable: true })
  })

  it('only records addresses and identities that are validly self-certified, and caps them', async () => {
    const many = await rawKey({
      userIDs: Array.from({ length: PGP_MAX_KEY_EMAILS + 5 }, (_, i) => ({ name: `Name ${i}`, email: `User${i}@Example.com` })),
    })
    const info = await describePublicKey(many.publicKey.armor())
    expect(info.emails).toHaveLength(PGP_MAX_KEY_EMAILS)
    expect(info.emails[0]).toBe('user0@example.com')
    expect(info.userIds).toHaveLength(PGP_MAX_KEY_EMAILS)

    // A user ID whose self-certification was removed carries no identity.
    const stripped = await openpgp.readKey({ armoredKey: many.publicKey.armor() })
    stripped.users[0].selfCertifications = []
    const reread = await describePublicKey(stripped.armor())
    expect(reread.emails).not.toContain('user0@example.com')
    expect(reread.emails).toContain('user1@example.com')
  })

  it('reports an expired key but still lets it be imported', async () => {
    const old = await rawKey({ date: new Date(Date.now() - 20 * 86_400_000), keyExpirationTime: 86_400 })
    const info = await importPublicKey(old.publicKey.armor())
    expect(info.expired).toBe(true)
    expect(info.canEncrypt).toBe(false)
    expect(info.expiresAt).not.toBeNull()
  })

  it('refuses a revoked key and a key with no address', async () => {
    const { publicKey } = await openpgp.revokeKey({ key: (await rawKey()).privateKey, format: 'object' })
    expect((await describePublicKey(publicKey.armor())).revoked).toBe(true)
    await expectCode(importPublicKey(publicKey.armor()), PGP_ERROR.KEY_REVOKED)

    const nameless = await rawKey({ userIDs: [{ name: 'No Mail' }] })
    await expectCode(importPublicKey(nameless.publicKey.armor()), PGP_ERROR.KEY_NO_EMAIL)
  })

  // Review L2: the store takes a revocation for a key it already holds, so it must be able to read one.
  it('takes a revoked key when asked to, and says that it is revoked', async () => {
    const { publicKey } = await openpgp.revokeKey({ key: (await rawKey()).privateKey, format: 'object' })
    await expectCode(importPublicKey(publicKey.armor(), { acceptRevoked: false }), PGP_ERROR.KEY_REVOKED)

    const info = await importPublicKey(publicKey.armor(), { acceptRevoked: true })
    expect(info).toMatchObject({ revoked: true, canEncrypt: false, canSign: false, expired: false, emails: ['raw@example.com'] })
    // A revoked key is never usable for encryption, whatever the caller accepted.
    expect(encryptionVerdict(info)).toEqual({ usable: false, reason: PGP_ERROR.KEY_REVOKED })
  })

  it('still wants an address on a revoked key, and refuses a private block', async () => {
    const nameless = await rawKey({ userIDs: [{ name: 'No Mail' }] })
    const { publicKey } = await openpgp.revokeKey({ key: nameless.privateKey, format: 'object' })
    await expectCode(importPublicKey(publicKey.armor(), { acceptRevoked: true }), PGP_ERROR.KEY_NO_EMAIL)
    await expectCode(importPublicKey(bob.payload.privateKey, { acceptRevoked: true }), PGP_ERROR.KEY_NOT_PUBLIC)
  })
})

// Review M6: the Worker refuses a public key above its per-key cap, so the client says so
// first, with something the user can act on, instead of a failed request to retry.
describe('toKeyPayload and the size of a key', () => {
  const info = (publicKey) => ({ fingerprint: 'AB'.repeat(20), emails: ['a@example.com'], publicKey })

  it('carries what the Worker needs, and the private backup only for an own key', () => {
    expect(toKeyPayload(info('PUBLIC'), 'contact', 'PRIVATE')).toEqual({
      kind: 'contact',
      fingerprint: 'AB'.repeat(20),
      emails: ['a@example.com'],
      publicKey: 'PUBLIC',
    })
    expect(toKeyPayload(info('PUBLIC'), 'own', 'PRIVATE')).toMatchObject({ kind: 'own', privateKey: 'PRIVATE' })
  })

  it('takes a public key up to the Worker\'s cap and refuses one character more', () => {
    expect(toKeyPayload(info('A'.repeat(PGP_MAX_PUBLIC_KEY_CHARS)), 'contact').publicKey).toHaveLength(PGP_MAX_PUBLIC_KEY_CHARS)
    for (const kind of ['contact', 'own']) {
      let error
      try {
        toKeyPayload(info('A'.repeat(PGP_MAX_PUBLIC_KEY_CHARS + 1)), kind, 'PRIVATE')
      } catch (caught) {
        error = caught
      }
      expect(error, kind).toBeInstanceOf(PgpError)
      expect(error.code, kind).toBe(PGP_ERROR.KEY_TOO_LARGE)
    }
  })

  it('leaves real keys far below the cap', async () => {
    const many = await rawKey({ userIDs: Array.from({ length: PGP_MAX_KEY_EMAILS }, (_, i) => ({ email: `user${i}@example.com` })) })
    const rsa = await rawKey({ type: 'rsa', rsaBits: 2048, curve: undefined })
    for (const key of [alice.payload.publicKey, many.publicKey.armor(), rsa.publicKey.armor()]) {
      expect(key.length).toBeLessThan(PGP_MAX_PUBLIC_KEY_CHARS / 4)
    }
  }, 60_000)
})

describe('checkEncryptionKey', () => {
  it('says why a key can not be used', async () => {
    expect(await checkEncryptionKey(bob.payload.publicKey)).toMatchObject({ usable: true })

    const old = await rawKey({ date: new Date(Date.now() - 20 * 86_400_000), keyExpirationTime: 86_400 })
    expect(await checkEncryptionKey(old.publicKey.armor())).toMatchObject({ usable: false, reason: PGP_ERROR.KEY_EXPIRED })

    const { publicKey } = await openpgp.revokeKey({ key: (await rawKey()).privateKey, format: 'object' })
    expect(await checkEncryptionKey(publicKey.armor())).toMatchObject({ usable: false, reason: PGP_ERROR.KEY_REVOKED })

    expect(await checkEncryptionKey('garbage')).toEqual({ usable: false, reason: PGP_ERROR.KEY_PARSE })
    expect(await checkEncryptionKey(bob.payload.privateKey)).toEqual({ usable: false, reason: PGP_ERROR.KEY_NOT_PUBLIC })
  })
})

describe('readStoredKey', () => {
  it('reads the fingerprint and the addresses from the key itself, public or private block', async () => {
    const pub = await readStoredKey(bob.payload.publicKey)
    expect(pub).toMatchObject({ type: 'public', fingerprint: bob.payload.fingerprint, emails: ['bob@example.org'], canEncrypt: true })

    // The public part of a passphrase-protected private key is readable without the passphrase.
    const priv = await readStoredKey(bob.payload.privateKey)
    expect(priv).toMatchObject({ type: 'private', fingerprint: bob.payload.fingerprint, emails: ['bob@example.org'] })
    expect(priv.publicKey).toContain('BEGIN PGP PUBLIC KEY BLOCK')
    expect(priv.publicKey).not.toContain('PRIVATE')
    expect(await readStoredKey(priv.publicKey)).toMatchObject({ type: 'public', fingerprint: bob.payload.fingerprint })
  })

  it('says nothing about input that is not exactly one readable key', async () => {
    expect(await readStoredKey('')).toBeNull()
    expect(await readStoredKey(undefined)).toBeNull()
    expect(await readStoredKey('garbage')).toBeNull()
    expect(await readStoredKey('-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----')).toBeNull()
    expect(await readStoredKey(`${bob.payload.publicKey}\n${carol.payload.publicKey}`)).toBeNull()
    expect(await readStoredKey('x'.repeat(1024 * 1024 + 1))).toBeNull()
  })

  it('still describes a key none of whose user IDs counts any more', async () => {
    const raw = await rawKey()
    const stripped = await openpgp.readKey({ armoredKey: raw.publicKey.armor() })
    stripped.users[0].selfCertifications = []
    // Importing such a key is refused ...
    await expectCode(importPublicKey(stripped.armor()), PGP_ERROR.KEY_NO_EMAIL)
    // ... but it is still a key: it has a fingerprint and no addresses.
    expect(await readStoredKey(stripped.armor())).toMatchObject({
      type: 'public',
      fingerprint: raw.publicKey.getFingerprint().toUpperCase(),
      emails: [],
    })
  })
})

describe('encryptionVerdict', () => {
  it('says whether a described key can receive mail, and why not', () => {
    expect(encryptionVerdict({ canEncrypt: true, revoked: false, expired: false })).toEqual({ usable: true })
    expect(encryptionVerdict({ canEncrypt: false, revoked: true, expired: true })).toEqual({ usable: false, reason: PGP_ERROR.KEY_REVOKED })
    expect(encryptionVerdict({ canEncrypt: false, revoked: false, expired: true })).toEqual({ usable: false, reason: PGP_ERROR.KEY_EXPIRED })
    expect(encryptionVerdict({ canEncrypt: false, revoked: false, expired: false })).toEqual({ usable: false, reason: PGP_ERROR.KEY_NO_ENCRYPTION })
  })
})

describe('encrypting and decrypting', () => {
  const TEXT = 'Merhaba Bob\nsatır 2 — ünïcode ✓   \n\n  indented\nSon.'

  async function encryptedFromAliceToBob(text = TEXT, extra = {}) {
    return encryptText({
      text,
      publicKeys: [bob.payload.publicKey, alice.unlocked],
      signingKey: alice.unlocked,
      ...extra,
    })
  }

  it('round-trips an encrypted and signed message', async () => {
    const armored = await encryptedFromAliceToBob()
    expect(armored.startsWith('-----BEGIN PGP MESSAGE-----')).toBe(true)
    expect(armored).not.toContain('Merhaba')

    const received = await decryptMessage({ armored, privateKeys: [bob.unlocked], verificationKeys: [alice.payload.publicKey] })
    expect(received.data).toBe(TEXT)
    expect(received.signature).toMatchObject({ status: SIGNATURE_STATUS.VALID, fingerprint: alice.payload.fingerprint })

    // The sender can read the copy that lands in Sent.
    const sent = await decryptMessage({ armored, privateKeys: [alice.unlocked], verificationKeys: [alice.payload.publicKey] })
    expect(sent.data).toBe(TEXT)
    expect(sent.signature.status).toBe(SIGNATURE_STATUS.VALID)
  })

  it('reports no signature for an unsigned message', async () => {
    const armored = await encryptText({ text: 'plain secret', publicKeys: [bob.payload.publicKey] })
    const received = await decryptMessage({ armored, privateKeys: [bob.unlocked], verificationKeys: [alice.payload.publicKey] })
    expect(received.data).toBe('plain secret')
    expect(received.signature).toEqual({ status: SIGNATURE_STATUS.NONE })
  })

  it('calls a signature from a key the reader does not have "unknown", never "valid"', async () => {
    const armored = await encryptedFromAliceToBob()
    for (const verificationKeys of [[], [carol.payload.publicKey], ['not a key at all']]) {
      const received = await decryptMessage({ armored, privateKeys: [bob.unlocked], verificationKeys })
      expect(received.signature.status).toBe(SIGNATURE_STATUS.UNKNOWN)
      expect(received.signature.keyId).toBe(alice.payload.fingerprint.slice(-16).toLowerCase())
    }
  })

  it('refuses a message that is not for the reader', async () => {
    const armored = await encryptedFromAliceToBob()
    await expectCode(decryptMessage({ armored, privateKeys: [carol.unlocked] }), PGP_ERROR.NOT_FOR_YOU)
  })

  it('needs an unlocked key', async () => {
    const armored = await encryptedFromAliceToBob()
    const locked = await openpgp.readPrivateKey({ armoredKey: bob.payload.privateKey })
    await expectCode(decryptMessage({ armored, privateKeys: [locked] }), PGP_ERROR.KEY_LOCKED)
    await expectCode(decryptMessage({ armored, privateKeys: [] }), PGP_ERROR.KEY_LOCKED)
    await expectCode(encryptedFromAliceToBob(TEXT, { signingKey: locked }), PGP_ERROR.KEY_LOCKED)
  })

  it('reports damage and unreadable input', async () => {
    const armored = await encryptedFromAliceToBob()
    const lines = armored.split('\n')
    const middle = Math.floor(lines.length / 2)
    lines[middle] = `${lines[middle].slice(0, 5)}${lines[middle][5] === 'A' ? 'B' : 'A'}${lines[middle].slice(6)}`
    const error = await decryptMessage({ armored: lines.join('\n'), privateKeys: [bob.unlocked] }).then(() => null, (caught) => caught)
    expect(error).toBeInstanceOf(PgpError)
    expect([PGP_ERROR.MESSAGE_DAMAGED, PGP_ERROR.MESSAGE_PARSE, PGP_ERROR.DECRYPT_FAILED]).toContain(error.code)

    await expectCode(decryptMessage({ armored: armored.slice(0, armored.length - 80), privateKeys: [bob.unlocked] }), PGP_ERROR.MESSAGE_PARSE)
    await expectCode(decryptMessage({ armored: 'not a message', privateKeys: [bob.unlocked] }), PGP_ERROR.MESSAGE_PARSE)
  })

  it('encrypts to every recipient exactly once', async () => {
    const armored = await encryptText({
      text: 'to all',
      publicKeys: [bob.payload.publicKey, carol.payload.publicKey, bob.payload.publicKey, bob.unlocked],
    })
    const message = await openpgp.readMessage({ armoredMessage: armored })
    expect(message.getEncryptionKeyIDs()).toHaveLength(2)
    for (const key of [bob.unlocked, carol.unlocked]) {
      expect((await decryptMessage({ armored, privateKeys: [key] })).data).toBe('to all')
    }
  })

  it('hides the recipients of a Bcc message with a wildcard', async () => {
    const armored = await encryptText({ text: 'blind', publicKeys: [bob.payload.publicKey, carol.payload.publicKey], wildcard: true })
    const message = await openpgp.readMessage({ armoredMessage: armored })
    expect(message.getEncryptionKeyIDs().map((id) => id.toHex())).toEqual(['0000000000000000', '0000000000000000'])
    for (const key of [bob.unlocked, carol.unlocked]) {
      expect((await decryptMessage({ armored, privateKeys: [key] })).data).toBe('blind')
    }
  })

  it('refuses to encrypt for only some of the recipients', async () => {
    const old = await rawKey({ date: new Date(Date.now() - 20 * 86_400_000), keyExpirationTime: 86_400 })
    const error = await expectCode(
      encryptText({ text: 'x', publicKeys: [bob.payload.publicKey, old.publicKey.armor()] }),
      PGP_ERROR.RECIPIENT_KEY_UNUSABLE,
    )
    expect(error.detail).toMatchObject({ emails: ['raw@example.com'], reason: PGP_ERROR.KEY_EXPIRED })

    await expectCode(encryptText({ text: 'x', publicKeys: [] }), PGP_ERROR.NO_RECIPIENT_KEY)
    await expectCode(encryptText({ text: 'x', publicKeys: ['garbage'] }), PGP_ERROR.KEY_PARSE)
    await expectCode(encryptText({ text: 'x', publicKeys: [bob.payload.privateKey] }), PGP_ERROR.KEY_NOT_PUBLIC)
  })

  it('refuses a signing key that can no longer sign', async () => {
    const old = await rawKey({ date: new Date(Date.now() - 20 * 86_400_000), keyExpirationTime: 86_400 })
    expect(old.privateKey.isDecrypted()).toBe(true)
    await expectCode(encryptText({ text: 'x', publicKeys: [bob.payload.publicKey], signingKey: old.privateKey }), PGP_ERROR.KEY_NO_SIGNING)
    await expectCode(signText({ text: 'x', signingKey: old.privateKey }), PGP_ERROR.KEY_NO_SIGNING)
  })

  it('finds which of the reader\'s keys a message is addressed to', async () => {
    const candidates = [alice, bob, carol].map((key, id) => ({ id, publicKey: key.payload.publicKey }))
    const direct = await encryptText({ text: 'x', publicKeys: [bob.payload.publicKey, alice.payload.publicKey] })
    expect(await selectKeysForMessage(direct, candidates)).toEqual([0, 1])

    const blind = await encryptText({ text: 'x', publicKeys: [bob.payload.publicKey], wildcard: true })
    expect(await selectKeysForMessage(blind, candidates)).toEqual([0, 1, 2])

    await expectCode(selectKeysForMessage('nonsense', candidates), PGP_ERROR.MESSAGE_PARSE)
    expect(await selectKeysForMessage(direct, [{ id: 'broken', publicKey: 'garbage' }])).toEqual([])
  })

  it('encrypts an attachment to a binary .pgp file and keeps its name', async () => {
    const data = new Uint8Array(70_000).map((_, index) => index % 251)
    const encrypted = await encryptBytes({
      data,
      filename: 'report.pdf',
      publicKeys: [bob.payload.publicKey, alice.unlocked],
      signingKey: alice.unlocked,
    })
    expect(encrypted).toBeInstanceOf(Uint8Array)
    // Binary, not armored.
    expect(new TextDecoder().decode(encrypted.slice(0, 10))).not.toContain('-----BEGIN')

    const received = await decryptMessage({ armored: encrypted, privateKeys: [bob.unlocked], verificationKeys: [alice.payload.publicKey], binary: true })
    expect(received.filename).toBe('report.pdf')
    expect(Buffer.from(received.data).equals(Buffer.from(data))).toBe(true)
    expect(received.signature.status).toBe(SIGNATURE_STATUS.VALID)
  })
})

// Review M5: ciphertext of a few KB can expand to gigabytes, and the reader pays for it.
describe('decompression limits', () => {
  const MIB = 1024 * 1024

  // What a hostile sender can make. The app never compresses what it sends, so this
  // goes straight to OpenPGP.js with zlib turned on.
  async function compressedFor(recipient, { size, text = false, armor = true }) {
    const encryptionKeys = await openpgp.readKey({ armoredKey: recipient.payload.publicKey })
    const message = await openpgp.createMessage(text ? { text: 'A'.repeat(size) } : { binary: new Uint8Array(size).fill(65) })
    return openpgp.encrypt({
      message,
      encryptionKeys,
      format: armor ? 'armored' : 'binary',
      config: { preferredCompressionAlgorithm: openpgp.enums.compression.zlib },
    })
  }

  it('refuses a mail body that expands to far more than a mail body', async () => {
    const armored = await compressedFor(bob, { size: 12 * MIB, text: true })
    // A small mail: the whole point of the attack.
    expect(armored.length).toBeLessThan(100_000)
    await expectCode(decryptMessage({ armored, privateKeys: [bob.unlocked] }), PGP_ERROR.MESSAGE_TOO_LARGE)
  }, 30_000)

  it('still decrypts a long compressed text', async () => {
    const armored = await compressedFor(bob, { size: 7 * MIB, text: true })
    const received = await decryptMessage({ armored, privateKeys: [bob.unlocked] })
    expect(received.data).toBe('A'.repeat(7 * MIB))
  }, 30_000)

  it('refuses an attachment that expands past the file limit', async () => {
    const encrypted = await compressedFor(bob, { size: 80 * MIB, armor: false })
    expect(encrypted.length).toBeLessThan(200_000)
    await expectCode(decryptMessage({ armored: encrypted, privateKeys: [bob.unlocked], binary: true }), PGP_ERROR.MESSAGE_TOO_LARGE)
  }, 60_000)

  it('applies the same limit to the encrypted part of a PGP/MIME mail', async () => {
    // Armored text like a mail body, but read as bytes: it is a whole MIME entity.
    const armored = await compressedFor(bob, { size: 80 * MIB })
    await expectCode(decryptMessage({ armored, privateKeys: [bob.unlocked], binary: true }), PGP_ERROR.MESSAGE_TOO_LARGE)
  }, 60_000)

  it('still decrypts the largest attachment a mail can carry', async () => {
    // The Worker accepts up to 25 MiB for a whole mail (MAIL_LIMITS in mail-worker).
    const block = new Uint8Array(65_536).map((_, index) => (index * 31 + 7) % 251)
    const data = new Uint8Array(25 * MIB)
    for (let at = 0; at < data.length; at += block.length) data.set(block, at)
    const encrypted = await encryptBytes({ data, filename: 'big.bin', publicKeys: [bob.payload.publicKey] })

    const received = await decryptMessage({ armored: encrypted, privateKeys: [bob.unlocked], binary: true })
    expect(received.filename).toBe('big.bin')
    expect(Buffer.from(received.data).equals(Buffer.from(data))).toBe(true)
  }, 60_000)

  it('still decrypts a compressed file whose sender\'s compression saved a lot', async () => {
    const encrypted = await compressedFor(bob, { size: 40 * MIB, armor: false })
    const received = await decryptMessage({ armored: encrypted, privateKeys: [bob.unlocked], binary: true })
    expect(received.data.length).toBe(40 * MIB)
  }, 60_000)

  // OpenPGP.js hands back lazily filled streams of chunks; read one to the end.
  async function readAll(value) {
    if (typeof value === 'string' || value instanceof Uint8Array) return value
    const reader = value.getReader()
    const chunks = []
    for (let part = await reader.read(); !part.done; part = await reader.read()) chunks.push(part.value)
    return typeof chunks[0] === 'string' ? chunks.join('') : Buffer.concat(chunks)
  }

  it('refuses to expand a message that is only compressed, before any key is looked at', async () => {
    // No encryption at all: OpenPGP.js unpacks this while it reads the message.
    const literal = await openpgp.createMessage({ binary: new Uint8Array(12 * MIB).fill(65) })
    const bytes = await readAll(literal.compress(openpgp.enums.compression.zlib).write())
    const armored = await readAll(openpgp.armor(openpgp.enums.armor.message, bytes))
    expect(armored.length).toBeGreaterThan(1000)
    expect(armored.length).toBeLessThan(100_000)

    const candidates = [{ id: 'bob', publicKey: bob.payload.publicKey }]
    await expectCode(selectKeysForMessage(armored, candidates), PGP_ERROR.MESSAGE_TOO_LARGE)
    await expectCode(decryptMessage({ armored, privateKeys: [bob.unlocked] }), PGP_ERROR.MESSAGE_TOO_LARGE)
    // The limit follows what is being opened: 12 MiB is fine for a file, and then it is just not for anyone's key.
    expect(await selectKeysForMessage(armored, candidates, { binary: true })).toEqual([])
  }, 30_000)

  it('leaves room for everything the app itself can send and receive', () => {
    expect(PGP_MAX_TEXT_BYTES).toBeGreaterThan(PGP_MAX_BODY_BYTES)
    expect(PGP_MAX_FILE_BYTES).toBeGreaterThanOrEqual(25 * MIB)
    expect(PGP_MAX_FILE_BYTES).toBeGreaterThan(PGP_MAX_TEXT_BYTES)
  })
})

describe('signing and verifying', () => {
  const TEXT = 'Hello\n- dash line\nFrom me   \n  indented\nend'

  it('clear-signs a text and verifies it', async () => {
    const armored = await signText({ text: TEXT, signingKey: alice.unlocked })
    expect(armored.startsWith('-----BEGIN PGP SIGNED MESSAGE-----')).toBe(true)
    expect(armored).toContain('- - dash line')

    const verified = await verifyCleartext({ armored, verificationKeys: [alice.payload.publicKey] })
    // Dash-escaping is undone and trailing blanks are canonicalized away.
    expect(verified.text).toBe('Hello\n- dash line\nFrom me\n  indented\nend')
    expect(verified.signature).toMatchObject({ status: SIGNATURE_STATUS.VALID, fingerprint: alice.payload.fingerprint })
  })

  it('flags a tampered text as invalid, not unknown', async () => {
    const armored = await signText({ text: TEXT, signingKey: alice.unlocked })
    const tampered = armored.replace('Hello', 'HELLO')
    const verified = await verifyCleartext({ armored: tampered, verificationKeys: [alice.payload.publicKey] })
    expect(verified.text.startsWith('HELLO')).toBe(true)
    expect(verified.signature.status).toBe(SIGNATURE_STATUS.INVALID)
  })

  it('calls a signature by a key the reader does not have "unknown"', async () => {
    const armored = await signText({ text: TEXT, signingKey: alice.unlocked })
    for (const verificationKeys of [[], [carol.payload.publicKey]]) {
      expect((await verifyCleartext({ armored, verificationKeys })).signature.status).toBe(SIGNATURE_STATUS.UNKNOWN)
    }
  })

  it('needs an unlocked key and a readable block', async () => {
    const locked = await openpgp.readPrivateKey({ armoredKey: alice.payload.privateKey })
    await expectCode(signText({ text: TEXT, signingKey: locked }), PGP_ERROR.KEY_LOCKED)
    await expectCode(signText({ text: TEXT, signingKey: null }), PGP_ERROR.KEY_LOCKED)
    await expectCode(verifyCleartext({ armored: 'nonsense', verificationKeys: [] }), PGP_ERROR.MESSAGE_PARSE)
  })

  it('wraps an oversized line before signing so the signature survives transport', async () => {
    const paragraph = Array.from({ length: 600 }, (_, i) => `word${i}`).join(' ')
    const armored = await signText({ text: paragraph, signingKey: alice.unlocked })
    const verified = await verifyCleartext({ armored, verificationKeys: [alice.payload.publicKey] })
    expect(verified.signature.status).toBe(SIGNATURE_STATUS.VALID)
    expect(verified.text).toBe(wrapLongLines(paragraph))
    expect(Math.max(...verified.text.split('\n').map((line) => line.length))).toBeLessThanOrEqual(900)
  })
})

// Review L2: OpenPGP.js judges a signature by the key as it was when the signature says it was made.
// What the key is now (expired, revoked) must be reported beside the verdict, not lost.
describe('signatures by a key that is no longer in good standing (review L2)', () => {
  const DAY = 86_400_000
  const signAt = async (signingKeys, text, date) =>
    openpgp.sign({ message: await openpgp.createCleartextMessage({ text }), signingKeys, date })
  const check = (armored, ...keys) => verifyCleartext({ armored, verificationKeys: keys.map((key) => key.toPublic().armor()) })
  /** A key made on 1 January 2020 whose validity ends on 31 December 2020. */
  const lapsed = (options = {}) => rawKey({ date: new Date('2020-01-01'), keyExpirationTime: 365 * 86_400, ...options })
  const reason = (name) => openpgp.enums.reasonForRevocation[name]
  const revokeAs = (key, name, date) => openpgp.revokeKey({ key, reasonForRevocation: { flag: reason(name), string: '' }, date, format: 'object' })

  it('says nothing about a key in good standing', async () => {
    const { privateKey } = await rawKey()
    const { signature } = await check(await signAt(privateKey, 'fine'), privateKey)
    expect(signature.status).toBe(SIGNATURE_STATUS.VALID)
    expect(signature).not.toHaveProperty('signerKey')
  })

  it('a signature dated inside the validity of a key that has expired is valid, and the expiry is reported', async () => {
    const { privateKey } = await lapsed()
    const armored = await signAt(privateKey, 'back-dated', new Date('2020-06-01'))
    const { signature } = await check(armored, privateKey)
    expect(signature).toMatchObject({ status: SIGNATURE_STATUS.VALID, created: '2020-06-01T00:00:00.000Z' })
    expect(signature.signerKey).toEqual({ revoked: false, expired: true, expiresAt: '2020-12-31T00:00:00.000Z' })
  })

  it('reports a signing subkey that has expired, though the primary key has not', async () => {
    const { privateKey } = await rawKey({ date: new Date('2020-01-01'), subkeys: [{ sign: true, keyExpirationTime: 365 * 86_400 }] })
    const armored = await signAt(privateKey, 'by the subkey', new Date('2020-06-01'))
    const { signature } = await check(armored, privateKey)
    expect(signature.status).toBe(SIGNATURE_STATUS.VALID)
    expect(signature.signerKey).toEqual({ revoked: false, expired: true, expiresAt: '2020-12-31T00:00:00.000Z' })
  })

  it('reports a key its owner retired: what it signed before still verifies, with the revocation noted', async () => {
    const { privateKey } = await rawKey({ date: new Date('2020-01-01') })
    const before = await signAt(privateKey, 'before', new Date('2020-06-01'))
    const after = await signAt(privateKey, 'after', new Date('2021-06-01'))
    const { publicKey: retired } = await revokeAs(privateKey, 'keyRetired', new Date('2021-01-01'))

    const old = (await check(before, retired)).signature
    expect(old.status).toBe(SIGNATURE_STATUS.VALID)
    expect(old.signerKey).toEqual({ revoked: true, expired: false, expiresAt: '' })
    // Dated after the revocation, it is refused outright.
    expect((await check(after, retired)).signature).toMatchObject({ status: SIGNATURE_STATUS.INVALID, signerKey: { revoked: true } })
  })

  it('reports a key that was revoked as compromised: invalid, and the revocation is the reason', async () => {
    const { privateKey } = await rawKey({ date: new Date('2020-01-01') })
    const armored = await signAt(privateKey, 'stolen', new Date('2020-06-01'))
    const { publicKey: burned } = await revokeAs(privateKey, 'keyCompromised', new Date('2021-01-01'))
    const { signature } = await check(armored, burned)
    expect(signature).toMatchObject({ status: SIGNATURE_STATUS.INVALID, signerKey: { revoked: true } })
    expect(signature.reason).toMatch(/revoked/i)
  })

  it('reports a signing subkey that was revoked, though the primary key was not', async () => {
    const { privateKey } = await rawKey({ date: new Date('2020-01-01'), subkeys: [{ sign: true }] })
    const armored = await signAt(privateKey, 'by the subkey', new Date('2020-06-01'))
    const [subkey] = privateKey.subkeys
    privateKey.subkeys = [await subkey.revoke(privateKey.keyPacket, { flag: reason('keyRetired'), string: '' }, new Date('2021-01-01'))]

    expect(await privateKey.isRevoked()).toBe(false)
    const { signature } = await check(armored, privateKey)
    expect(signature.status).toBe(SIGNATURE_STATUS.VALID)
    expect(signature.signerKey).toEqual({ revoked: true, expired: false, expiresAt: '' })
  })

  it('reports the signature whose key is in doubt among equally valid ones, in whatever order they come', async () => {
    const good = await rawKey({ date: new Date('2020-01-01') })
    const old = await lapsed({ userIDs: [{ email: 'old@example.com' }] })
    for (const signingKeys of [[good.privateKey, old.privateKey], [old.privateKey, good.privateKey]]) {
      const armored = await signAt(signingKeys, 'two signers', new Date('2020-06-01'))
      const { signature } = await check(armored, good.privateKey, old.privateKey)
      expect(signature.status).toBe(SIGNATURE_STATUS.VALID)
      expect(signature.fingerprint).toBe(old.privateKey.getFingerprint().toUpperCase())
      expect(signature.signerKey).toMatchObject({ expired: true })
    }
  })

  it('has nothing to say about a signer it does not know', async () => {
    const { privateKey } = await lapsed()
    const stranger = await rawKey({ userIDs: [{ email: 'stranger@example.com' }] })
    const { signature } = await check(await signAt(privateKey, 'who?', new Date('2020-06-01')), stranger.privateKey)
    expect(signature.status).toBe(SIGNATURE_STATUS.UNKNOWN)
    expect(signature).not.toHaveProperty('signerKey')
  })
})
