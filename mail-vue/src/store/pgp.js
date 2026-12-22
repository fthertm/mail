import { defineStore } from 'pinia'
import { addPgpKey, deletePgpKey, exportPgpKey, listOwnPgpKeys, listPgpKeys, lookupPgpKeys } from '@/request/pgp.js'
import {
  PGP_ERROR,
  PgpError,
  addressOwners,
  changeKeyPassphrase,
  decryptMessage,
  encryptionVerdict,
  generateOwnKey,
  importOwnKey,
  importPublicKey,
  isKeyEmail,
  normalizeKeyEmail,
  readStoredKey,
  selectKeysForMessage,
  sharedAddresses,
  toKeyPayload,
  unlockOwnKey,
  verifyCleartext,
  wipeUnlockedKey,
} from '@/utils/pgp.js'
import { registerUserScopedCacheReset } from '@/utils/user-scoped-cache.js'

/**
 * OpenPGP keys of the signed-in user.
 *
 * What lives where, and why:
 *
 *  - `ownKeys` / `contacts` (reactive): the key directory from the Worker. Own
 *    rows carry the passphrase-protected private key — it is useless without
 *    the passphrase — and nothing here is ever persisted (no `persist` option;
 *    a key or a decrypted message must not reach localStorage).
 *  - The Worker keeps a fingerprint and a list of addresses beside every key
 *    but can not read the key, so those columns are only claims. Nothing here
 *    acts on a claim: the fingerprint and the addresses of every row are read
 *    from the key itself (`readStoredKey`). An own row's public key is taken
 *    from its own private block. A row whose claims do not hold is not used —
 *    it is kept apart (`ownRejected`, a contact's `status`) so the key manager
 *    can show it and the user can delete it.
 *  - `unlockedKeys` (module level, NOT reactive): the decrypted key objects.
 *    Vue would wrap them in proxies and anything that snapshots state (devtools,
 *    persistence plugins) could reach secret material. They are wiped on lock,
 *    after `IDLE_LOCK_MS` without use, and on logout.
 *  - `plaintext` (reactive, memory only): decrypted message views by email id.
 *    Cleared whenever keys are locked, so locking really takes the mail back
 *    out of view.
 *  - `signed` (reactive, memory only): the verified text of clear-signed mail by
 *    email id. It is the mail's own body, not a secret, so locking keeps it.
 */

const IDLE_LOCK_MS = 15 * 60 * 1000
const LOOKUP_TTL_MS = 60 * 1000
// The Worker accepts at most this many addresses per lookup (PGP_LIMITS.MAX_LOOKUP_EMAILS).
const LOOKUP_CHUNK = 50

const unlockedKeys = new Map()
const lookupCache = new Map()
// Sets of keys the user agreed to encrypt to although an address has several
// (see `isKeySetConfirmed`). Memory only, like everything here.
const confirmedKeySets = new Set()
let idleTimer = null
let loadPromise = null
let pendingUnlock = null
// Bumped whenever keys are wiped. A decryption that was running at that moment
// notices and drops its result instead of putting plaintext back into view.
let lockEpoch = 0
// Bumped on logout / account switch only (locking does not count). A request
// that was in flight at that moment must not write its answer into the state of
// whoever is signed in next.
let resetEpoch = 0
// Bumped whenever the contact rows are replaced; a check that was running on
// the old rows drops its result.
let contactsGeneration = 0
let contactCheck = null

/**
 * A key that was made, imported or re-protected is unlocked once the Worker has
 * stored it. If the user signed out in between, it must not be handed to whoever
 * signs in next: wipe it and give up (review L3).
 */
function refuseAfterSignOut(epoch, key) {
  if (epoch === resetEpoch) return
  wipeUnlockedKey(key)
  throw new PgpError(PGP_ERROR.CANCELLED)
}

function armIdleTimer() {
  clearTimeout(idleTimer)
  idleTimer = null
  if (unlockedKeys.size) idleTimer = setTimeout(() => usePgpStore().lock(), IDLE_LOCK_MS)
}

function serverError(error) {
  if (error instanceof PgpError) return error
  // The Worker answers 409 for "limit reached" and "stored with another role".
  const code = error?.code === 409 ? PGP_ERROR.SERVER_CONFLICT : PGP_ERROR.SERVER_FAILED
  return new PgpError(code, { cause: error })
}

const newestFirst = (a, b) => String(b.createTime).localeCompare(String(a.createTime))

const fingerprintOf = (value) => String(value ?? '').replace(/\s+/g, '').toUpperCase()
const claimedEmails = (row) => (Array.isArray(row?.emails) ? row.emails.map(normalizeKeyEmail) : [])

/**
 * Own rows as the Worker lists them, checked against the private keys inside
 * them. The fingerprint, the addresses and the public key of a row are those of
 * its private block (readable without the passphrase), whatever the columns say.
 * A row whose private block is not the key it claims to be is kept apart.
 */
async function verifyOwnRows(rows) {
  const keys = []
  const rejected = []
  for (const row of rows) {
    const info = await readStoredKey(row.privateKey)
    const problem =
      !info || info.type !== 'private' ? 'unreadable' : info.fingerprint !== fingerprintOf(row.fingerprint) ? 'mismatch' : ''
    if (problem) {
      rejected.push({
        keyId: row.keyId,
        kind: 'own',
        createTime: row.createTime,
        problem,
        // What the key really is, for display; never what the row claimed.
        fingerprint: info?.fingerprint ?? '',
        emails: info?.emails ?? [],
      })
      continue
    }
    keys.push({ ...row, fingerprint: info.fingerprint, emails: info.emails, publicKey: info.publicKey })
  }
  return { keys, rejected }
}

/**
 * One row of a lookup, read from its key. `problem` is empty when the key is a
 * public key whose fingerprint is the one the row claims.
 */
async function readLookupRow(row) {
  const info = await readStoredKey(row?.publicKey)
  if (!info || info.type !== 'public') return { info: null, problem: 'unreadable' }
  return { info, problem: info.fingerprint === fingerprintOf(row.fingerprint) ? '' : 'fingerprint' }
}

/** A contact as listed: nothing is known about the key until `checkContacts` has read it. */
const pendingContact = (row) => ({
  keyId: row.keyId,
  kind: 'contact',
  createTime: row.createTime,
  // 'unchecked' | 'ok' | 'mismatch' | 'unreadable' | 'missing'
  status: 'unchecked',
  fingerprint: '',
  emails: [],
  notCarried: [],
  // What the key says about itself once it has been read (review L2).
  revoked: false,
  expired: false,
  claimed: { fingerprint: row.fingerprint, emails: claimedEmails(row) },
})

const keySetId = (email, fingerprints) => `${normalizeKeyEmail(email)}|${[...fingerprints].map(fingerprintOf).sort().join(',')}`

export const usePgpStore = defineStore('pgp', {
  state: () => ({
    loaded: false,
    loading: false,
    // Own keys whose private block is the key the row claims. Fingerprint,
    // addresses and public key are the key's own, not the Worker's.
    ownKeys: [],
    // Own rows that failed that check ({ keyId, problem, fingerprint, emails }):
    // listed in the key manager so they can be deleted, used for nothing else.
    ownRejected: [],
    // Contact rows. `fingerprint` and `emails` stay empty until `checkContacts`
    // has read the key and then hold what the key says (see `pendingContact`).
    contacts: [],
    // Fingerprints of the unlocked own keys; the key objects are outside state.
    unlocked: [],
    // Set while the passphrase dialog should be open: { fingerprints }.
    unlockRequest: null,
    plaintext: {},
    signed: {},
  }),

  getters: {
    isUnlocked: (state) => (fingerprint) => state.unlocked.includes(fingerprint),
    /** Own keys that carry `email`, newest first. */
    ownKeysFor: (state) => (email) => {
      const address = normalizeKeyEmail(email)
      return state.ownKeys.filter((key) => key.emails.includes(address)).sort(newestFirst)
    },
  },

  actions: {
    /* -------------------------------------------------------------- load */

    load(force = false) {
      if (loadPromise) {
        if (!force) return loadPromise
        // A forced reload follows a change; an older in-flight request may
        // predate it, so wait for that one and fetch again.
        return loadPromise.catch(() => {}).then(() => this.load(true))
      }
      if (this.loaded && !force) return Promise.resolve()

      this.loading = true
      const epoch = resetEpoch
      const attempt = Promise.all([listPgpKeys(), listOwnPgpKeys()])
        .then(async ([list, own]) => {
          const verified = await verifyOwnRows(own)
          // Signed out (or switched account) while this was running: the rows
          // are not the new user's to see.
          if (epoch !== resetEpoch) return
          this.contacts = list.filter((key) => key.kind === 'contact').map(pendingContact)
          contactsGeneration += 1
          this.ownKeys = verified.keys
          this.ownRejected = verified.rejected
          this.loaded = true
          // A key deleted from another device must not stay usable here.
          const known = new Set(verified.keys.map((key) => key.fingerprint))
          for (const fingerprint of [...unlockedKeys.keys()]) {
            if (!known.has(fingerprint)) this.dropUnlocked(fingerprint)
          }
        })
        .catch((error) => {
          throw serverError(error)
        })
        .finally(() => {
          if (loadPromise !== attempt) return // a reset has started another one since
          this.loading = false
          loadPromise = null
        })
      loadPromise = attempt
      return attempt
    },

    /* ------------------------------------------------------- lock / unlock */

    syncUnlocked() {
      this.unlocked = [...unlockedKeys.keys()]
    },

    adoptUnlocked(fingerprint, key) {
      const previous = unlockedKeys.get(fingerprint)
      if (previous && previous !== key) wipeUnlockedKey(previous)
      unlockedKeys.set(fingerprint, key)
      this.syncUnlocked()
      armIdleTimer()
    },

    dropUnlocked(fingerprint) {
      wipeUnlockedKey(unlockedKeys.get(fingerprint))
      unlockedKeys.delete(fingerprint)
      lockEpoch += 1
      this.syncUnlocked()
      this.plaintext = {}
      armIdleTimer()
    },

    /** Wipe one unlocked key, or all of them. Decrypted messages go with them. */
    lock(fingerprint = null) {
      const targets = fingerprint ? [fingerprint] : [...unlockedKeys.keys()]
      for (const target of targets) {
        wipeUnlockedKey(unlockedKeys.get(target))
        unlockedKeys.delete(target)
      }
      lockEpoch += 1
      this.syncUnlocked()
      this.plaintext = {}
      armIdleTimer()
    },

    /** Count a use of the keys as activity, so the idle lock does not fire mid-task. */
    touch() {
      armIdleTimer()
    },

    async unlock(fingerprint, passphrase) {
      const row = this.ownKeys.find((key) => key.fingerprint === fingerprint)
      if (!row) throw new PgpError(PGP_ERROR.NO_OWN_KEY)
      // Working out the passphrase takes a moment. If the keys are wiped meanwhile
      // (idle lock, "lock all", logout), the key it produced must not come back
      // into a store that was just emptied (review L3).
      const epoch = lockEpoch
      const key = await unlockOwnKey({ privateKey: row.privateKey, passphrase })
      if (epoch !== lockEpoch) {
        wipeUnlockedKey(key)
        throw new PgpError(PGP_ERROR.KEY_LOCKED)
      }
      // The Worker handed back this private key for this fingerprint; make sure
      // it really is that key before it is trusted for anything.
      if (key.getFingerprint().toUpperCase() !== fingerprint) {
        wipeUnlockedKey(key)
        throw new PgpError(PGP_ERROR.KEY_UNLOCK_FAILED)
      }
      this.adoptUnlocked(fingerprint, key)
    },

    /**
     * Make sure one of the given own keys is unlocked, asking for the passphrase
     * when none is. Rejects with `CANCELLED` if the user closes the dialog, or
     * with `KEY_LOCKED` straight away when `prompt` is false (used to decrypt
     * quietly in the background, only when no passphrase is needed).
     *
     * @param {{ fingerprints?: string[] | null, prompt?: boolean }} [options]
     *   candidate keys (all own keys when omitted) and whether to ask
     * @returns {Promise<Array<{ fingerprint: string, key: object }>>} the
     *   unlocked candidates
     */
    async ensureUnlocked({ fingerprints = null, prompt = true } = {}) {
      await this.load()
      const wanted = (fingerprints ?? this.ownKeys.map((key) => key.fingerprint)).filter((fingerprint) =>
        this.ownKeys.some((key) => key.fingerprint === fingerprint),
      )
      if (!wanted.length) throw new PgpError(PGP_ERROR.NO_OWN_KEY)

      if (!wanted.some((fingerprint) => unlockedKeys.has(fingerprint))) {
        if (!prompt) throw new PgpError(PGP_ERROR.KEY_LOCKED)
        await this.requestUnlock(wanted)
      }
      armIdleTimer()
      return wanted
        .filter((fingerprint) => unlockedKeys.has(fingerprint))
        .map((fingerprint) => ({ fingerprint, key: unlockedKeys.get(fingerprint) }))
    },

    requestUnlock(fingerprints) {
      // Only one passphrase prompt exists at a time; a newer one supersedes it.
      pendingUnlock?.reject(new PgpError(PGP_ERROR.CANCELLED))
      return new Promise((resolve, reject) => {
        pendingUnlock = { resolve, reject }
        this.unlockRequest = { fingerprints: [...fingerprints] }
      })
    },

    /** Called by the passphrase dialog. A wrong passphrase rejects and keeps it open. */
    async submitUnlock(fingerprint, passphrase) {
      await this.unlock(fingerprint, passphrase)
      const pending = pendingUnlock
      pendingUnlock = null
      this.unlockRequest = null
      pending?.resolve()
    },

    cancelUnlock() {
      const pending = pendingUnlock
      pendingUnlock = null
      this.unlockRequest = null
      pending?.reject(new PgpError(PGP_ERROR.CANCELLED))
    },

    /* ----------------------------------------------------------- own keys */

    async createKey(options) {
      const epoch = resetEpoch
      const generated = await generateOwnKey(options)
      try {
        await addPgpKey(generated.payload)
      } catch (error) {
        // A key that was never backed up must not stay usable: losing this tab
        // would lose the key with it.
        wipeUnlockedKey(generated.unlocked)
        throw serverError(error)
      }
      lookupCache.clear()
      await this.load(true)
      refuseAfterSignOut(epoch, generated.unlocked)
      this.adoptUnlocked(generated.payload.fingerprint, generated.unlocked)
      return { info: generated.info, revocationCertificate: generated.revocationCertificate }
    },

    async importKey(options) {
      const epoch = resetEpoch
      const imported = await importOwnKey(options)
      try {
        await addPgpKey(imported.payload)
      } catch (error) {
        wipeUnlockedKey(imported.unlocked)
        throw serverError(error)
      }
      lookupCache.clear()
      await this.load(true)
      refuseAfterSignOut(epoch, imported.unlocked)
      this.adoptUnlocked(imported.payload.fingerprint, imported.unlocked)
      return imported.info
    },

    async changePassphrase(fingerprint, currentPassphrase, newPassphrase) {
      const row = this.ownKeys.find((key) => key.fingerprint === fingerprint)
      if (!row) throw new PgpError(PGP_ERROR.NO_OWN_KEY)
      const epoch = resetEpoch
      const changed = await changeKeyPassphrase({ privateKey: row.privateKey, currentPassphrase, newPassphrase })
      try {
        await addPgpKey({
          kind: 'own',
          fingerprint: row.fingerprint,
          emails: row.emails,
          publicKey: row.publicKey,
          privateKey: changed.privateKey,
        })
      } catch (error) {
        wipeUnlockedKey(changed.unlocked)
        throw serverError(error)
      }
      await this.load(true)
      refuseAfterSignOut(epoch, changed.unlocked)
      this.adoptUnlocked(fingerprint, changed.unlocked)
    },

    /* ---------------------------------------------------------- contacts */

    /**
     * Read a key offered as a contact and decide whether it may be added.
     *
     * A revoked key is taken only when a contact with the same fingerprint is
     * stored already: it is that key's revocation, and adding it replaces the
     * stored copy, so the row says it is revoked, nothing is encrypted to it any
     * more and its signatures carry a warning (review L2). A revoked key nobody has
     * stored is refused: there is nothing to update, and a key that can not be used
     * would only fill the list.
     *
     * @returns {Promise<object>} the facts of the key (see `importPublicKey`)
     */
    async reviewContact(armored) {
      const info = await importPublicKey(armored, { acceptRevoked: true })
      if (info.revoked && !(await this.hasContact(info))) throw new PgpError(PGP_ERROR.KEY_REVOKED)
      return info
    },

    /**
     * Is a contact with the fingerprint of `info` stored? Looked up by the key's
     * addresses and read from the keys, as a lookup for sending is, so the answer
     * is about a key that would be used, not a row the Worker merely lists.
     */
    async hasContact(info) {
      const found = await this.lookupKeys(info.emails)
      return Object.values(found)
        .flat()
        .some((row) => row.kind === 'contact' && row.fingerprint === info.fingerprint)
    },

    /** Add a correspondent's public key to the directory. */
    async addContact(armored) {
      const info = await this.reviewContact(armored)
      try {
        await addPgpKey(toKeyPayload(info, 'contact'))
      } catch (error) {
        throw serverError(error)
      }
      lookupCache.clear()
      await this.load(true)
      return info
    },

    /**
     * The addresses of `info` (a key about to be added, from `importPublicKey`)
     * that keys already in the directory carry too, and which keys (review L1).
     * Own keys count. Read the way a lookup for sending is, so what is reported
     * is what would be used; the same key stored already is not reported.
     *
     * @returns {Promise<Array<{ email: string, keys: Array<{ fingerprint: string, kind: string }> }>>}
     */
    async sharedAddressesFor(info) {
      const found = await this.lookupKeys(info.emails)
      return sharedAddresses(info.emails, info.fingerprint, addressOwners(Object.values(found).flat()))
    },

    /** Remove a key from the directory (own keys lose their only backup). */
    async removeKey(keyId) {
      const row = [...this.ownKeys, ...this.ownRejected, ...this.contacts].find((key) => key.keyId === keyId)
      try {
        await deletePgpKey(keyId)
      } catch (error) {
        throw serverError(error)
      }
      if (row?.kind === 'own') this.dropUnlocked(row.fingerprint)
      lookupCache.clear()
      await this.load(true)
    },

    /**
     * The armored public key of a stored key, for download. A contact's key is
     * fetched again and must be the key whose fingerprint the row shows: what the
     * Worker hands back is never exported on its word.
     */
    async exportPublicKey(row) {
      if (row.publicKey) return row.publicKey
      // Only a contact whose key has been read and found to be the one it is
      // listed as: an unchecked or mismatching row is not vouched for.
      if (row.status !== 'ok') throw new PgpError(PGP_ERROR.KEY_MISMATCH)
      let stored
      try {
        stored = await exportPgpKey(row.keyId)
      } catch (error) {
        throw serverError(error)
      }
      const info = await readStoredKey(stored?.publicKey)
      if (!info || info.type !== 'public' || !row.fingerprint || info.fingerprint !== fingerprintOf(row.fingerprint)) {
        throw new PgpError(PGP_ERROR.KEY_MISMATCH)
      }
      return info.publicKey
    },

    /**
     * Read every contact's key and show what it says, not what the Worker says.
     *
     * The list route returns no keys, so each row's key is fetched through the
     * lookup route, by the addresses the row is listed for, and matched on its id.
     * A row ends up `ok` (the key has the fingerprint the row claims), `mismatch`
     * (it does not: the key behind the row was swapped), `unreadable` or
     * `missing` (the Worker did not return it). Whatever the status, `fingerprint`
     * and `emails` are the key's own, and `notCarried` lists the addresses the row
     * is listed for that the key does not carry.
     */
    async checkContacts() {
      if (contactCheck?.generation === contactsGeneration) return contactCheck.promise
      const generation = contactsGeneration
      const epoch = resetEpoch
      const rows = this.contacts.filter((row) => row.status === 'unchecked')
      if (!rows.length) return undefined

      const run = (async () => {
        const wanted = [...new Set(rows.flatMap((row) => row.claimed.emails).filter(isKeyEmail))]
        const found = new Map()
        for (let start = 0; start < wanted.length; start += LOOKUP_CHUNK) {
          let listed
          try {
            listed = await lookupPgpKeys(wanted.slice(start, start + LOOKUP_CHUNK))
          } catch (error) {
            throw serverError(error)
          }
          for (const row of listed) found.set(row.keyId, row)
        }
        const results = new Map()
        for (const row of rows) {
          const stored = found.get(row.keyId)
          if (!stored) {
            results.set(row.keyId, { status: 'missing' })
            continue
          }
          const info = await readStoredKey(stored.publicKey)
          if (!info || info.type !== 'public') {
            results.set(row.keyId, { status: 'unreadable' })
            continue
          }
          results.set(row.keyId, {
            status: info.fingerprint === fingerprintOf(row.claimed.fingerprint) ? 'ok' : 'mismatch',
            fingerprint: info.fingerprint,
            emails: info.emails,
            notCarried: row.claimed.emails.filter((email) => !info.emails.includes(email)),
            revoked: info.revoked,
            expired: info.expired,
          })
        }
        // Signed out, or the rows were listed again meanwhile (that starts a new check).
        if (epoch !== resetEpoch || generation !== contactsGeneration) return
        this.contacts = this.contacts.map((row) => (results.has(row.keyId) ? { ...row, ...results.get(row.keyId) } : row))
      })()
      const entry = { generation, promise: run }
      contactCheck = entry
      const clear = () => {
        if (contactCheck === entry) contactCheck = null
      }
      run.then(clear, clear)
      return run
    },

    /* ------------------------------------------------------------ lookup */

    /**
     * Keys in the directory that carry each address.
     * @returns {Promise<Record<string, object[]>>} lower-cased address → key rows;
     *   addresses that are not valid mailboxes are left out. A row is the key's
     *   own facts (`fingerprint`, `emails`, `canEncrypt`, `revoked`, `expired`),
     *   its `publicKey` armor and the Worker's `keyId`, `kind` and `createTime`.
     *   Only keys that carry the address and are the key their row claims are
     *   listed; `lookupDetailed` also says which were turned away.
     */
    async lookupKeys(emails) {
      return (await this.lookupDetailed(emails)).keys
    },

    /**
     * `lookupKeys`, plus the rows that were turned away per address
     * (`{ keyId, problem }`, `problem` being `fingerprint`, `address` or
     * `unreadable`).
     *
     * The Worker matches a lookup on the addresses it recorded for a key, and it
     * can not read the key. So every row is read here: it is used for an address
     * only when its own user IDs carry that address and its fingerprint is the
     * one the row claims. A key injected under someone else's address, or swapped
     * behind the fingerprint the user checked, is turned away.
     */
    async lookupDetailed(emails) {
      const wanted = [...new Set((emails || []).map(normalizeKeyEmail).filter(isKeyEmail))]
      const now = Date.now()
      const epoch = resetEpoch
      const missing = wanted.filter((email) => !(lookupCache.get(email)?.at > now - LOOKUP_TTL_MS))
      for (let start = 0; start < missing.length; start += LOOKUP_CHUNK) {
        const chunk = missing.slice(start, start + LOOKUP_CHUNK)
        let rows
        try {
          rows = await lookupPgpKeys(chunk)
        } catch (error) {
          throw serverError(error)
        }
        const read = await Promise.all(rows.map(readLookupRow))
        // Signed out meanwhile: the answer belongs to the previous user.
        if (epoch !== resetEpoch) throw new PgpError(PGP_ERROR.CANCELLED)
        for (const email of chunk) {
          const entry = { at: Date.now(), keys: [], rejected: [] }
          rows.forEach((row, index) => {
            const { info, problem } = read[index]
            const carries = Boolean(info?.emails.includes(email))
            if (!carries && !claimedEmails(row).includes(email)) return // not about this address
            if (carries && !problem) {
              entry.keys.push({
                keyId: row.keyId,
                kind: row.kind,
                createTime: row.createTime,
                fingerprint: info.fingerprint,
                emails: info.emails,
                canEncrypt: info.canEncrypt,
                revoked: info.revoked,
                expired: info.expired,
                // The armor `info` was read from, not the Worker's string.
                publicKey: info.publicKey,
              })
            } else {
              entry.rejected.push({ keyId: row.keyId, problem: problem || 'address' })
            }
          })
          lookupCache.set(email, entry)
        }
      }
      return {
        keys: Object.fromEntries(wanted.map((email) => [email, lookupCache.get(email)?.keys || []])),
        rejected: Object.fromEntries(wanted.map((email) => [email, lookupCache.get(email)?.rejected || []])),
      }
    },

    /**
     * Can each address receive encrypted mail?
     *
     * `state` is `ready` (at least one usable key, returned in `keys` as armor and
     * in `candidates` as `{ keyId, kind, fingerprint, createTime }`, the same keys
     * in the same order), `missing` (no key at all) or `unusable` (keys exist but
     * are expired, revoked or can not encrypt, or the Worker only offered keys
     * that are not what they claim to be; `reason` is a PGP_ERROR code).
     */
    async recipientStatus(emails) {
      const { keys: found, rejected } = await this.lookupDetailed(emails)
      const status = {}
      for (const [email, rows] of Object.entries(found)) {
        if (!rows.length) {
          status[email] = rejected[email].length
            ? { state: 'unusable', keys: [], reason: PGP_ERROR.KEY_MISMATCH }
            : { state: 'missing', keys: [] }
          continue
        }
        const verdicts = rows.map((row) => encryptionVerdict(row))
        const usable = rows.filter((_, index) => verdicts[index].usable)
        if (usable.length) {
          status[email] = {
            state: 'ready',
            keys: usable.map((row) => row.publicKey),
            candidates: usable.map(({ keyId, kind, fingerprint, createTime }) => ({ keyId, kind, fingerprint, createTime })),
          }
          continue
        }
        const reasons = verdicts.map((verdict) => verdict.reason)
        status[email] = {
          state: 'unusable',
          keys: [],
          reason: reasons.includes(PGP_ERROR.KEY_REVOKED)
            ? PGP_ERROR.KEY_REVOKED
            : reasons.includes(PGP_ERROR.KEY_EXPIRED)
              ? PGP_ERROR.KEY_EXPIRED
              : PGP_ERROR.KEY_NO_ENCRYPTION,
        }
      }
      return status
    },

    /**
     * Has the user agreed to encrypt to exactly this set of keys for `email`,
     * in this session? (`recipientStatus` lists them as `candidates`.)
     */
    isKeySetConfirmed(email, fingerprints) {
      return confirmedKeySets.has(keySetId(email, fingerprints))
    },

    rememberKeySet(email, fingerprints) {
      confirmedKeySets.add(keySetId(email, fingerprints))
    },

    /**
     * Public keys to verify a sender's signature with. They come from the
     * directory only (trust on first use): a key attached to the mail itself
     * would let the sender vouch for their own signature.
     */
    async verificationKeysFor(email) {
      const address = normalizeKeyEmail(email)
      return ((await this.lookupKeys([address]))[address] || []).map((row) => row.publicKey)
    },

    /* --------------------------------------------------- reading messages */

    /**
     * Decrypt `input` with whichever own key it is addressed to, checking any
     * signature against the sender's directory keys.
     *
     * @param {{ input: string | Uint8Array, senderEmail: string, binary?: boolean,
     *   prompt?: boolean }} options `binary`: return the plaintext as bytes
     * @returns {Promise<{ data: string | Uint8Array, filename?: string, signature: object }>}
     */
    async openMessage({ input, senderEmail, binary = false, prompt = true }) {
      await this.load()
      if (!this.ownKeys.length) throw new PgpError(PGP_ERROR.NO_OWN_KEY)
      const addressed = await selectKeysForMessage(
        input,
        this.ownKeys.map((key) => ({ id: key.fingerprint, publicKey: key.publicKey })),
        { binary },
      )
      if (!addressed.length) throw new PgpError(PGP_ERROR.NOT_FOR_YOU)

      const keys = await this.ensureUnlocked({ fingerprints: addressed, prompt })
      const epoch = lockEpoch
      const verificationKeys = await this.verificationKeysFor(senderEmail)
      const result = await decryptMessage({
        armored: input,
        privateKeys: keys.map(({ key }) => key),
        verificationKeys,
        binary,
      })
      // The keys were locked while this ran: what they decrypted must not come back.
      if (epoch !== lockEpoch) throw new PgpError(PGP_ERROR.KEY_LOCKED)
      return result
    },

    /**
     * Decrypt an inline `-----BEGIN PGP MESSAGE-----` block of a mail and
     * remember the result in memory under `emailId`.
     */
    async decryptInline({ emailId, armored, senderEmail, prompt = true }) {
      const result = await this.openMessage({ input: armored, senderEmail, prompt })
      const view = { text: result.data, signature: result.signature }
      this.plaintext = { ...this.plaintext, [emailId]: view }
      return view
    },

    /**
     * Same as `decryptInline` for the encrypted part of a PGP/MIME mail: the
     * decrypted bytes are a MIME entity, parsed into text, HTML and attachments.
     */
    async decryptMime({ emailId, armored, senderEmail, prompt = true }) {
      const result = await this.openMessage({ input: armored, senderEmail, binary: true, prompt })
      const { parsePgpMime } = await import('@/utils/pgp-mime.js')
      const entity = await parsePgpMime(result.data)
      const view = {
        text: entity.text,
        html: entity.html,
        attachments: entity.attachments,
        signature: result.signature,
      }
      this.plaintext = { ...this.plaintext, [emailId]: view }
      return view
    },

    /**
     * Decrypt an encrypted attachment (raw OpenPGP bytes). The result is handed
     * back to the caller and not kept: it is a download, not something to read.
     */
    async decryptAttachment({ bytes, senderEmail, prompt = true }) {
      const result = await this.openMessage({ input: bytes, senderEmail, binary: true, prompt })
      return { data: result.data, filename: result.filename || '', signature: result.signature }
    },

    /** Take a decrypted message out of view again (the keys stay unlocked). */
    forget(emailId) {
      const { [emailId]: _removed, ...rest } = this.plaintext
      this.plaintext = rest
    },

    /**
     * Verify a clear-signed block and remember the verified text under
     * `emailId`: that text, not the mail body, is what the reader then shows.
     * Needs no unlocked key.
     */
    async verifySigned({ emailId, armored, senderEmail }) {
      const result = await verifyCleartext({ armored, verificationKeys: await this.verificationKeysFor(senderEmail) })
      const view = { text: result.text, signature: result.signature }
      if (emailId !== undefined && emailId !== null) this.signed = { ...this.signed, [emailId]: view }
      return view
    },

    /* ------------------------------------------------------------- reset */

    /** Logout / account switch: drop every key, every decrypted message, every cache. */
    reset() {
      for (const key of unlockedKeys.values()) wipeUnlockedKey(key)
      unlockedKeys.clear()
      lockEpoch += 1
      resetEpoch += 1
      contactsGeneration += 1
      contactCheck = null
      confirmedKeySets.clear()
      lookupCache.clear()
      clearTimeout(idleTimer)
      idleTimer = null
      loadPromise = null
      const pending = pendingUnlock
      pendingUnlock = null
      pending?.reject(new PgpError(PGP_ERROR.CANCELLED))
      this.$reset()
    },
  },
})

// `clearUserScopedState()` can not import this store (the request layer imports
// axios, which imports session-state), so the store registers itself instead.
registerUserScopedCacheReset(() => usePgpStore().reset())
