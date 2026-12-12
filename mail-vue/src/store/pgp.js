import { defineStore } from 'pinia'
import { addPgpKey, deletePgpKey, exportPgpKey, listOwnPgpKeys, listPgpKeys, lookupPgpKeys } from '@/request/pgp.js'
import {
  PGP_ERROR,
  PgpError,
  changeKeyPassphrase,
  checkEncryptionKey,
  decryptMessage,
  generateOwnKey,
  importOwnKey,
  importPublicKey,
  isKeyEmail,
  normalizeKeyEmail,
  selectKeysForMessage,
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
let idleTimer = null
let loadPromise = null
let pendingUnlock = null
// Bumped whenever keys are wiped. A decryption that was running at that moment
// notices and drops its result instead of putting plaintext back into view.
let lockEpoch = 0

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

export const usePgpStore = defineStore('pgp', {
  state: () => ({
    loaded: false,
    loading: false,
    ownKeys: [],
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
      const attempt = Promise.all([listPgpKeys(), listOwnPgpKeys()])
        .then(([list, own]) => {
          this.contacts = list.filter((key) => key.kind === 'contact')
          this.ownKeys = own
          this.loaded = true
          // A key deleted from another device must not stay usable here.
          const known = new Set(own.map((key) => key.fingerprint))
          for (const fingerprint of [...unlockedKeys.keys()]) {
            if (!known.has(fingerprint)) this.dropUnlocked(fingerprint)
          }
        })
        .catch((error) => {
          throw serverError(error)
        })
        .finally(() => {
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
      const key = await unlockOwnKey({ privateKey: row.privateKey, passphrase })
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
      this.adoptUnlocked(generated.payload.fingerprint, generated.unlocked)
      return { info: generated.info, revocationCertificate: generated.revocationCertificate }
    },

    async importKey(options) {
      const imported = await importOwnKey(options)
      try {
        await addPgpKey(imported.payload)
      } catch (error) {
        wipeUnlockedKey(imported.unlocked)
        throw serverError(error)
      }
      lookupCache.clear()
      await this.load(true)
      this.adoptUnlocked(imported.payload.fingerprint, imported.unlocked)
      return imported.info
    },

    async changePassphrase(fingerprint, currentPassphrase, newPassphrase) {
      const row = this.ownKeys.find((key) => key.fingerprint === fingerprint)
      if (!row) throw new PgpError(PGP_ERROR.NO_OWN_KEY)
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
      this.adoptUnlocked(fingerprint, changed.unlocked)
    },

    /* ---------------------------------------------------------- contacts */

    /** Add a correspondent's public key to the directory. */
    async addContact(armored) {
      const info = await importPublicKey(armored)
      try {
        await addPgpKey(toKeyPayload(info, 'contact'))
      } catch (error) {
        throw serverError(error)
      }
      lookupCache.clear()
      await this.load(true)
      return info
    },

    /** Remove a key from the directory (own keys lose their only backup). */
    async removeKey(keyId) {
      const row = [...this.ownKeys, ...this.contacts].find((key) => key.keyId === keyId)
      try {
        await deletePgpKey(keyId)
      } catch (error) {
        throw serverError(error)
      }
      if (row?.kind === 'own') this.dropUnlocked(row.fingerprint)
      lookupCache.clear()
      await this.load(true)
    },

    /** The armored public key of a stored key, for download. */
    async exportPublicKey(row) {
      if (row.publicKey) return row.publicKey
      try {
        return (await exportPgpKey(row.keyId)).publicKey
      } catch (error) {
        throw serverError(error)
      }
    },

    /* ------------------------------------------------------------ lookup */

    /**
     * Keys in the directory that carry each address.
     * @returns {Promise<Record<string, object[]>>} lower-cased address → key rows
     *   (with `publicKey`); addresses that are not valid mailboxes are left out
     */
    async lookupKeys(emails) {
      const wanted = [...new Set((emails || []).map(normalizeKeyEmail).filter(isKeyEmail))]
      const now = Date.now()
      const missing = wanted.filter((email) => !(lookupCache.get(email)?.at > now - LOOKUP_TTL_MS))
      for (let start = 0; start < missing.length; start += LOOKUP_CHUNK) {
        const chunk = missing.slice(start, start + LOOKUP_CHUNK)
        let rows
        try {
          rows = await lookupPgpKeys(chunk)
        } catch (error) {
          throw serverError(error)
        }
        for (const email of chunk) {
          lookupCache.set(email, { at: Date.now(), keys: rows.filter((row) => row.emails.includes(email)) })
        }
      }
      return Object.fromEntries(wanted.map((email) => [email, lookupCache.get(email)?.keys || []]))
    },

    /**
     * Can each address receive encrypted mail?
     *
     * `state` is `ready` (at least one usable key, returned in `keys` as armor),
     * `missing` (no key at all) or `unusable` (keys exist but are expired,
     * revoked or can not encrypt; `reason` is a PGP_ERROR code).
     */
    async recipientStatus(emails) {
      const found = await this.lookupKeys(emails)
      const status = {}
      for (const [email, rows] of Object.entries(found)) {
        if (!rows.length) {
          status[email] = { state: 'missing', keys: [] }
          continue
        }
        const checks = await Promise.all(rows.map((row) => checkEncryptionKey(row.publicKey)))
        const usable = rows.filter((_, index) => checks[index].usable).map((row) => row.publicKey)
        if (usable.length) {
          status[email] = { state: 'ready', keys: usable }
          continue
        }
        const reasons = checks.map((check) => check.reason)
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
