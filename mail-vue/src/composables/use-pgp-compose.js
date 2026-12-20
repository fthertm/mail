import { computed, ref, toRaw, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { usePgpStore } from '@/store/pgp.js'
import { formatDateTime } from '@/utils/day.js'
import { hasInlineImages, htmlToMailText } from '@/utils/mail-text.js'
import { formatFingerprint } from '@/utils/pgp.js'
import { pgpInputDigest, preparePgpMessage } from '@/utils/pgp-compose.js'
import { quotedTextIn, quotesDecryptedText } from '@/utils/pgp-reply.js'
import { isCancelled, pgpErrorMessage } from '@/utils/pgp-ui.js'

/** What `form.pgp` holds when nothing is switched on. */
export const noPgp = () => ({ encrypt: false, sign: false })

// What a draft knows about its quote when the decrypted text is no longer at hand.
const UNKNOWN = Symbol('quoted text not known')

/** Flags from a stored draft, which may predate PGP or be damaged. */
export function normalizePgpFlags(value) {
  return { encrypt: Boolean(value?.encrypt), sign: Boolean(value?.sign) }
}

/**
 * The PGP half of the composer: the `form.pgp` flags, and turning the composed
 * message into what is actually sent when they are on.
 *
 * `form.pgp` is `{ encrypt, sign }`. When either is set the HTML body is replaced
 * by plain text (the armored block), see `preparePgpMessage`.
 *
 * `form.pgpQuoted` says that a reply or forward quotes text of an encrypted mail the
 * user decrypted. Like `form.pgp` it is kept in drafts and never sent; it is only a
 * flag, so that the guard of `confirmQuotedPlaintext` outlives closing the draft.
 *
 * @param {{ pgp: { encrypt: boolean, sign: boolean }, pgpQuoted: boolean }} form the
 *   composer's reactive form
 */
export function usePgpCompose(form) {
  const { t } = useI18n()
  const store = usePgpStore()
  const busy = ref(false)
  // The last prepared message and the digest of what it was made from. Sending the
  // same message again reuses it: see `pgpInputDigest`.
  let prepared = null
  // What a reply or forward quotes of an encrypted mail the user decrypted: that text;
  // `UNKNOWN` for a draft saved as quoting such text whose quote can no longer be found
  // in it; `null` when it quotes nothing of the kind. See `confirmQuotedPlaintext`.
  let quotedPlaintext = null
  // The flag a draft carries counts even where `restore` did not run.
  const quotedNow = () => quotedPlaintext ?? (form.pgpQuoted ? UNKNOWN : null)

  const active = computed(() => Boolean(form.pgp?.encrypt || form.pgp?.sign))
  // The switches are offered to people who have a key, and to a draft that already uses them.
  const available = computed(() => store.ownKeys.length > 0 || active.value)

  // A different key directory can change what encrypting produces.
  watch(
    () => [store.ownKeys, store.contacts],
    () => {
      prepared = null
    },
  )

  function loadKeys() {
    store.load().catch(() => {})
  }

  function reset() {
    prepared = null
    quotedPlaintext = null
    form.pgp = noPgp()
    form.pgpQuoted = false
  }

  /**
   * Take the PGP settings of a draft back. Call it once the form holds the draft:
   * the guard of `confirmQuotedPlaintext` is rebuilt from `form.pgpQuoted` and the
   * saved message. The decrypted text is not kept apart from it, but the quote in the
   * message is what would be sent.
   */
  function restore(flags) {
    prepared = null
    form.pgp = normalizePgpFlags(flags)
    // Drafts saved before the flag existed carry none.
    form.pgpQuoted = Boolean(form.pgpQuoted)
    quotedPlaintext = form.pgpQuoted ? quotedTextIn(form.content) || UNKNOWN : null
  }

  /**
   * Answering an encrypted mail: encrypt (and sign) by default, when the sender
   * address has a key, so what was private stays private.
   *
   * @param {{ kind: string, text: string | null }} quote what the reply quotes of
   *   the mail (`pgpQuoteFor`)
   */
  async function applyReplyDefaults(quote) {
    quotedPlaintext = quote?.kind === 'encrypted' && typeof quote.text === 'string' ? quote.text : null
    // What a draft keeps of it: that it does, not what the text says.
    form.pgpQuoted = Boolean(quotedPlaintext?.trim())
    if (quote?.kind !== 'encrypted') return
    try {
      await store.load()
    } catch {
      return
    }
    if (store.ownKeysFor(form.sendEmail).length) form.pgp = { encrypt: true, sign: true }
  }

  /**
   * A reply quotes the decrypted text of the mail it answers. Encrypted, that is
   * fine; with encryption switched off (no key for a recipient, say) the quote
   * would go out in the clear, so ask first. Nothing is asked when the quote has
   * been deleted from the message.
   *
   * A draft that was saved as quoting decrypted text, but whose quote can not be
   * found in it any more, is asked about too, in words that do not claim more than
   * is known: the text may have been moved out of the quote before it was saved.
   *
   * @returns {Promise<boolean>} `false` when the user backed out
   */
  async function confirmQuotedPlaintext() {
    const quoted = quotedNow()
    if (form.pgp?.encrypt || quoted === null) return true
    const known = quoted !== UNKNOWN
    if (known && !quotesDecryptedText(htmlToMailText(form.content), quoted)) return true
    try {
      await ElMessageBox.confirm(t(known ? 'pgpQuoteLeak' : 'pgpQuoteLeakMaybe'), t('warning'), {
        type: 'warning',
        confirmButtonText: t('send'),
        cancelButtonText: t('cancel'),
      })
      return true
    } catch {
      return false
    }
  }

  /**
   * An address with more than one public key: list the keys and ask, because the
   * message goes to all of them (see `preparePgpMessage`). Plain text on purpose:
   * the addresses and the dates come from the directory.
   */
  async function confirmRecipientKeys(ambiguous) {
    const lines = ambiguous.flatMap(({ email, keys }) => [
      '',
      email,
      ...keys.map((key) => `  ${formatFingerprint(key.fingerprint)} · ${t('pgpAddedOn', { date: formatDateTime(key.createTime) })}`),
    ])
    try {
      await ElMessageBox.confirm([t('pgpMultiKeysIntro'), ...lines].join('\n'), t('warning'), {
        type: 'warning',
        confirmButtonText: t('send'),
        cancelButtonText: t('cancel'),
        customClass: 'pgp-key-confirm',
      })
      return true
    } catch {
      return false
    }
  }

  /**
   * Encrypt and/or sign the message as composed.
   *
   * @returns {Promise<{ text: string, content: string, attachments: object[] } | null>}
   *   the fields that replace the editor's own in the send request, or `null`
   *   when the message can not go out as it is (the reason has been shown) or the
   *   user backed out
   */
  async function prepare() {
    if (busy.value) return null
    busy.value = true
    try {
      if (hasInlineImages(form.content)) {
        try {
          await ElMessageBox.confirm(t('pgpImagesDropped'), t('warning'), {
            type: 'warning',
            confirmButtonText: t('send'),
            cancelButtonText: t('cancel'),
          })
        } catch {
          return null
        }
      }

      const input = {
        encrypt: form.pgp.encrypt,
        sign: form.pgp.sign,
        fromEmail: form.sendEmail,
        to: [...form.receiveEmail],
        cc: [...form.cc],
        bcc: [...form.bcc],
        text: htmlToMailText(form.content),
        attachments: toRaw(form.attachments),
      }
      const digest = await pgpInputDigest(input)
      if (prepared?.digest === digest) return prepared.request

      const result = await preparePgpMessage({ ...input, store, confirmKeys: confirmRecipientKeys })
      const request = { text: result.text, content: '', attachments: result.attachments }
      prepared = { digest, request }
      return request
    } catch (error) {
      if (!isCancelled(error)) ElMessage({ message: pgpErrorMessage(error, t), type: 'error', plain: true })
      return null
    } finally {
      busy.value = false
    }
  }

  return { busy, active, available, loadKeys, reset, restore, applyReplyDefaults, confirmQuotedPlaintext, prepare }
}
