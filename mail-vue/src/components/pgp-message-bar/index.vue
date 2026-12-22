<template>
  <div v-if="info.kind !== 'none'" class="pgp-reader" role="status" aria-live="polite">
    <div class="pgp-reader-head">
      <Icon :icon="headIcon" width="20" height="20" class="pgp-reader-icon" />
      <span class="pgp-reader-title">{{ title }}</span>
      <div class="pgp-reader-actions">
        <button v-if="needsKey" class="nova-secondary-button" type="button" @click="openSettings">
          {{ $t('pgpSetupKey') }}
        </button>
        <button
          v-else-if="isEncrypted && !view"
          class="nova-secondary-button"
          type="button"
          :disabled="busy || !emailId"
          @click="decrypt()"
        >
          {{ busy ? $t('pgpDecrypting') : $t('pgpDecrypt') }}
        </button>
        <button v-else-if="info.kind === 'signed' && failure" class="nova-secondary-button" type="button" :disabled="busy" @click="verify()">
          {{ $t('retry') }}
        </button>
        <template v-if="decrypted">
          <button class="nova-secondary-button" type="button" @click="hide">{{ $t('pgpHideDecrypted') }}</button>
          <button class="nova-secondary-button" type="button" @click="store.lock()">{{ $t('pgpLockKeys') }}</button>
        </template>
      </div>
    </div>

    <div v-if="needsKey" class="pgp-reader-note">{{ $t('pgpNoOwnKeyHint') }}</div>
    <div v-if="failure" class="pgp-reader-note is-danger">{{ failure }}</div>

    <div v-if="signatureLine" class="pgp-reader-signature" :class="`is-${signatureLine.tone}`">
      <Icon :icon="signatureLine.icon" width="16" height="16" />
      <span class="pgp-reader-signature-text">{{ signatureLine.text }}</span>
      <span v-if="signatureLine.signedAt" class="pgp-reader-date">{{ signatureLine.signedAt }}</span>
      <button v-if="canAddKey" class="pgp-reader-link" type="button" @click="addKeyOpen = true">{{ $t('pgpAddKey') }}</button>
      <!-- The key that made the signature has been revoked or has expired since: the signature may still check out, but not as plainly valid. -->
      <span v-if="signatureLine.keyNote" class="pgp-reader-key-note" :class="`is-${signatureLine.keyNote.tone}`">{{ signatureLine.keyNote.text }}</span>
      <!-- The key that made the signature, in full: it is what the user compares with the fingerprint they verified. -->
      <span v-if="signatureLine.fingerprint" class="pgp-reader-fingerprint">
        {{ $t('pgpSigFingerprint', { fingerprint: signatureLine.fingerprint }) }}
      </span>
    </div>

    <div v-if="decrypted && info.kind === 'mime'" class="pgp-reader-note">{{ $t('pgpMimeNote') }}</div>
  </div>

  <add-contact-dialog v-if="info.kind !== 'none' && senderEmail" v-model="addKeyOpen" :email="senderEmail" @added="recheck" />
</template>

<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { Icon } from '@iconify/vue'
import { usePgpStore } from '@/store/pgp.js'
import { PGP_ERROR, PgpError, SIGNATURE_STATUS, formatFingerprint } from '@/utils/pgp.js'
import { pgpMessageInfo, pgpView } from '@/utils/pgp-reader.js'
import { isCancelled, pgpErrorMessage, signerKeyNote } from '@/utils/pgp-ui.js'
import { formatDateTime } from '@/utils/day.js'
import { fetchAttachmentBlob } from '@/utils/private-attachments.js'
import AddContactDialog from '@/components/pgp-keys/add-contact-dialog.vue'

defineOptions({ name: 'PgpMessageBar' })

/**
 * The line above a PGP mail in the reader: "this is encrypted, decrypt it", or
 * what became of the signature once it was decrypted or verified.
 *
 * The bar only drives the store (`decryptInline`, `decryptMime`, `verifySigned`);
 * what to show instead of the mail's own body is derived from the store's views
 * by the reader through `pgpView`, so the decrypted text lives in exactly one
 * place and goes away when the keys lock.
 */
const props = defineProps({
  message: { type: Object, required: true },
})

const { t } = useI18n()
const router = useRouter()
const store = usePgpStore()

const info = computed(() => pgpMessageInfo(props.message))
const view = computed(() => pgpView(props.message, info.value, store))
const emailId = computed(() => props.message.emailId)
const senderEmail = computed(() => props.message.from?.email || props.message.sendEmail || '')
const isEncrypted = computed(() => info.value.kind === 'encrypted' || info.value.kind === 'mime')
const decrypted = computed(() => isEncrypted.value && !!view.value)
// Known only once the key list has loaded.
const needsKey = computed(() => isEncrypted.value && !view.value && store.loaded && !store.ownKeys.length)

const busy = ref(false)
const failure = ref('')
const addKeyOpen = ref(false)

const headIcon = computed(() => {
  if (decrypted.value) return 'solar:lock-keyhole-minimalistic-unlocked-linear'
  return isEncrypted.value ? 'solar:lock-keyhole-linear' : 'solar:verified-check-linear'
})

const title = computed(() => {
  if (decrypted.value) return t('pgpDecryptedHere')
  return isEncrypted.value ? t('pgpEncryptedMessage') : t('pgpSignedMessage')
})

/** What became of the signature, once there is something to say about it. */
const signatureLine = computed(() => {
  if (!view.value) {
    return info.value.kind === 'signed' && busy.value ? { tone: 'muted', icon: 'solar:shield-warning-linear', text: t('pgpVerifying') } : null
  }
  const signature = view.value.signature || {}
  const email = senderEmail.value
  // The key behind the signature has been revoked, or has expired since (review L2).
  const keyNote = signerKeyNote(signature, t, formatDateTime)
  switch (signature.status) {
    case SIGNATURE_STATUS.VALID: {
      // The signature vouches for the text inside the armor only. When the mail
      // carries more than that, "valid" must not read as "all of this is signed".
      const partial = Boolean(view.value.outside?.length)
      const doubtful = partial || Boolean(keyNote)
      return {
        tone: doubtful ? 'warning' : 'ok',
        icon: doubtful ? 'solar:danger-triangle-linear' : 'solar:verified-check-linear',
        text: t(partial ? 'pgpSigValidPartial' : 'pgpSigValid', { email }),
        // So a message from long ago that is sent again does not pass for a new one.
        signedAt: signature.created ? t('pgpSigDate', { date: formatDateTime(signature.created) }) : '',
        keyNote,
        fingerprint: signature.fingerprint ? formatFingerprint(signature.fingerprint) : '',
      }
    }
    case SIGNATURE_STATUS.INVALID:
      return { tone: 'danger', icon: 'solar:danger-triangle-linear', text: t('pgpSigInvalid', { email }), keyNote }
    case SIGNATURE_STATUS.UNKNOWN:
      return { tone: 'warning', icon: 'solar:question-circle-linear', text: t('pgpSigUnknown', { email }) }
    default:
      // Encrypted but not signed: anyone can encrypt to a public key.
      return { tone: 'muted', icon: 'solar:shield-warning-linear', text: t('pgpSigNone') }
  }
})

const canAddKey = computed(() => view.value?.signature?.status === SIGNATURE_STATUS.UNKNOWN && !!senderEmail.value)

/** The armored text to decrypt: the body's block, or the payload of a PGP/MIME mail. */
async function armoredPayload() {
  if (info.value.kind !== 'mime') return info.value.block.armored
  const blob = await fetchAttachmentBlob(info.value.mimeAttachment.attId)
  return blob.text()
}

const isKeyLocked = (error) => error instanceof PgpError && error.code === PGP_ERROR.KEY_LOCKED

/**
 * Decrypt this mail. With `prompt: false` this is a background attempt that
 * gives up quietly when a passphrase would be needed.
 */
async function decrypt({ prompt = true } = {}) {
  if (busy.value || !emailId.value || !isEncrypted.value) return
  busy.value = true
  failure.value = ''
  try {
    const request = { emailId: emailId.value, armored: await armoredPayload(), senderEmail: senderEmail.value, prompt }
    if (info.value.kind === 'mime') await store.decryptMime(request)
    else await store.decryptInline(request)
  } catch (error) {
    // Closing the passphrase dialog, or a key that is locked during a quiet
    // attempt, is not an error worth showing.
    if (!isCancelled(error) && (prompt || !isKeyLocked(error))) failure.value = pgpErrorMessage(error, t)
  } finally {
    busy.value = false
  }
}

async function verify() {
  if (busy.value || !emailId.value || info.value.kind !== 'signed') return
  busy.value = true
  failure.value = ''
  try {
    await store.verifySigned({ emailId: emailId.value, armored: info.value.block.armored, senderEmail: senderEmail.value })
  } catch (error) {
    failure.value = pgpErrorMessage(error, t)
  } finally {
    busy.value = false
  }
}

/** A key was added for the sender: look at the signature again. */
async function recheck() {
  if (info.value.kind === 'signed') await verify()
  else await decrypt({ prompt: false })
}

function hide() {
  store.forget(emailId.value)
}

function openSettings() {
  router.push({ name: 'setting-pgp' })
}

// Clear-signed mail is checked as soon as it is on screen. Encrypted mail is
// opened on its own only when that needs no passphrase (a key is unlocked), and
// otherwise waits for the button. Neither runs again after a failure.
watch(
  () => [info.value.kind, emailId.value, store.unlocked.length],
  () => {
    if (!emailId.value || view.value || busy.value || failure.value) return
    if (info.value.kind === 'signed') verify()
    else if (isEncrypted.value && store.unlocked.length) decrypt({ prompt: false })
  },
  { immediate: true },
)

onMounted(() => {
  if (isEncrypted.value) store.load().catch(() => {})
})
</script>

<style scoped lang="scss">
.pgp-reader {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0 0 12px;
  padding: 10px 12px;
  border: 1px solid var(--nm-border);
  border-radius: var(--nova-radius-md);
  background: var(--nm-surface);
  color: var(--nm-text-primary);
  font-size: 13px;
  line-height: 1.45;
}

.pgp-reader-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px 10px;
}

.pgp-reader-icon { flex: 0 0 auto; color: var(--nm-accent); }
.pgp-reader-title { flex: 1 1 180px; min-width: 0; font-weight: 600; overflow-wrap: anywhere; }
.pgp-reader-actions { display: flex; align-items: center; flex: 0 0 auto; flex-wrap: wrap; gap: 6px; }

.pgp-reader-note {
  color: var(--nm-text-secondary);
  font-size: 12px;
  overflow-wrap: anywhere;
  &.is-danger { color: var(--nm-danger); }
}

.pgp-reader-signature {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 8px;
  color: var(--nm-text-secondary);
  font-size: 12px;

  svg { flex: 0 0 auto; }
  &.is-ok { color: var(--nm-accent); }
  &.is-warning { color: var(--el-color-warning); }
  &.is-danger { color: var(--nm-danger); font-weight: 600; }
}

.pgp-reader-signature-text { min-width: 0; overflow-wrap: anywhere; }
.pgp-reader-date { color: var(--nm-text-muted); font-size: 11px; }
.pgp-reader-key-note {
  flex: 1 1 100%;
  font-weight: 600;
  overflow-wrap: anywhere;
  &.is-warning { color: var(--el-color-warning); }
  &.is-danger { color: var(--nm-danger); }
}
.pgp-reader-fingerprint {
  flex: 1 1 100%;
  color: var(--nm-text-muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  overflow-wrap: anywhere;
}

.pgp-reader-link {
  padding: 2px 8px;
  border: 0;
  border-radius: 6px;
  color: var(--nm-accent);
  background: transparent;
  font: inherit;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;

  &:hover { background: var(--nm-accent-subtle); }
  &:focus-visible { outline: none; box-shadow: var(--nova-button-focus-ring); }
}
</style>
