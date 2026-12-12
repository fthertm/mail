<template>
  <el-dialog
    v-model="visible"
    class="pgp-unlock-dialog"
    :title="$t('pgpUnlockTitle')"
    width="400"
    append-to-body
    :close-on-click-modal="false"
    @opened="focusInput"
    @closed="reset"
  >
    <form class="pgp-unlock" @submit.prevent="submit">
      <p class="pgp-unlock-desc">{{ $t('pgpUnlockDesc') }}</p>

      <el-select v-if="choices.length > 1" v-model="fingerprint" class="pgp-unlock-key" :aria-label="$t('pgpKey')">
        <el-option v-for="key in choices" :key="key.fingerprint" :label="keyLabel(key)" :value="key.fingerprint" />
      </el-select>
      <div v-else-if="choices.length === 1" class="pgp-unlock-key pgp-unlock-key-single" :title="keyLabel(choices[0])">
        <Icon icon="solar:key-linear" width="18" height="18" />
        <span>{{ keyLabel(choices[0]) }}</span>
      </div>

      <el-input
        ref="input"
        v-model="passphrase"
        type="password"
        show-password
        autocomplete="off"
        :placeholder="$t('pgpPassphrase')"
        :aria-label="$t('pgpPassphrase')"
      />
      <p v-if="error" class="pgp-unlock-error" role="alert">{{ error }}</p>

      <div class="pgp-unlock-actions">
        <el-button @click="cancel">{{ $t('cancel') }}</el-button>
        <el-button type="primary" native-type="submit" :loading="busy" :disabled="!passphrase">{{ $t('pgpUnlock') }}</el-button>
      </div>
    </form>
  </el-dialog>
</template>

<script setup>
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Icon } from '@iconify/vue'
import { usePgpStore } from '@/store/pgp.js'
import { shortKeyId } from '@/utils/pgp.js'
import { pgpErrorMessage } from '@/utils/pgp-ui.js'

defineOptions({ name: 'PgpUnlockDialog' })

/**
 * The one passphrase prompt of the app. Anything that needs a private key (the
 * composer when signing, the reader when decrypting, the key manager) calls
 * `usePgpStore().ensureUnlocked()`, which raises `unlockRequest`; this dialog
 * answers it. A wrong passphrase keeps the dialog open; closing it rejects the
 * waiting caller with `CANCELLED`.
 */
const { t } = useI18n()
const store = usePgpStore()

const input = ref(null)
const passphrase = ref('')
const fingerprint = ref('')
const error = ref('')
const busy = ref(false)

const choices = computed(() => {
  const wanted = store.unlockRequest?.fingerprints || []
  return store.ownKeys.filter((key) => wanted.includes(key.fingerprint))
})

const visible = computed({
  get: () => Boolean(store.unlockRequest),
  set: (open) => {
    if (!open) cancel()
  },
})

watch(
  () => store.unlockRequest,
  (request) => {
    if (!request) return
    passphrase.value = ''
    error.value = ''
    fingerprint.value = request.fingerprints[0] || ''
  },
  { immediate: true },
)

const keyLabel = (key) => `${key.emails.join(', ')} · ${shortKeyId(key.fingerprint)}`

function focusInput() {
  nextTick(() => input.value?.focus?.())
}

function reset() {
  // Do not leave a passphrase in a component that is no longer on screen.
  passphrase.value = ''
  error.value = ''
  busy.value = false
}

async function submit() {
  if (busy.value || !passphrase.value || !fingerprint.value) return
  busy.value = true
  error.value = ''
  try {
    await store.submitUnlock(fingerprint.value, passphrase.value)
    passphrase.value = ''
  } catch (caught) {
    error.value = pgpErrorMessage(caught, t)
    nextTick(() => input.value?.focus?.())
  } finally {
    busy.value = false
  }
}

function cancel() {
  store.cancelUnlock()
}
</script>

<style scoped lang="scss">
.pgp-unlock { display: grid; gap: 14px; }
.pgp-unlock-desc { margin: 0; color: var(--nm-text-muted); font-size: 13px; line-height: 1.5; }
.pgp-unlock-key { width: 100%; }
.pgp-unlock-key-single {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  padding: 8px 12px;
  border: 1px solid var(--nova-divider);
  border-radius: 8px;
  color: var(--nm-text-secondary);
  font-size: 13px;
  box-sizing: border-box;

  span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
}
.pgp-unlock-error { margin: -4px 0 0; color: var(--el-color-danger); font-size: 13px; line-height: 1.4; }
.pgp-unlock-actions { display: flex; justify-content: flex-end; gap: 8px; }
</style>
