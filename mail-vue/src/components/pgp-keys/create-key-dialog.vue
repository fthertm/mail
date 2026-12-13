<template>
  <el-dialog
    v-model="visible"
    class="pgp-dialog"
    :title="created ? $t('pgpKeyCreated') : $t('pgpCreateKeyTitle')"
    width="480"
    append-to-body
    :close-on-click-modal="false"
    :close-on-press-escape="!busy"
    :show-close="!busy"
    @closed="reset"
  >
    <form v-if="!created" class="pgp-dialog-body" @submit.prevent="submit">
      <p class="pgp-dialog-desc">{{ $t('pgpCreateKeyDesc') }}</p>

      <label class="pgp-field">
        <span>{{ $t('pgpName') }}</span>
        <el-input v-model="name" maxlength="100" autocomplete="off" :placeholder="$t('pgpNameOptional')" />
      </label>

      <label class="pgp-field">
        <span>{{ $t('pgpEmailAddress') }}</span>
        <el-select v-model="email" filterable allow-create default-first-option :placeholder="$t('pgpEmailPlaceholder')">
          <el-option v-for="address in addresses" :key="address" :label="address" :value="address" />
        </el-select>
      </label>

      <div class="pgp-field">
        <span>{{ $t('pgpAlgorithm') }}</span>
        <el-radio-group v-model="algorithm" class="pgp-algorithms">
          <el-radio value="ecc">{{ $t('pgpAlgorithmModern') }}</el-radio>
          <el-radio value="rsa">{{ $t('pgpAlgorithmRsa') }}</el-radio>
        </el-radio-group>
      </div>

      <label class="pgp-field">
        <span>{{ $t('pgpPassphrase') }}</span>
        <el-input v-model="passphrase" type="password" show-password autocomplete="new-password" />
      </label>
      <label class="pgp-field">
        <span>{{ $t('pgpPassphraseConfirm') }}</span>
        <el-input v-model="confirm" type="password" show-password autocomplete="new-password" />
      </label>
      <p class="pgp-dialog-note">
        <Icon icon="solar:shield-warning-linear" width="16" height="16" />
        {{ $t('pgpPassphraseHint', { count: PGP_MIN_PASSPHRASE_LENGTH }) }}
      </p>

      <p v-if="error" class="pgp-dialog-error" role="alert">{{ error }}</p>
      <div class="pgp-dialog-actions">
        <el-button :disabled="busy" @click="visible = false">{{ $t('cancel') }}</el-button>
        <el-button type="primary" native-type="submit" :loading="busy">{{ busy ? $t('pgpGenerating') : $t('pgpCreateKey') }}</el-button>
      </div>
    </form>

    <div v-else class="pgp-dialog-body">
      <dl class="pgp-facts">
        <dt>{{ $t('pgpAddresses') }}</dt>
        <dd>{{ created.info.emails.join(', ') }}</dd>
        <dt>{{ $t('pgpFingerprint') }}</dt>
        <dd class="pgp-fingerprint">{{ formatFingerprint(created.info.fingerprint) }}</dd>
      </dl>

      <div class="pgp-field">
        <span>{{ $t('pgpRevocationCertificate') }}</span>
        <el-input
          :model-value="created.revocationCertificate"
          type="textarea"
          :rows="5"
          resize="none"
          readonly
          spellcheck="false"
          class="pgp-armor-input"
        />
      </div>
      <p class="pgp-dialog-note">
        <Icon icon="solar:shield-warning-linear" width="16" height="16" /> {{ $t('pgpRevocationNote') }}
      </p>

      <div class="pgp-dialog-actions">
        <el-button @click="copyCertificate">{{ $t('copy') }}</el-button>
        <el-button @click="downloadCertificate">{{ $t('pgpDownload') }}</el-button>
        <span class="pgp-dialog-spacer" />
        <el-button type="primary" @click="visible = false">{{ $t('pgpDone') }}</el-button>
      </div>
    </div>
  </el-dialog>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Icon } from '@iconify/vue'
import { useAccountStore } from '@/store/account.js'
import { usePgpStore } from '@/store/pgp.js'
import { useUserStore } from '@/store/user.js'
import {
  PGP_ERROR,
  PGP_MIN_PASSPHRASE_LENGTH,
  PgpError,
  formatFingerprint,
  isKeyEmail,
  normalizeKeyEmail,
} from '@/utils/pgp.js'
import { downloadTextFile, keyFileName, pgpErrorMessage } from '@/utils/pgp-ui.js'

defineOptions({ name: 'PgpCreateKeyDialog' })

const props = defineProps({ modelValue: { type: Boolean, default: false } })
const emit = defineEmits(['update:modelValue'])

const { t } = useI18n()
const store = usePgpStore()
const accountStore = useAccountStore()
const userStore = useUserStore()

const name = ref('')
const email = ref('')
const algorithm = ref('ecc')
const passphrase = ref('')
const confirm = ref('')
const error = ref('')
const busy = ref(false)
const created = ref(null)

const visible = computed({
  get: () => props.modelValue,
  set: (open) => {
    // Generating a key can not be interrupted; the dialog stays until it is done.
    if (!open && busy.value) return
    emit('update:modelValue', open)
  },
})

const addresses = computed(() => {
  const own = [userStore.user?.email, ...(accountStore.addresses || []).map((account) => account.email)]
  return [...new Set(own.map(normalizeKeyEmail).filter(Boolean))]
})

// Most people have one address: start with the primary one selected.
watch(visible, (open) => {
  if (open && !email.value) email.value = addresses.value[0] || ''
})

function reset() {
  name.value = ''
  email.value = ''
  algorithm.value = 'ecc'
  passphrase.value = ''
  confirm.value = ''
  error.value = ''
  busy.value = false
  created.value = null
}

async function submit() {
  if (busy.value) return
  error.value = ''
  try {
    const address = normalizeKeyEmail(email.value)
    if (!isKeyEmail(address)) throw new PgpError(PGP_ERROR.EMAIL_INVALID)
    if (passphrase.value.length < PGP_MIN_PASSPHRASE_LENGTH) throw new PgpError(PGP_ERROR.PASSPHRASE_SHORT)
    if (passphrase.value !== confirm.value) {
      error.value = t('pgpPassphraseMismatch')
      return
    }
    busy.value = true
    created.value = await store.createKey({
      name: name.value,
      email: address,
      passphrase: passphrase.value,
      algorithm: algorithm.value,
    })
    // The key is created and unlocked; the passphrase is not needed here any more.
    passphrase.value = ''
    confirm.value = ''
  } catch (caught) {
    error.value = pgpErrorMessage(caught, t)
  } finally {
    busy.value = false
  }
}

async function copyCertificate() {
  try {
    await navigator.clipboard.writeText(created.value.revocationCertificate)
    ElMessage({ message: t('copySuccessMsg'), type: 'success', plain: true })
  } catch {
    ElMessage({ message: t('copyFailMsg'), type: 'error', plain: true })
  }
}

function downloadCertificate() {
  downloadTextFile(
    keyFileName(created.value.info, 'revocation'),
    created.value.revocationCertificate,
    'application/pgp-keys',
  )
}
</script>

<style scoped lang="scss">
.pgp-dialog-body { display: grid; gap: 14px; }
.pgp-dialog-desc { margin: 0; color: var(--nm-text-muted); font-size: 13px; line-height: 1.5; }
.pgp-field {
  display: grid;
  gap: 6px;
  min-width: 0;

  > span { color: var(--nm-text-secondary); font-size: 13px; font-weight: 500; }
}
.pgp-algorithms { display: flex; flex-wrap: wrap; gap: 4px 16px; }
.pgp-armor-input :deep(textarea) {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 1.45;
}
.pgp-dialog-actions { display: flex; align-items: center; gap: 8px; justify-content: flex-end; }
.pgp-dialog-spacer { flex: 1 1 auto; }
.pgp-dialog-error { margin: 0; color: var(--el-color-danger); font-size: 13px; line-height: 1.4; }
.pgp-dialog-note {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin: 0;
  color: var(--nm-text-muted);
  font-size: 13px;
  line-height: 1.45;

  svg { flex: 0 0 auto; margin-top: 2px; }
}
.pgp-facts {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: 8px 16px;
  margin: 0;
  font-size: 13px;

  dt { color: var(--nm-text-muted); }
  dd { margin: 0; min-width: 0; overflow-wrap: anywhere; color: var(--nm-text-primary); }
}
.pgp-fingerprint {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  letter-spacing: 0.02em;
  user-select: all;
}
</style>
