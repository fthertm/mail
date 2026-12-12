<template>
  <el-dialog
    v-model="visible"
    class="pgp-dialog"
    :title="$t('pgpImportKeyTitle')"
    width="480"
    append-to-body
    :close-on-click-modal="false"
    :close-on-press-escape="!busy"
    :show-close="!busy"
    @closed="reset"
  >
    <form class="pgp-dialog-body" @submit.prevent="submit">
      <p class="pgp-dialog-desc">{{ $t('pgpImportKeyDesc') }}</p>

      <el-input
        v-model="armored"
        type="textarea"
        :rows="8"
        resize="none"
        spellcheck="false"
        autocomplete="off"
        class="pgp-armor-input"
        :placeholder="$t('pgpPastePrivateKey')"
        :aria-label="$t('pgpPastePrivateKey')"
      />
      <div class="pgp-dialog-actions">
        <el-button @click="fileInput?.click()">{{ $t('pgpChooseFile') }}</el-button>
        <input ref="fileInput" class="pgp-file-input" type="file" accept=".asc,.txt,.key,.pgp,application/pgp-keys" @change="pickFile" />
      </div>

      <label class="pgp-field">
        <span>{{ $t('pgpCurrentPassphrase') }}</span>
        <el-input v-model="currentPassphrase" type="password" show-password autocomplete="off" :placeholder="$t('pgpCurrentPassphraseHint')" />
      </label>
      <label class="pgp-field">
        <span>{{ $t('pgpNewPassphrase') }}</span>
        <el-input v-model="passphrase" type="password" show-password autocomplete="new-password" :placeholder="$t('pgpNewPassphraseHint')" />
      </label>
      <label v-if="passphrase" class="pgp-field">
        <span>{{ $t('pgpPassphraseConfirm') }}</span>
        <el-input v-model="confirm" type="password" show-password autocomplete="new-password" />
      </label>
      <p class="pgp-dialog-note">
        <Icon icon="solar:shield-warning-linear" width="16" height="16" />
        {{ $t('pgpImportProtectNote', { count: PGP_MIN_PASSPHRASE_LENGTH }) }}
      </p>

      <p v-if="error" class="pgp-dialog-error" role="alert">{{ error }}</p>
      <div class="pgp-dialog-actions pgp-dialog-end">
        <el-button :disabled="busy" @click="visible = false">{{ $t('cancel') }}</el-button>
        <el-button type="primary" native-type="submit" :loading="busy" :disabled="!armored.trim()">{{ $t('pgpImportKey') }}</el-button>
      </div>
    </form>
  </el-dialog>
</template>

<script setup>
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { Icon } from '@iconify/vue'
import { usePgpStore } from '@/store/pgp.js'
import { PGP_ERROR, PGP_MIN_PASSPHRASE_LENGTH, PgpError } from '@/utils/pgp.js'
import { pgpErrorMessage, readKeyFile } from '@/utils/pgp-ui.js'

defineOptions({ name: 'PgpImportKeyDialog' })

const props = defineProps({ modelValue: { type: Boolean, default: false } })
const emit = defineEmits(['update:modelValue'])

const { t } = useI18n()
const store = usePgpStore()

const armored = ref('')
const currentPassphrase = ref('')
const passphrase = ref('')
const confirm = ref('')
const error = ref('')
const busy = ref(false)
const fileInput = ref(null)

const visible = computed({
  get: () => props.modelValue,
  set: (open) => {
    if (!open && busy.value) return
    emit('update:modelValue', open)
  },
})

function reset() {
  // A private key and its passphrases must not outlive the dialog.
  armored.value = ''
  currentPassphrase.value = ''
  passphrase.value = ''
  confirm.value = ''
  error.value = ''
  busy.value = false
  if (fileInput.value) fileInput.value.value = ''
}

async function pickFile(event) {
  const [file] = event.target.files || []
  error.value = ''
  try {
    armored.value = await readKeyFile(file)
  } catch (caught) {
    error.value = pgpErrorMessage(caught, t)
  }
  event.target.value = ''
}

async function submit() {
  if (busy.value || !armored.value.trim()) return
  error.value = ''
  try {
    if (passphrase.value) {
      if (passphrase.value.length < PGP_MIN_PASSPHRASE_LENGTH) throw new PgpError(PGP_ERROR.PASSPHRASE_SHORT)
      if (passphrase.value !== confirm.value) {
        error.value = t('pgpPassphraseMismatch')
        return
      }
    }
    busy.value = true
    const info = await store.importKey({
      armoredKey: armored.value,
      currentPassphrase: currentPassphrase.value || undefined,
      passphrase: passphrase.value || undefined,
    })
    ElMessage({ message: t('pgpKeyImported', { emails: info.emails.join(', ') }), type: 'success', plain: true })
    emit('update:modelValue', false)
  } catch (caught) {
    error.value = pgpErrorMessage(caught, t)
  } finally {
    busy.value = false
  }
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
.pgp-armor-input :deep(textarea) {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 1.45;
}
.pgp-file-input { display: none; }
.pgp-dialog-actions { display: flex; align-items: center; gap: 8px; }
.pgp-dialog-end { justify-content: flex-end; }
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
</style>
