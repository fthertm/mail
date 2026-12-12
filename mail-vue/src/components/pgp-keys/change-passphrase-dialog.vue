<template>
  <el-dialog
    v-model="visible"
    class="pgp-dialog"
    :title="$t('pgpChangePassphraseTitle')"
    width="400"
    append-to-body
    :close-on-click-modal="false"
    :close-on-press-escape="!busy"
    :show-close="!busy"
    @closed="reset"
  >
    <form class="pgp-dialog-body" @submit.prevent="submit">
      <p v-if="keyRow" class="pgp-dialog-desc">{{ keyRow.emails.join(', ') }}</p>

      <label class="pgp-field">
        <span>{{ $t('pgpCurrentPassphrase') }}</span>
        <el-input v-model="current" type="password" show-password autocomplete="current-password" />
      </label>
      <label class="pgp-field">
        <span>{{ $t('pgpNewPassphrase') }}</span>
        <el-input v-model="next" type="password" show-password autocomplete="new-password" />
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
        <el-button type="primary" native-type="submit" :loading="busy" :disabled="!current || !next">{{ $t('save') }}</el-button>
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
import { pgpErrorMessage } from '@/utils/pgp-ui.js'

defineOptions({ name: 'PgpChangePassphraseDialog' })

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  /** The own-key row whose passphrase changes. */
  keyRow: { type: Object, default: null },
})
const emit = defineEmits(['update:modelValue'])

const { t } = useI18n()
const store = usePgpStore()

const current = ref('')
const next = ref('')
const confirm = ref('')
const error = ref('')
const busy = ref(false)

const visible = computed({
  get: () => props.modelValue,
  set: (open) => {
    if (!open && busy.value) return
    emit('update:modelValue', open)
  },
})

function reset() {
  current.value = ''
  next.value = ''
  confirm.value = ''
  error.value = ''
  busy.value = false
}

async function submit() {
  if (busy.value || !props.keyRow) return
  error.value = ''
  try {
    if (next.value.length < PGP_MIN_PASSPHRASE_LENGTH) throw new PgpError(PGP_ERROR.PASSPHRASE_SHORT)
    if (next.value !== confirm.value) {
      error.value = t('pgpPassphraseMismatch')
      return
    }
    busy.value = true
    await store.changePassphrase(props.keyRow.fingerprint, current.value, next.value)
    ElMessage({ message: t('saveSuccessMsg'), type: 'success', plain: true })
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
.pgp-dialog-desc { margin: 0; color: var(--nm-text-muted); font-size: 13px; line-height: 1.5; overflow-wrap: anywhere; }
.pgp-field {
  display: grid;
  gap: 6px;
  min-width: 0;

  > span { color: var(--nm-text-secondary); font-size: 13px; font-weight: 500; }
}
.pgp-dialog-actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; }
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
