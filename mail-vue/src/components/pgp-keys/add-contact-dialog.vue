<template>
  <el-dialog
    v-model="visible"
    class="pgp-dialog"
    :title="$t('pgpAddContactTitle')"
    width="480"
    append-to-body
    :close-on-click-modal="false"
    @closed="reset"
  >
    <div v-if="!info" class="pgp-dialog-body">
      <p class="pgp-dialog-desc">
        {{ email ? $t('pgpAddContactFor', { email }) : $t('pgpAddContactDesc') }}
      </p>
      <el-input
        v-model="armored"
        type="textarea"
        :rows="9"
        resize="none"
        spellcheck="false"
        autocomplete="off"
        class="pgp-armor-input"
        :placeholder="$t('pgpPastePublicKey')"
        :aria-label="$t('pgpPastePublicKey')"
      />
      <p v-if="error" class="pgp-dialog-error" role="alert">{{ error }}</p>
      <div class="pgp-dialog-actions">
        <el-button @click="fileInput?.click()">{{ $t('pgpChooseFile') }}</el-button>
        <input ref="fileInput" class="pgp-file-input" type="file" accept=".asc,.txt,.pgp,application/pgp-keys" @change="pickFile" />
        <span class="pgp-dialog-spacer" />
        <el-button @click="visible = false">{{ $t('cancel') }}</el-button>
        <el-button type="primary" :loading="busy" :disabled="!armored.trim()" @click="review">{{ $t('pgpReview') }}</el-button>
      </div>
    </div>

    <div v-else class="pgp-dialog-body">
      <dl class="pgp-facts">
        <dt>{{ $t('pgpAddresses') }}</dt>
        <dd>{{ info.emails.join(', ') }}</dd>
        <dt>{{ $t('pgpFingerprint') }}</dt>
        <dd class="pgp-fingerprint">{{ formatFingerprint(info.fingerprint) }}</dd>
        <dt>{{ $t('pgpAlgorithm') }}</dt>
        <dd>{{ info.algorithm }}</dd>
        <dt>{{ $t('pgpCreated') }}</dt>
        <dd>{{ formatDateTime(info.createdAt) }}</dd>
        <dt>{{ $t('pgpExpires') }}</dt>
        <dd>{{ info.expiresAt ? formatDateTime(info.expiresAt) : $t('pgpNeverExpires') }}</dd>
      </dl>

      <!-- Only a key that is stored already gets this far (see `reviewContact`): adding it records the revocation. -->
      <p v-if="info.revoked" class="pgp-dialog-warning">
        <Icon icon="solar:danger-triangle-linear" width="16" height="16" /> {{ $t('pgpKeyRevokedNote') }}
      </p>
      <p v-else-if="info.expired" class="pgp-dialog-warning">
        <Icon icon="solar:danger-triangle-linear" width="16" height="16" /> {{ $t('pgpKeyExpiredNote') }}
      </p>
      <p v-if="mismatch" class="pgp-dialog-warning">
        <Icon icon="solar:danger-triangle-linear" width="16" height="16" /> {{ $t('pgpKeyMismatchNote', { email }) }}
      </p>
      <!-- Addresses of this key that keys already stored carry too: the key would be used for them as well. -->
      <div v-if="overlapLines.length" class="pgp-dialog-warning" role="alert">
        <Icon icon="solar:danger-triangle-linear" width="16" height="16" />
        <div>
          <p class="pgp-overlap-note">{{ $t('pgpOverlapNote') }}</p>
          <ul class="pgp-overlap-list">
            <li v-for="line in overlapLines" :key="line">{{ line }}</li>
          </ul>
        </div>
      </div>
      <p class="pgp-dialog-note">
        <Icon icon="solar:shield-warning-linear" width="16" height="16" /> {{ $t('pgpVerifyFingerprintNote') }}
      </p>
      <p v-if="error" class="pgp-dialog-error" role="alert">{{ error }}</p>

      <div class="pgp-dialog-actions">
        <el-button @click="info = null">{{ $t('back') }}</el-button>
        <span class="pgp-dialog-spacer" />
        <el-button @click="visible = false">{{ $t('cancel') }}</el-button>
        <el-button type="primary" :loading="busy" @click="add">{{ $t('pgpAddKey') }}</el-button>
      </div>
    </div>
  </el-dialog>
</template>

<script setup>
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { Icon } from '@iconify/vue'
import { usePgpStore } from '@/store/pgp.js'
import { formatFingerprint, normalizeKeyEmail } from '@/utils/pgp.js'
import { pgpErrorMessage, readKeyFile, sharedAddressLines } from '@/utils/pgp-ui.js'
import { formatDateTime } from '@/utils/day.js'

defineOptions({ name: 'PgpAddContactDialog' })

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  /** The address the key is wanted for, when the dialog was opened from the composer. */
  email: { type: String, default: '' },
})
const emit = defineEmits(['update:modelValue', 'added'])

const { t } = useI18n()
const store = usePgpStore()

const armored = ref('')
const info = ref(null)
// Addresses of the key under review that keys already stored carry as well.
const overlaps = ref([])
const error = ref('')
const busy = ref(false)
const fileInput = ref(null)

const visible = computed({
  get: () => props.modelValue,
  set: (open) => emit('update:modelValue', open),
})

const overlapLines = computed(() => sharedAddressLines(overlaps.value, t))

const mismatch = computed(() => {
  const wanted = normalizeKeyEmail(props.email)
  return Boolean(wanted && info.value && !info.value.emails.includes(wanted))
})

function reset() {
  armored.value = ''
  info.value = null
  overlaps.value = []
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
  // Choosing the same file again must fire `change` again.
  event.target.value = ''
}

async function review() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const reviewed = await store.reviewContact(armored.value)
    // Looked up before the user decides, so a key that claims another contact's
    // address is never added without being shown (review L1).
    overlaps.value = await store.sharedAddressesFor(reviewed)
    info.value = reviewed
  } catch (caught) {
    error.value = pgpErrorMessage(caught, t)
  } finally {
    busy.value = false
  }
}

async function add() {
  if (busy.value || !info.value) return
  busy.value = true
  error.value = ''
  try {
    const added = await store.addContact(armored.value)
    const emails = added.emails.join(', ')
    const message = added.revoked ? t('pgpContactRevoked', { emails }) : t('pgpContactAdded', { emails })
    ElMessage({ message, type: 'success', plain: true })
    emit('added', added)
    visible.value = false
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
.pgp-armor-input :deep(textarea) {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 1.45;
}
.pgp-file-input { display: none; }
.pgp-dialog-actions { display: flex; align-items: center; gap: 8px; }
.pgp-dialog-spacer { flex: 1 1 auto; }
.pgp-dialog-error { margin: 0; color: var(--el-color-danger); font-size: 13px; line-height: 1.4; }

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
.pgp-dialog-warning,
.pgp-dialog-note {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin: 0;
  font-size: 13px;
  line-height: 1.45;

  svg { flex: 0 0 auto; margin-top: 2px; }
}
.pgp-dialog-warning { color: var(--el-color-warning); }
.pgp-overlap-note { margin: 0 0 4px; }
.pgp-overlap-list {
  margin: 0;
  padding-left: 18px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  overflow-wrap: anywhere;
}
.pgp-dialog-note { color: var(--nm-text-muted); }
</style>
