<template>
  <div class="pgp-keys">
    <section class="settings-section">
      <p class="pgp-intro">{{ $t('pgpIntro') }}</p>
      <p class="pgp-intro pgp-intro-limits">{{ $t('pgpLimitsNote') }}</p>
      <div v-if="loadError" class="pgp-load-error" role="alert">
        <span>{{ loadError }}</span>
        <button class="settings-text-action" type="button" @click="load">{{ $t('retry') }}</button>
      </div>
    </section>

    <section class="settings-section pgp-own">
      <h2 class="settings-section-title">{{ $t('pgpOwnKeys') }}</h2>

      <button class="settings-category-row" type="button" @click="createOpen = true">
        <span class="settings-category-icon"><Icon icon="solar:add-circle-linear" width="22" height="22" /></span>
        <span class="settings-category-copy"><strong>{{ $t('pgpCreateKey') }}</strong><small>{{ $t('pgpCreateKeyShort') }}</small></span>
        <Icon class="settings-category-chevron" icon="solar:alt-arrow-right-linear" width="18" height="18" />
      </button>
      <button class="settings-category-row" type="button" @click="importOpen = true">
        <span class="settings-category-icon"><Icon icon="solar:import-linear" width="22" height="22" /></span>
        <span class="settings-category-copy"><strong>{{ $t('pgpImportKey') }}</strong><small>{{ $t('pgpImportKeyShort') }}</small></span>
        <Icon class="settings-category-chevron" icon="solar:alt-arrow-right-linear" width="18" height="18" />
      </button>

      <div class="settings-panel" v-loading="store.loading && !store.loaded">
        <div v-for="key in store.ownKeys" :key="key.keyId" class="settings-row pgp-row">
          <span class="pgp-leading" :class="{ 'is-unlocked': store.isUnlocked(key.fingerprint) }">
            <Icon
              :icon="store.isUnlocked(key.fingerprint) ? 'solar:lock-keyhole-minimalistic-unlocked-linear' : 'solar:lock-keyhole-linear'"
              width="20"
              height="20"
            />
          </span>
          <div class="pgp-copy">
            <span class="settings-row-title pgp-title" :title="key.emails.join(', ')">{{ key.emails.join(', ') }}</span>
            <small class="pgp-fingerprint" :title="$t('pgpFingerprint')">{{ formatFingerprint(key.fingerprint) }}</small>
            <small>{{ keyMeta(key) }}</small>
            <small v-if="sharedLine(key)" class="pgp-shared">{{ sharedLine(key) }}</small>
          </div>
          <span
            v-for="badge in badges(key)"
            :key="badge.text"
            class="pgp-badge"
            :class="`is-${badge.tone}`"
          >{{ badge.text }}</span>
          <span class="pgp-actions">
            <el-tooltip :content="store.isUnlocked(key.fingerprint) ? $t('pgpLock') : $t('pgpUnlock')" placement="top">
              <button
                class="nova-icon-button pgp-action"
                type="button"
                :aria-label="store.isUnlocked(key.fingerprint) ? $t('pgpLock') : $t('pgpUnlock')"
                @click="toggleLock(key)"
              >
                <Icon
                  :icon="store.isUnlocked(key.fingerprint) ? 'solar:lock-linear' : 'solar:key-linear'"
                  width="18"
                  height="18"
                />
              </button>
            </el-tooltip>
            <el-dropdown trigger="click">
              <button class="nova-icon-button pgp-action" type="button" :aria-label="$t('settings')">
                <Icon icon="solar:menu-dots-linear" width="18" height="18" />
              </button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item @click="copyFingerprint(key)">{{ $t('pgpCopyFingerprint') }}</el-dropdown-item>
                  <el-dropdown-item @click="copyPublicKey(key)">{{ $t('pgpCopyPublicKey') }}</el-dropdown-item>
                  <el-dropdown-item @click="exportPublicKey(key)">{{ $t('pgpExportPublicKey') }}</el-dropdown-item>
                  <el-dropdown-item @click="openChangePassphrase(key)">{{ $t('pgpChangePassphrase') }}</el-dropdown-item>
                  <el-dropdown-item divided @click="removeOwn(key)">{{ $t('delete') }}</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
          </span>
        </div>
        <!-- Rows whose private key is not the key they claim to be: shown so they can be deleted, never used. -->
        <div v-for="key in store.ownRejected" :key="`rejected-${key.keyId}`" class="settings-row pgp-row">
          <span class="pgp-leading is-danger"><Icon icon="solar:danger-triangle-linear" width="20" height="20" /></span>
          <div class="pgp-copy">
            <span class="settings-row-title pgp-title" :title="key.emails.join(', ')">{{ key.emails.join(', ') || $t('pgpKey') }}</span>
            <small v-if="key.fingerprint" class="pgp-fingerprint" :title="$t('pgpFingerprint')">{{ formatFingerprint(key.fingerprint) }}</small>
            <small class="pgp-problem">{{ $t(PROBLEM_TEXT[key.problem]) }}</small>
          </div>
          <span class="pgp-badge is-danger">{{ $t('pgpKeyNotUsed') }}</span>
          <span class="pgp-actions">
            <el-tooltip :content="$t('delete')" placement="top">
              <button class="nova-icon-button pgp-action" type="button" :aria-label="$t('delete')" @click="removeOwn(key)">
                <Icon icon="solar:trash-bin-minimalistic-linear" width="18" height="18" />
              </button>
            </el-tooltip>
          </span>
        </div>
        <div v-if="store.loaded && !store.ownKeys.length && !store.ownRejected.length" class="pgp-empty">
          <el-empty :description="$t('pgpNoOwnKeys')" />
        </div>
      </div>

      <p class="pgp-footnote">
        <span>{{ $t('pgpAutoLockNote') }}</span>
        <button v-if="store.unlocked.length" class="settings-text-action" type="button" @click="store.lock()">{{ $t('pgpLockAll') }}</button>
      </p>
    </section>

    <section class="settings-section pgp-contacts">
      <h2 class="settings-section-title">{{ $t('pgpContacts') }}</h2>

      <button class="settings-category-row" type="button" @click="contactOpen = true">
        <span class="settings-category-icon"><Icon icon="solar:add-circle-linear" width="22" height="22" /></span>
        <span class="settings-category-copy"><strong>{{ $t('pgpAddContact') }}</strong><small>{{ $t('pgpAddContactShort') }}</small></span>
        <Icon class="settings-category-chevron" icon="solar:alt-arrow-right-linear" width="18" height="18" />
      </button>

      <div class="settings-panel">
        <!-- What a contact row shows is what its key says, read in the browser (`checkContacts`), not what the server lists. -->
        <div v-for="key in store.contacts" :key="key.keyId" class="settings-row pgp-row">
          <span class="pgp-leading" :class="{ 'is-danger': isProblem(key) }">
            <Icon :icon="isProblem(key) ? 'solar:danger-triangle-linear' : 'solar:key-linear'" width="20" height="20" />
          </span>
          <div class="pgp-copy">
            <span class="settings-row-title pgp-title" :title="key.emails.join(', ')">{{ key.emails.join(', ') || '—' }}</span>
            <small v-if="key.status === 'unchecked'">{{ $t('pgpKeyChecking') }}</small>
            <small v-else-if="key.fingerprint" class="pgp-fingerprint" :title="$t('pgpFingerprint')">{{ formatFingerprint(key.fingerprint) }}</small>
            <small v-if="PROBLEM_TEXT[key.status]" class="pgp-problem">{{ $t(PROBLEM_TEXT[key.status]) }}</small>
            <small v-else-if="key.notCarried.length" class="pgp-problem">{{ $t('pgpKeyNotCarried', { emails: key.notCarried.join(', ') }) }}</small>
            <small v-if="sharedLine(key)" class="pgp-shared">{{ sharedLine(key) }}</small>
            <small>{{ $t('pgpAddedOn', { date: formatDateTime(key.createTime) }) }}</small>
          </div>
          <span v-if="isProblem(key)" class="pgp-badge is-danger">{{ $t('pgpKeyNotUsed') }}</span>
          <!-- A key its owner revoked, or that has expired, is listed but never encrypted to (review L2). -->
          <span v-else-if="key.revoked" class="pgp-badge is-danger">{{ $t('pgpRevoked') }}</span>
          <span v-else-if="key.expired" class="pgp-badge is-danger">{{ $t('pgpExpired') }}</span>
          <span class="pgp-actions">
            <el-tooltip v-if="key.status === 'ok'" :content="$t('pgpCopyFingerprint')" placement="top">
              <button class="nova-icon-button pgp-action pgp-copy-action" type="button" :aria-label="$t('pgpCopyFingerprint')" @click="copyFingerprint(key)">
                <Icon icon="solar:copy-linear" width="18" height="18" />
              </button>
            </el-tooltip>
            <el-dropdown trigger="click">
              <button class="nova-icon-button pgp-action" type="button" :aria-label="$t('settings')">
                <Icon icon="solar:menu-dots-linear" width="18" height="18" />
              </button>
              <template #dropdown>
                <el-dropdown-menu>
                  <template v-if="key.status === 'ok'">
                    <el-dropdown-item @click="copyFingerprint(key)">{{ $t('pgpCopyFingerprint') }}</el-dropdown-item>
                    <el-dropdown-item @click="exportPublicKey(key)">{{ $t('pgpExportPublicKey') }}</el-dropdown-item>
                  </template>
                  <el-dropdown-item :divided="key.status === 'ok'" @click="removeContact(key)">{{ $t('delete') }}</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
          </span>
        </div>
        <div v-if="store.loaded && !store.contacts.length" class="pgp-empty">
          <el-empty :description="$t('pgpNoContacts')" />
        </div>
      </div>
      <p class="pgp-footnote"><span>{{ $t('pgpContactsNote') }}</span></p>
    </section>

    <create-key-dialog v-model="createOpen" />
    <import-key-dialog v-model="importOpen" />
    <change-passphrase-dialog v-model="passphraseOpen" :key-row="passphraseKey" />
    <add-contact-dialog v-model="contactOpen" />
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Icon } from '@iconify/vue'
import { ElMessageBox } from 'element-plus'
import { usePgpStore } from '@/store/pgp.js'
import { addressOwners, describePublicKey, formatFingerprint, sharedAddresses } from '@/utils/pgp.js'
import { downloadTextFile, isCancelled, keyFileName, pgpErrorMessage, sharedAddressSummary } from '@/utils/pgp-ui.js'
import { formatDateTime } from '@/utils/day.js'
import AddContactDialog from './add-contact-dialog.vue'
import ChangePassphraseDialog from './change-passphrase-dialog.vue'
import CreateKeyDialog from './create-key-dialog.vue'
import ImportKeyDialog from './import-key-dialog.vue'

defineOptions({ name: 'PgpKeys' })

const { t } = useI18n()
const store = usePgpStore()

// What is wrong with a row the store would not use, by the status it reports.
const PROBLEM_TEXT = {
  mismatch: 'pgpKeyProblemMismatch',
  unreadable: 'pgpKeyProblemUnreadable',
  missing: 'pgpKeyProblemMissing',
}
const isProblem = (key) => key.status in PROBLEM_TEXT

// The addresses each key shares with another key, by row (review L1): mail to
// one of them goes to every key that carries it. Own keys, and contacts whose
// key was read and is the one the row claims: the rows the store would use.
const sharedByKey = computed(() => {
  const keys = [...store.ownKeys, ...store.contacts.filter((row) => row.status === 'ok')]
  const owners = addressOwners(keys)
  return new Map(keys.map((key) => [key.keyId, sharedAddresses(key.emails, key.fingerprint, owners)]))
})
const sharedLine = (key) => sharedAddressSummary(sharedByKey.value.get(key.keyId), t)

const loadError = ref('')
const createOpen = ref(false)
const importOpen = ref(false)
const contactOpen = ref(false)
const passphraseOpen = ref(false)
const passphraseKey = ref(null)
// Algorithm and expiry of the user's own keys, read from the keys themselves.
const details = reactive({})

async function load() {
  loadError.value = ''
  try {
    await store.load(true)
  } catch (error) {
    loadError.value = pgpErrorMessage(error, t)
  }
}

onMounted(load)

// The key behind each contact row is read in the browser before the row shows
// its fingerprint and addresses. Every reload of the list starts that again.
async function checkContacts() {
  try {
    await store.checkContacts()
  } catch (error) {
    loadError.value = pgpErrorMessage(error, t)
  }
}

watch(() => store.contacts, checkContacts)

watch(
  () => store.ownKeys,
  async (rows) => {
    for (const row of rows) {
      if (details[row.fingerprint] || !row.publicKey) continue
      try {
        const info = await describePublicKey(row.publicKey)
        details[row.fingerprint] = {
          algorithm: info.algorithm,
          expiresAt: info.expiresAt,
          expired: info.expired,
          revoked: info.revoked,
        }
      } catch {
        // The row stays without details; it is still listed and usable.
        details[row.fingerprint] = {}
      }
    }
  },
  { immediate: true },
)

function keyMeta(key) {
  const info = details[key.fingerprint] || {}
  const parts = []
  if (info.algorithm) parts.push(info.algorithm)
  parts.push(t('pgpCreatedOn', { date: formatDateTime(key.createTime) }))
  if (info.expiresAt) parts.push(t('pgpExpiresOn', { date: formatDateTime(info.expiresAt) }))
  return parts.join(' · ')
}

function badges(key) {
  const info = details[key.fingerprint] || {}
  const list = [{ text: store.isUnlocked(key.fingerprint) ? t('pgpUnlocked') : t('pgpLocked'), tone: store.isUnlocked(key.fingerprint) ? 'accent' : 'muted' }]
  if (info.revoked) list.push({ text: t('pgpRevoked'), tone: 'danger' })
  else if (info.expired) list.push({ text: t('pgpExpired'), tone: 'danger' })
  return list
}

function fail(error) {
  if (isCancelled(error)) return
  ElMessage({ message: pgpErrorMessage(error, t), type: 'error', plain: true })
}

async function toggleLock(key) {
  if (store.isUnlocked(key.fingerprint)) {
    store.lock(key.fingerprint)
    return
  }
  try {
    await store.ensureUnlocked({ fingerprints: [key.fingerprint] })
  } catch (error) {
    fail(error)
  }
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage({ message: t('copySuccessMsg'), type: 'success', plain: true })
  } catch {
    ElMessage({ message: t('copyFailMsg'), type: 'error', plain: true })
  }
}

const copyFingerprint = (key) => copy(formatFingerprint(key.fingerprint))

async function copyPublicKey(key) {
  try {
    await copy(await store.exportPublicKey(key))
  } catch (error) {
    fail(error)
  }
}

async function exportPublicKey(key) {
  try {
    downloadTextFile(keyFileName(key, 'public'), await store.exportPublicKey(key), 'application/pgp-keys')
  } catch (error) {
    fail(error)
  }
}

function openChangePassphrase(key) {
  passphraseKey.value = key
  passphraseOpen.value = true
}

async function confirmDelete(message) {
  try {
    await ElMessageBox.confirm(message, t('warning'), {
      type: 'warning',
      confirmButtonText: t('delete'),
      cancelButtonText: t('cancel'),
    })
    return true
  } catch {
    return false
  }
}

async function remove(key, message) {
  if (!(await confirmDelete(message))) return
  try {
    await store.removeKey(key.keyId)
    ElMessage({ message: t('delSuccessMsg'), type: 'success', plain: true })
  } catch (error) {
    fail(error)
  }
}

const removeOwn = (key) => remove(key, t('pgpDeleteOwnConfirm', { emails: key.emails.join(', ') }))
const removeContact = (key) => remove(key, t('pgpDeleteContactConfirm', { emails: key.emails.join(', ') }))
</script>

<style scoped lang="scss">
@use '../../styles/settings-ui' as *;

.settings-section { @include nova-settings-section; }
.settings-section-title { @include nova-settings-section-title; }
.settings-panel { @include nova-settings-panel; position: relative; }
.settings-row { @include nova-settings-row; }
@include nova-settings-row-divider;
.settings-row-title { @include nova-settings-row-title; }
.settings-category-row { @include nova-settings-category-row; }
.settings-category-icon { @include nova-settings-category-icon; }
.settings-category-copy { @include nova-settings-category-copy; }
.settings-category-chevron { @include nova-settings-category-chevron; }
.settings-text-action { @include nova-settings-text-action; }

.pgp-intro { margin: 0; color: var(--nm-text-secondary); font-size: 14px; line-height: 1.55; }
.pgp-intro-limits { color: var(--nm-text-muted); font-size: 13px; }
.pgp-load-error {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  border: 1px solid var(--el-color-danger-light-5);
  border-radius: 10px;
  color: var(--el-color-danger);
  font-size: 13px;
}

.pgp-row { align-items: center; }
.pgp-leading { @include nova-settings-list-icon; }
.pgp-leading.is-unlocked { color: var(--nm-accent); }
.pgp-leading.is-danger { color: var(--el-color-danger); }

.pgp-copy {
  display: grid;
  flex: 1 1 auto;
  gap: 3px;
  min-width: 0;

  small { color: var(--nm-text-muted); font-size: 12px; line-height: 1.4; overflow-wrap: anywhere; }
}
.pgp-title { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.pgp-copy small.pgp-problem { color: var(--el-color-danger); }
.pgp-copy small.pgp-shared { color: var(--el-color-warning); }
.pgp-fingerprint {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  letter-spacing: 0.02em;
}

/* Small, low-weight pills like the address badges. */
.pgp-badge {
  flex: 0 0 auto;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  line-height: 1.5;
  white-space: nowrap;
}
.pgp-badge.is-accent { color: var(--nm-accent); background: var(--nm-accent-subtle); }
.pgp-badge.is-muted { color: var(--nm-text-muted); background: color-mix(in srgb, var(--nm-text-muted) 12%, transparent); }
.pgp-badge.is-danger { color: var(--el-color-danger); background: color-mix(in srgb, var(--el-color-danger) 12%, transparent); }

.pgp-actions { display: flex; align-items: center; flex: 0 0 auto; gap: 2px; margin-left: 2px; }
.pgp-empty { min-height: 160px; display: grid; place-items: center; }
.pgp-footnote {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 12px;
  margin: 0;
  color: var(--nm-text-muted);
  font-size: 12px;
  line-height: 1.5;
}

@media (max-width: 767px) {
  .settings-section { @include nova-settings-section-mobile; }
  .settings-row { @include nova-settings-row-mobile; }
  .settings-category-row { @include nova-settings-category-row-mobile; }
  .settings-category-icon { @include nova-settings-category-icon-mobile; }
  .settings-category-copy { @include nova-settings-category-copy-mobile; }
  .pgp-leading { @include nova-settings-list-icon-mobile; }
  .pgp-actions { gap: 0; }
  .pgp-action { --nova-icon-button-size: 30px; }
  .pgp-badge { padding-inline: 6px; font-size: 10px; }
  .pgp-copy-action { display: none; }
}
</style>
