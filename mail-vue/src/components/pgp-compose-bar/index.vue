<template>
  <div class="pgp-bar" :class="{ 'is-active': modelValue.encrypt || modelValue.sign }">
    <div class="pgp-bar-toggles" role="group" :aria-label="$t('pgpOptions')">
      <el-tooltip :content="$t('pgpEncryptTip')" placement="top" :show-after="400">
        <button
          class="pgp-toggle"
          :class="{ 'is-on': modelValue.encrypt }"
          type="button"
          :aria-pressed="modelValue.encrypt"
          :disabled="disabled"
          @click="toggle('encrypt')"
        >
          <Icon :icon="modelValue.encrypt ? 'solar:lock-keyhole-linear' : 'solar:lock-keyhole-minimalistic-unlocked-linear'" width="16" height="16" />
          <span>{{ $t('pgpEncrypt') }}</span>
        </button>
      </el-tooltip>
      <el-tooltip :content="$t('pgpSignTip')" placement="top" :show-after="400">
        <button
          class="pgp-toggle"
          :class="{ 'is-on': modelValue.sign }"
          type="button"
          :aria-pressed="modelValue.sign"
          :disabled="disabled"
          @click="toggle('sign')"
        >
          <Icon icon="solar:verified-check-linear" width="16" height="16" />
          <span>{{ $t('pgpSign') }}</span>
        </button>
      </el-tooltip>
    </div>

    <div v-if="message" class="pgp-bar-status" :class="`is-${message.tone}`" role="status">
      <Icon v-if="message.icon" :icon="message.icon" width="15" height="15" />
      <span class="pgp-bar-text">{{ message.text }}</span>
      <button v-if="message.addFor" class="pgp-bar-link" type="button" @click="openAddKey(message.addFor)">{{ $t('pgpAddKey') }}</button>
    </div>

    <add-contact-dialog v-model="addOpen" :email="addEmail" @added="checkNow" />
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Icon } from '@iconify/vue'
import { usePgpStore } from '@/store/pgp.js'
import { allRecipientAddresses, recipientMultiKeys, recipientProblems } from '@/utils/pgp-compose.js'
import { manyKeysText, recipientProblemText } from '@/utils/pgp-ui.js'
import AddContactDialog from '@/components/pgp-keys/add-contact-dialog.vue'

defineOptions({ name: 'PgpComposeBar' })

/**
 * The Encrypt / Sign switches of the composer, and the one line that says
 * whether the message can go out the way they are set: whether the sender has a
 * key, and — while encrypting — whether every recipient has a usable public key.
 * Nothing here encrypts anything; `preparePgpMessage` does that when sending.
 */
const props = defineProps({
  modelValue: { type: Object, required: true },
  from: { type: String, default: '' },
  to: { type: Array, default: () => [] },
  cc: { type: Array, default: () => [] },
  bcc: { type: Array, default: () => [] },
  disabled: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue'])

const { t } = useI18n()
const store = usePgpStore()

const loadFailed = ref(false)
const addOpen = ref(false)
const addEmail = ref('')
// What the last recipient check found. `multi`: recipients with more than one key.
const check = ref({ state: 'idle', problems: [], multi: [], total: 0 })

store.load().catch(() => {
  loadFailed.value = true
})

const hasSenderKey = computed(() => store.ownKeysFor(props.from).length > 0)
const recipients = computed(() => allRecipientAddresses({ to: props.to, cc: props.cc, bcc: props.bcc }))

function toggle(name) {
  emit('update:modelValue', { ...props.modelValue, [name]: !props.modelValue[name] })
}

/* ------------------------------------------------------ recipient check */

let timer = null
let attempt = 0

async function runCheck() {
  const current = ++attempt
  const emails = recipients.value
  if (!emails.length) {
    check.value = { state: 'idle', problems: [], multi: [], total: 0 }
    return
  }
  check.value = { ...check.value, state: 'checking' }
  try {
    const status = await store.recipientStatus(emails)
    if (current !== attempt) return
    check.value = { state: 'done', problems: recipientProblems(status), multi: recipientMultiKeys(status), total: emails.length }
  } catch {
    if (current !== attempt) return
    check.value = { state: 'failed', problems: [], multi: [], total: emails.length }
  }
}

function scheduleCheck() {
  clearTimeout(timer)
  if (!props.modelValue.encrypt) {
    attempt += 1 // drop a check that is still running
    check.value = { state: 'idle', problems: [], multi: [], total: 0 }
    return
  }
  timer = setTimeout(runCheck, 350)
}

function checkNow() {
  clearTimeout(timer)
  if (props.modelValue.encrypt) runCheck()
}

watch(() => [props.modelValue.encrypt, recipients.value.join('\n')], scheduleCheck, { immediate: true })
onBeforeUnmount(() => {
  clearTimeout(timer)
  attempt += 1
})

function openAddKey(email) {
  addEmail.value = email
  addOpen.value = true
}

/* ----------------------------------------------------------- the status */

const active = computed(() => props.modelValue.encrypt || props.modelValue.sign)

const message = computed(() => {
  if (!active.value) return null
  if (loadFailed.value) return { tone: 'warning', icon: 'solar:danger-triangle-linear', text: t('pgpErrServerFailed') }
  if (store.loaded && !hasSenderKey.value) {
    return { tone: 'warning', icon: 'solar:danger-triangle-linear', text: t('pgpNoKeyForSender', { email: props.from }) }
  }
  if (!props.modelValue.encrypt) return { tone: 'ok', icon: 'solar:verified-check-linear', text: t('pgpSignOnlyNote') }

  const { state, problems, multi, total } = check.value
  if (state === 'idle') return { tone: 'muted', icon: 'solar:lock-keyhole-linear', text: t('pgpNoRecipientsYet') }
  if (state === 'checking') return { tone: 'muted', icon: 'solar:lock-keyhole-linear', text: t('pgpChecking') }
  if (state === 'failed') return { tone: 'warning', icon: 'solar:danger-triangle-linear', text: t('pgpErrServerFailed') }
  if (problems.length) {
    return {
      tone: 'warning',
      icon: 'solar:danger-triangle-linear',
      text: recipientProblemText(problems[0], t) + (problems.length > 1 ? ` (+${problems.length - 1})` : ''),
      addFor: problems[0].email,
    }
  }
  // Every key of such a recipient gets the message, so it is said here, with the
  // keys, before Send asks (review L1).
  if (multi.length) {
    return {
      tone: 'warning',
      icon: 'solar:danger-triangle-linear',
      text: manyKeysText(multi[0], t) + (multi.length > 1 ? ` (+${multi.length - 1})` : ''),
    }
  }
  return { tone: 'ok', icon: 'solar:verified-check-linear', text: t('pgpRecipientsReady', { count: total }) }
})
</script>

<style scoped lang="scss">
.pgp-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 12px;
  min-width: 0;
  padding: 6px 0;
}

.pgp-bar-toggles { display: flex; align-items: center; flex: 0 0 auto; gap: 6px; }

.pgp-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 12px;
  border: 1px solid var(--nova-divider);
  border-radius: 999px;
  color: var(--nm-text-secondary);
  background: transparent;
  font: inherit;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: color var(--nova-motion-fast) var(--nova-motion-ease),
    background-color var(--nova-motion-fast) var(--nova-motion-ease),
    border-color var(--nova-motion-fast) var(--nova-motion-ease);

  &:hover:not(:disabled) { background: var(--nm-hover); }
  &:focus-visible { outline: none; box-shadow: var(--nova-button-focus-ring); }
  &:disabled { cursor: default; opacity: 0.5; }
  &.is-on {
    color: var(--nm-accent);
    border-color: color-mix(in srgb, var(--nm-accent) 45%, transparent);
    background: var(--nm-accent-subtle);
  }
}

.pgp-bar-status {
  display: inline-flex;
  align-items: center;
  flex: 1 1 200px;
  gap: 6px;
  min-width: 0;
  font-size: 12px;
  line-height: 1.4;
  color: var(--nm-text-muted);

  svg { flex: 0 0 auto; }
  &.is-ok { color: var(--nm-accent); }
  &.is-warning { color: var(--el-color-warning); }
}
.pgp-bar-text { min-width: 0; overflow-wrap: anywhere; }
.pgp-bar-link {
  flex: 0 0 auto;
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
