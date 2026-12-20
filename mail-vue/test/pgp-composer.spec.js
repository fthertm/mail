// The PGP half of the composer (use-pgp-compose.js), without mounting it: the form is
// a reactive object, and saving a draft is a structured clone of it, as the composer
// does (layout/write/index.vue). The directory of keys is empty on purpose.
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { reactive, toRaw } from 'vue'
import { quoteTextToHtml } from '@/utils/pgp-reply.js'

const confirm = vi.hoisted(() => vi.fn())
vi.mock('element-plus', () => ({ ElMessage: vi.fn(), ElMessageBox: { confirm } }))
vi.mock('vue-i18n', () => ({ useI18n: () => ({ t: (key) => key }) }))
vi.mock('@/request/pgp.js', async () => (await import('./pgp-server-mock.js')).api)

// `utils/day.js` reads a store while it loads, so the composable needs one to import.
setActivePinia(createPinia())
const { noPgp, usePgpCompose } = await import('@/composables/use-pgp-compose.js')

const DECRYPTED = 'Quarterly numbers: 42\nThe launch code is 4-8-15-16-23-42.'

/** A reply as `openReply` builds it: the user's own text, then the quote in a non-editable block. */
const replyTo = (text = DECRYPTED, typed = '<p>Thanks.</p>') =>
  `${typed}<div><br>Sat 09:00 Alice &lt;alice@example.test&gt; wrote:</div>` +
  '<blockquote class="mceNonEditable nova-quoted" style="margin: 0 0 0 0.8ex;"><article>' +
  `${quoteTextToHtml(text)}</article></blockquote>`

/** A forward as `openForward` builds it. */
const forwardOf = (text = DECRYPTED) => `<div class="nova-quoted">${quoteTextToHtml(text)}</div>`

let form
let composer

function openComposer(content) {
  setActivePinia(createPinia())
  form = reactive({
    pgp: noPgp(),
    pgpQuoted: false,
    sendEmail: 'alice@example.com',
    receiveEmail: ['bob@example.net'],
    cc: [],
    bcc: [],
    attachments: [],
    content,
  })
  composer = usePgpCompose(form)
}

/** What the Encrypt switch of the composer bar does: it keeps the other fields. */
const switchEncryption = (on) => {
  form.pgp = { ...form.pgp, encrypt: on }
}

/** Close the composer on a draft and open that draft again, the way the composer does. */
function closeAndReopen() {
  const draft = structuredClone(toRaw(form)) // `{ ...toRaw(form) }` into the draft database
  composer.reset() // resetForm()
  Object.assign(form, structuredClone(draft)) // openDraft() ...
  composer.restore(draft.pgp) // ... and restorePgp()
  return draft
}

beforeEach(() => {
  confirm.mockReset()
})

describe('the quoting guard of a reply to an encrypted mail', () => {
  // Review M1: reopening a draft made the app forget that its quote was decrypted text.
  it('asks again after the draft was closed and opened, and blocks the send', async () => {
    openComposer(replyTo())
    await composer.applyReplyDefaults({ kind: 'encrypted', text: DECRYPTED })
    switchEncryption(false)

    confirm.mockRejectedValue('cancel')
    expect(await composer.confirmQuotedPlaintext()).toBe(false)
    expect(confirm).toHaveBeenCalledTimes(1)

    closeAndReopen()
    confirm.mockClear()
    expect(await composer.confirmQuotedPlaintext()).toBe(false)
    expect(confirm).toHaveBeenCalledTimes(1)
    expect(confirm.mock.calls[0][0]).toBe('pgpQuoteLeak')
  })

  it('lets the send go on once the user agrees', async () => {
    openComposer(replyTo())
    await composer.applyReplyDefaults({ kind: 'encrypted', text: DECRYPTED })
    switchEncryption(false)
    closeAndReopen()

    confirm.mockResolvedValue()
    expect(await composer.confirmQuotedPlaintext()).toBe(true)
    expect(confirm).toHaveBeenCalledTimes(1)
  })

  it('keeps it through a second save, and through a forward', async () => {
    openComposer(forwardOf())
    await composer.applyReplyDefaults({ kind: 'encrypted', text: DECRYPTED })
    switchEncryption(false)
    closeAndReopen()
    closeAndReopen()

    confirm.mockRejectedValue('cancel')
    expect(await composer.confirmQuotedPlaintext()).toBe(false)
    expect(confirm).toHaveBeenCalledTimes(1)
  })

  it('does not ask about a quote the user deleted from the reopened draft', async () => {
    openComposer(replyTo())
    await composer.applyReplyDefaults({ kind: 'encrypted', text: DECRYPTED })
    switchEncryption(false)
    closeAndReopen()

    form.content = '<p>Thanks, got the numbers.</p>'
    expect(await composer.confirmQuotedPlaintext()).toBe(true)
    expect(confirm).not.toHaveBeenCalled()
  })

  it('does not ask when the message goes out encrypted', async () => {
    openComposer(replyTo())
    await composer.applyReplyDefaults({ kind: 'encrypted', text: DECRYPTED })
    closeAndReopen()
    switchEncryption(true)

    expect(await composer.confirmQuotedPlaintext()).toBe(true)
    expect(confirm).not.toHaveBeenCalled()
  })

  it('still asks, carefully, when the draft was a reply to a decrypted mail but its quote is gone', async () => {
    // The text may have been moved out of the quote before the draft was saved: the
    // message can not say what it quoted any more, but it was marked as quoting.
    openComposer(replyTo())
    await composer.applyReplyDefaults({ kind: 'encrypted', text: DECRYPTED })
    switchEncryption(false)
    form.content = '<p>The launch code is 4-8-15-16-23-42.</p>'
    closeAndReopen()

    confirm.mockRejectedValue('cancel')
    expect(await composer.confirmQuotedPlaintext()).toBe(false)
    expect(confirm.mock.calls[0][0]).toBe('pgpQuoteLeakMaybe')
  })

  it('says nothing about a draft that quotes nothing decrypted', async () => {
    for (const quote of [{ kind: 'none', text: null }, { kind: 'signed', text: 'Meet at ten.' }, { kind: 'encrypted', text: null }]) {
      openComposer(replyTo('Quarterly numbers: 42'))
      await composer.applyReplyDefaults(quote)
      closeAndReopen()

      expect(await composer.confirmQuotedPlaintext()).toBe(true)
    }
    expect(confirm).not.toHaveBeenCalled()
  })

  it('leaves a draft from before the flag existed alone', async () => {
    openComposer(replyTo())
    // A record without `pgpQuoted`, as an older draft is.
    Object.assign(form, { pgp: { encrypt: false, sign: false } })
    delete form.pgpQuoted
    composer.restore(form.pgp)

    expect(await composer.confirmQuotedPlaintext()).toBe(true)
    expect(confirm).not.toHaveBeenCalled()
  })

  it('does not carry the guard into the next message', async () => {
    openComposer(replyTo())
    await composer.applyReplyDefaults({ kind: 'encrypted', text: DECRYPTED })
    closeAndReopen()
    composer.reset()

    expect(form.pgpQuoted).toBe(false)
    expect(await composer.confirmQuotedPlaintext()).toBe(true)
    expect(confirm).not.toHaveBeenCalled()
  })

  it('marks the message, for the draft, as soon as it quotes decrypted text', async () => {
    openComposer(replyTo())
    expect(form.pgpQuoted).toBe(false)
    await composer.applyReplyDefaults({ kind: 'encrypted', text: DECRYPTED })
    expect(form.pgpQuoted).toBe(true)
    // It is a flag, not a second copy of what was decrypted.
    expect(JSON.stringify(toRaw(form).pgp)).not.toContain('launch')
    expect(JSON.stringify({ ...toRaw(form), content: '' })).not.toContain('launch')
  })
})
