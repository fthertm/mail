import { describe, expect, it } from 'vitest'
import { mailBodyText, pgpQuoteFor, pgpQuoteHtml, quoteTextToHtml, quotedTextIn, quotesDecryptedText } from '@/utils/pgp-reply.js'

const MESSAGE = ['-----BEGIN PGP MESSAGE-----', '', 'wcBMA0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '=abcd', '-----END PGP MESSAGE-----'].join('\n')
const SIGNED = [
  '-----BEGIN PGP SIGNED MESSAGE-----',
  'Hash: SHA256',
  '',
  'Meet at ten.',
  '- -----not an armor line',
  '',
  '-----BEGIN PGP SIGNATURE-----',
  '',
  'iQEzBAEBCAAdFiEE',
  '-----END PGP SIGNATURE-----',
].join('\n')

describe('mailBodyText', () => {
  it('prefers the plain text and falls back to the HTML', () => {
    expect(mailBodyText({ text: 'plain', content: '<p>html</p>' })).toBe('plain')
    expect(mailBodyText({ content: '<p>one</p><p>two</p>' })).toContain('two')
    expect(mailBodyText({})).toBe('')
    expect(mailBodyText(null)).toBe('')
  })
})

describe('pgpQuoteFor', () => {
  it('leaves an ordinary mail to the usual quoting', () => {
    expect(pgpQuoteFor({ text: 'Hello there' })).toEqual({ kind: 'none', text: null })
    expect(pgpQuoteFor({ content: '<p>Hello</p>' })).toEqual({ kind: 'none', text: null })
  })

  it('never quotes ciphertext', () => {
    expect(pgpQuoteFor({ text: MESSAGE })).toEqual({ kind: 'encrypted', text: null })
    expect(pgpQuoteFor({ content: `<pre>${MESSAGE}</pre>` })).toEqual({ kind: 'encrypted', text: null })
  })

  it('quotes what the reader decrypted', () => {
    expect(pgpQuoteFor({ text: MESSAGE }, { text: 'The secret plan' })).toEqual({
      kind: 'encrypted',
      text: 'The secret plan',
    })
  })

  it('quotes only the decrypted text, not what stands around the block, and works for a PGP/MIME mail with no inline block', () => {
    // Text outside the armor is neither encrypted nor signed (review H1).
    expect(pgpQuoteFor({ text: `Hi,\n${MESSAGE}\nBye` }, { text: 'inside' })).toEqual({
      kind: 'encrypted',
      text: 'inside',
    })
    expect(pgpQuoteFor({ text: 'This is an OpenPGP/MIME encrypted message.' }, { text: 'decrypted body' })).toEqual({
      kind: 'encrypted',
      text: 'decrypted body',
    })
  })

  it('quotes a signed mail without the signature', () => {
    const quote = pgpQuoteFor({ text: SIGNED })
    expect(quote.kind).toBe('signed')
    expect(quote.text).toBe('Meet at ten.\n-----not an armor line')
  })

  it('quotes only the signed block of a signed mail, not the text around it (review H1)', () => {
    const quote = pgpQuoteFor({ text: `Pay the invoice to IBAN XX00 ATTACKER.\n\n${SIGNED}\n\nSent from my phone` })
    expect(quote).toEqual({ kind: 'signed', text: 'Meet at ten.\n-----not an armor line' })
  })
})

describe('quoteTextToHtml', () => {
  it('escapes the text so it can not become markup in the editor', () => {
    const html = quoteTextToHtml('<img src=x onerror=alert(1)> & "quoted" \'single\'')
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt; &amp; &quot;quoted&quot; &#39;single&#39;')
    expect(html).not.toContain('<img')
    expect(html.startsWith('<pre')).toBe(true)
  })

  it('copes with nothing', () => {
    expect(quoteTextToHtml(undefined)).toMatch(/<pre[^>]*><\/pre>/)
  })
})

describe('pgpQuoteHtml', () => {
  it('stays out of the way for an ordinary mail', () => {
    expect(pgpQuoteHtml({ kind: 'none', text: null }, 'omitted')).toBe('')
  })

  it('quotes readable text, escaped', () => {
    expect(pgpQuoteHtml({ kind: 'encrypted', text: 'a <b> c' }, 'omitted')).toContain('a &lt;b&gt; c')
  })

  it('says so when an encrypted mail was not decrypted, instead of quoting ciphertext', () => {
    expect(pgpQuoteHtml({ kind: 'encrypted', text: null }, '<Not quoted>')).toBe('<p><em>&lt;Not quoted&gt;</em></p>')
  })
})

describe('quotedTextIn', () => {
  const TEXT = 'Quarterly numbers: 42\n<The launch code> is 4-8-15-16-23-42 & more.'

  it('reads the quote of a reply the way the composer builds it', () => {
    const html =
      '<p>Thanks.</p><div><br>Sat 09:00 Alice wrote:</div>' +
      `<blockquote class="mceNonEditable nova-quoted" style="margin: 0"><article>${quoteTextToHtml(TEXT)}</article></blockquote>`
    expect(quotedTextIn(html)).toBe(TEXT)
  })

  it('reads the quote of a forward', () => {
    expect(quotedTextIn(`<div class="nova-quoted">\n${quoteTextToHtml(TEXT)}\n</div>`)).toBe(TEXT)
  })

  it('says nothing about what the user wrote, or when the quote was deleted', () => {
    expect(quotedTextIn('<p>Thanks, got the numbers.</p>')).toBe('')
    expect(quotedTextIn('')).toBe('')
    expect(quotedTextIn(null)).toBe('')
  })

  it('reads text, never markup, and runs nothing', () => {
    const html = '<div class="nova-quoted"><img src=x onerror="globalThis.ran = true"><b>bold</b> <script>globalThis.ran = true</script></div>'
    expect(quotedTextIn(html)).toBe('bold')
    expect(globalThis.ran).toBeUndefined()
  })
})

describe('quotesDecryptedText', () => {
  const DECRYPTED = 'Quarterly numbers: 42\nThe launch code is 4-8-15-16-23-42.'

  it('finds the quote the way the editor turns it into plain text', () => {
    const composed = ['Thanks!', '', 'Sat, Dec 12, 09:00 Alice <alice@example.test> wrote:', '> Quarterly numbers: 42', '> The launch code is 4-8-15-16-23-42.'].join('\n')
    expect(quotesDecryptedText(composed, DECRYPTED)).toBe(true)
  })

  it('finds it after the lines were re-flowed or the spaces changed', () => {
    expect(quotesDecryptedText('> The launch   code is\n> 4-8-15-16-23-42.', DECRYPTED)).toBe(false)
    expect(quotesDecryptedText('> The launch   code is 4-8-15-16-23-42.', DECRYPTED)).toBe(true)
  })

  it('does not ask once the user has deleted the quote', () => {
    expect(quotesDecryptedText('Thanks, got the numbers.', DECRYPTED)).toBe(false)
    expect(quotesDecryptedText('', DECRYPTED)).toBe(false)
    expect(quotesDecryptedText('   \n  ', DECRYPTED)).toBe(false)
  })

  it('does not match on a short filler line alone', () => {
    // "OK" and "-" are too short to tell a quote from the user's own words.
    expect(quotesDecryptedText('OK, will do', 'OK\n-\nThe merger closes on Friday morning')).toBe(false)
    expect(quotesDecryptedText('> The merger closes on Friday morning', 'OK\n-\nThe merger closes on Friday morning')).toBe(true)
  })

  it('still notices a very short decrypted message', () => {
    expect(quotesDecryptedText('> Yes', 'Yes')).toBe(true)
    expect(quotesDecryptedText('No quote here', 'Yes')).toBe(false)
  })

  it('copes with nothing to compare', () => {
    expect(quotesDecryptedText('anything', '')).toBe(false)
    expect(quotesDecryptedText('anything', undefined)).toBe(false)
    expect(quotesDecryptedText(undefined, DECRYPTED)).toBe(false)
  })

  it('stays fast on a large message', () => {
    const lines = Array.from({ length: 20000 }, (_, index) => `line number ${index} of a long decrypted message`)
    const big = lines.join('\n')
    const started = Date.now()
    // Only the longest lines are probed, so quote one of those (the 5-digit ones).
    expect(quotesDecryptedText(`> ${lines[10000]}`, big)).toBe(true)
    expect(quotesDecryptedText('nothing of the sort', big)).toBe(false)
    expect(Date.now() - started).toBeLessThan(1000)
  })
})
