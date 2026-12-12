import { describe, expect, it } from 'vitest'
import { mailBodyText, pgpQuoteFor, pgpQuoteHtml, quoteTextToHtml } from '@/utils/pgp-reply.js'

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

  it('keeps the text around the block and works for a PGP/MIME mail with no inline block', () => {
    expect(pgpQuoteFor({ text: `Hi,\n${MESSAGE}\nBye` }, { text: 'inside' })).toEqual({
      kind: 'encrypted',
      text: 'Hi,\n\ninside\n\nBye',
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
