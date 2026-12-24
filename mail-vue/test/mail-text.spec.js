import { describe, expect, it } from 'vitest'
import { hasInlineImages, htmlToMailText } from '@/utils/mail-text.js'

describe('htmlToMailText', () => {
  it('returns an empty string for empty input', () => {
    expect(htmlToMailText('')).toBe('')
    expect(htmlToMailText(null)).toBe('')
    expect(htmlToMailText('   \n ')).toBe('')
    expect(htmlToMailText('<p></p><div> </div>')).toBe('')
  })

  it('separates paragraphs with a blank line and keeps <br> as a line break', () => {
    expect(htmlToMailText('<p>first</p><p>second<br>line two</p>')).toBe('first\n\nsecond\nline two')
  })

  it('treats <div> lines like single line breaks (the editor and replies use them)', () => {
    expect(htmlToMailText('<div>one</div><div>two</div><div><br></div><div>three</div>')).toBe('one\ntwo\n\nthree')
  })

  it('collapses source whitespace like a browser does', () => {
    expect(htmlToMailText('<p>  hello \n   world  </p>\n\n<p>\n  next</p>')).toBe('hello world\n\nnext')
  })

  it('keeps non-breaking spaces as spaces and decodes entities', () => {
    expect(htmlToMailText('<p>a&nbsp;&nbsp;&nbsp;b &amp; c &lt;d&gt; &euro;</p>')).toBe('a   b & c <d> €')
  })

  it('does not trim the spaces inside <pre>', () => {
    expect(htmlToMailText('<p>code:</p><pre>if (x) {\n    y();\n}</pre>')).toBe('code:\n\nif (x) {\n    y();\n}')
  })

  it('quotes a blockquote with "> " and nests quotes', () => {
    const html = '<div>Bob wrote:</div><blockquote><p>line one</p><p>line two</p><blockquote>deeper</blockquote></blockquote><p>my answer</p>'
    expect(htmlToMailText(html)).toBe('Bob wrote:\n\n> line one\n>\n> line two\n>\n> > deeper\n\nmy answer')
  })

  it('renders lists with markers and numbering', () => {
    expect(htmlToMailText('<p>todo</p><ul><li>a</li><li>b<ul><li>b1</li></ul></li></ul><ol><li>x</li><li>y</li></ol>')).toBe(
      'todo\n\n- a\n- b\n  - b1\n\n1. x\n2. y',
    )
  })

  it('shows a link target unless it is already visible', () => {
    expect(htmlToMailText('<a href="https://example.com/page">our page</a>')).toBe('our page (https://example.com/page)')
    expect(htmlToMailText('<a href="https://example.com/page">https://example.com/page</a>')).toBe('https://example.com/page')
    expect(htmlToMailText('<a href="https://example.com/">example.com</a>')).toBe('example.com')
    expect(htmlToMailText('<a href="mailto:a@example.com">write to me</a> <a href="javascript:alert(1)">x</a> <a href="#top">top</a>')).toBe('write to me x top')
  })

  it('drops scripts, styles and images but keeps an image\'s alt text', () => {
    expect(htmlToMailText('<style>p{color:red}</style><script>alert(1)</script><p>text<img src="x.png"><img src="y.png" alt="logo"></p>')).toBe('text[logo]')
  })

  it('renders a horizontal rule and a simple table', () => {
    expect(htmlToMailText('<p>a</p><hr><p>b</p>')).toBe('a\n\n---\n\nb')
    expect(htmlToMailText('<table><tr><td>a</td><td>b</td></tr><tr><td>c</td><td>d</td></tr></table>')).toBe('a  b\nc  d')
  })

  it('produces what a reply composed in the editor looks like in text', () => {
    const html = `
      <div></div>
      <p>Thanks, that works.</p>
      <div><br>On Mon, 3 Mar 2026, Alice &lt;alice@example.com&gt; wrote:</div>
      <blockquote class="nova-quoted"><article><pre style="margin:0">Shall we meet at 10?
Bring the draft.</pre></article></blockquote>`
    expect(htmlToMailText(html)).toBe(
      'Thanks, that works.\n\nOn Mon, 3 Mar 2026, Alice <alice@example.com> wrote:\n\n> Shall we meet at 10?\n> Bring the draft.',
    )
  })
})

// Review L4. The clean-up patterns started over at every character of a long run
// of spaces or tabs, so the time grew with the square of the run: 100,000 tabs took
// seconds. The limit is far above what one pass needs and far below what they took.
const LIMIT_MS = 500

function timed(fn) {
  const start = performance.now()
  const result = fn()
  return { result, took: performance.now() - start }
}

describe('htmlToMailText with long runs of whitespace (review L4)', () => {
  it('flattens 100,000 tabs quickly and keeps them', () => {
    const text = `a${'\t'.repeat(100_000)}x`
    const { result, took } = timed(() => htmlToMailText(`<pre>${text}</pre>`))

    expect(result).toBe(text)
    expect(took).toBeLessThan(LIMIT_MS)
  }, 120_000)

  it('flattens a run of 100,000 plain spaces quickly (a link target can carry one)', () => {
    const target = `https://example.com/${' '.repeat(100_000)}x`
    const { result, took } = timed(() => htmlToMailText(`<a href="${target}">go</a>`))

    expect(result).toBe(`go (${target})`)
    expect(took).toBeLessThan(LIMIT_MS)
  }, 120_000)

  it('still drops the spaces and tabs in front of a line break or a paragraph', () => {
    expect(htmlToMailText('<pre>a\t\t\nb\t\tc\t</pre>')).toBe('a\nb\t\tc')
    expect(htmlToMailText('<p>one <br>two </p><p>three</p>')).toBe('one\ntwo\n\nthree')
    // Each table cell adds two plain spaces: those between the cells stay, the pair after the last one goes.
    expect(htmlToMailText('<table><tr><td>a</td><td></td><td>x</td></tr></table>')).toBe('a    x')
  })

  it('keeps a non-breaking space where a line ends: it is content, not a blank', () => {
    expect(htmlToMailText('<p>a&nbsp;<br>b&nbsp;</p>')).toBe('a \nb ')
    expect(htmlToMailText('<pre>a  \nb</pre>')).toBe('a  \nb')
  })
})

describe('hasInlineImages', () => {
  it('notices a picture the user put into the message', () => {
    expect(hasInlineImages('<p>see<img src="data:image/png;base64,AAAA"></p>')).toBe(true)
    expect(hasInlineImages('<div><IMG SRC="cid:abc"></div>')).toBe(true)
  })

  it('ignores a message without pictures', () => {
    expect(hasInlineImages('')).toBe(false)
    expect(hasInlineImages(null)).toBe(false)
    expect(hasInlineImages('<p>an <b>image</b> of text, no tag</p>')).toBe(false)
  })

  it('ignores pictures that only belong to a quoted mail', () => {
    expect(hasInlineImages('<p>ok</p><blockquote class="nova-quoted"><article><img src="https://x/y.png"></article></blockquote>')).toBe(false)
    expect(hasInlineImages('<div class="nova-quoted"><p><img src="cid:logo"></p></div>')).toBe(false)
    // …but a picture next to the quote still counts.
    expect(hasInlineImages('<img src="cid:mine"><blockquote><img src="cid:theirs"></blockquote>')).toBe(true)
  })
})
