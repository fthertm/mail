/**
 * HTML → plain text for a mail that has to travel as `text/plain`.
 *
 * Encrypted and signed mail (see `utils/pgp-compose.js`) carries no HTML part:
 * the ciphertext or the clear-signed block is the whole body. The composer's
 * editor produces HTML, so it is flattened here the way a mail client would:
 * paragraphs are separated by a blank line, `<br>` by a line break, a quoted
 * reply keeps its `> ` prefix, lists get markers and a link whose address is not
 * already visible gets it in parentheses.
 *
 * Needs a DOM parser (`DOMParser`), which every browser — and jsdom — provides.
 */

// Paragraph / line break markers. They are control characters that can not occur
// in parsed text, resolved into real newlines by `finalize`.
const PARA = '\u0001'
const NBSP = ' '

const SKIP = new Set(['script', 'style', 'head', 'title', 'template', 'noscript'])
const PARAGRAPH = new Set(['p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'table', 'figure', 'section', 'article'])
const LINE = new Set(['div', 'tr', 'dl', 'dt', 'dd', 'header', 'footer', 'main', 'nav', 'aside', 'address', 'figcaption', 'form', 'fieldset', 'details'])

// Plain HTML whitespace. `\s` would also match a non-breaking space, which is
// content here (it is how the editor keeps runs of spaces).
const HTML_SPACE = /[ \t\r\n\f]+/g

// Drops the spaces and tabs in front of a paragraph marker or a line break, and
// nothing else: `trimEnd` would take non-breaking spaces too, which are content
// here. It is one pass on purpose. A pattern such as /[ \t]+\n/ starts over at
// every character of a long run of tabs that no line break follows, so the time
// grows with the square of the run (100,000 tabs took seconds).
function trimBeforeBreaks(text) {
  let out = ''
  let copied = 0 // text.slice(0, copied) is in `out` already, or was dropped
  let blanks = -1 // where the run of spaces and tabs that ends here began, or -1
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i]
    if (char === ' ' || char === '\t') {
      if (blanks < 0) blanks = i
      continue
    }
    if (blanks >= 0 && (char === '\n' || char === PARA)) {
      out += text.slice(copied, blanks)
      copied = i
    }
    blanks = -1
  }
  return out + text.slice(copied)
}

function finalize(raw) {
  return trimBeforeBreaks(raw)
    .replace(/\u0001[ \t\n\u0001]*/g, '\n\n')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/^\n+|\n+$/g, '')
}

function quote(text) {
  return text
    .split('\n')
    .map((line) => (line ? `> ${line}` : '>'))
    .join('\n')
}

function isUsefulHref(href) {
  return /^(https?:|ftp:)/i.test(href)
}

function sameAddress(text, href) {
  const strip = (value) => value.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '').toLowerCase()
  const label = strip(text)
  const target = strip(href)
  // The label shows the address (or most of it), so repeating it adds nothing.
  return label.includes(target) || (label.length > 3 && target.includes(label))
}

function walk(root, depth = 0) {
  let out = ''
  const atLineStart = () => out === '' || out.endsWith('\n') || out.endsWith(PARA)

  const visit = (node, pre) => {
    for (const child of node.childNodes) {
      if (child.nodeType === 3) {
        const value = child.nodeValue || ''
        if (pre) {
          // Spaces in <pre> are significant; non-breaking ones survive the
          // clean-up below and become ordinary spaces at the very end.
          out += value.replace(/ /g, NBSP)
          continue
        }
        let text = value.replace(HTML_SPACE, ' ')
        if (atLineStart()) text = text.replace(/^ /, '')
        out += text
        continue
      }
      if (child.nodeType !== 1) continue

      const tag = String(child.tagName).toLowerCase()
      if (SKIP.has(tag)) continue

      if (tag === 'br') {
        out += '\n'
      } else if (tag === 'hr') {
        out += `${PARA}---${PARA}`
      } else if (tag === 'img') {
        const alt = String(child.getAttribute('alt') || '').trim()
        if (alt) out += `[${alt}]`
      } else if (tag === 'a') {
        const start = out.length
        visit(child, pre)
        const href = String(child.getAttribute('href') || '').trim()
        const label = out.slice(start)
        if (isUsefulHref(href) && !sameAddress(label, href)) out += ` (${href})`
      } else if (tag === 'blockquote') {
        const inner = finalize(walk(child, depth))
        if (inner) out += `${PARA}${quote(inner)}${PARA}`
      } else if (tag === 'pre') {
        out += PARA
        visit(child, true)
        out += PARA
      } else if (tag === 'ul' || tag === 'ol') {
        out += depth ? '\n' : PARA
        let number = 0
        for (const item of child.children) {
          if (String(item.tagName).toLowerCase() !== 'li') continue
          number += 1
          if (!atLineStart()) out += '\n'
          out += NBSP.repeat(depth * 2) + (tag === 'ol' ? `${number}. ` : '- ')
          const inner = walk(item, depth + 1)
          out += inner.replace(/^\n+/, '')
          if (!out.endsWith('\n')) out += '\n'
        }
        out += depth ? '' : PARA
      } else if (PARAGRAPH.has(tag)) {
        out += PARA
        visit(child, pre)
        out += PARA
      } else if (tag === 'td' || tag === 'th') {
        visit(child, pre)
        out += '  '
      } else if (LINE.has(tag)) {
        if (!atLineStart()) out += '\n'
        visit(child, pre)
        if (!out.endsWith('\n')) out += '\n'
      } else {
        visit(child, pre) // inline element
      }
    }
  }

  visit(root, false)
  return out
}

/**
 * @param {string} html
 * @returns {string} the mail text, without a trailing newline
 */
export function htmlToMailText(html) {
  const source = String(html ?? '')
  if (!source.trim()) return ''
  const document = new DOMParser().parseFromString(`<!doctype html><html><body>${source}</body></html>`, 'text/html')
  return finalize(walk(document.body)).replaceAll(NBSP, ' ')
}

/**
 * Does the message carry pictures of its own, outside any quoted mail? A PGP
 * message has no HTML part, so those would be lost; the composer asks first.
 * (Pictures inside a quoted reply or forward are only references to the
 * original and are not worth a warning.)
 *
 * @param {string} html
 */
export function hasInlineImages(html) {
  const source = String(html ?? '')
  if (!/<img\b/i.test(source)) return false
  const document = new DOMParser().parseFromString(`<!doctype html><html><body>${source}</body></html>`, 'text/html')
  return Array.from(document.body.querySelectorAll('img')).some((image) => !image.closest('blockquote, .nova-quoted'))
}
