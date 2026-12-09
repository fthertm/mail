// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { findPgpMimeAttachment, parsePgpMime } from '@/utils/pgp-mime.js'

const crlf = (lines) => new TextEncoder().encode(lines.join('\r\n'))

describe('findPgpMimeAttachment', () => {
  it('finds the encrypted.asc part, whatever its case', () => {
    const wanted = { filename: 'Encrypted.ASC', attId: 2 }
    expect(findPgpMimeAttachment([{ filename: 'report.pdf' }, wanted])).toBe(wanted)
  })

  it('does not mistake other attachments or an empty list for one', () => {
    expect(findPgpMimeAttachment([{ filename: 'encrypted.asc.txt' }, { filename: 'my-encrypted.asc' }, {}])).toBeNull()
    expect(findPgpMimeAttachment([])).toBeNull()
    expect(findPgpMimeAttachment(undefined)).toBeNull()
  })
})

describe('parsePgpMime', () => {
  it('reads a plain text entity', async () => {
    const entity = await parsePgpMime(
      crlf(['Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: 8bit', '', 'Merhaba dünya', 'ikinci satır']),
    )
    expect(entity.text).toContain('Merhaba dünya')
    expect(entity.text).toContain('ikinci satır')
    expect(entity.html).toBe('')
    expect(entity.attachments).toEqual([])
  })

  it('reads alternative parts and attachments of a multipart entity', async () => {
    const entity = await parsePgpMime(
      crlf([
        'Content-Type: multipart/mixed; boundary="outer"',
        '',
        '--outer',
        'Content-Type: multipart/alternative; boundary="inner"',
        '',
        '--inner',
        'Content-Type: text/plain; charset=utf-8',
        '',
        'plain body',
        '--inner',
        'Content-Type: text/html; charset=utf-8',
        '',
        '<p>html body</p>',
        '--inner--',
        '--outer',
        'Content-Type: application/pdf; name="report.pdf"',
        'Content-Disposition: attachment; filename="report.pdf"',
        'Content-Transfer-Encoding: base64',
        '',
        'SGVsbG8h',
        '--outer--',
        '',
      ]),
    )
    expect(entity.text).toContain('plain body')
    expect(entity.html).toContain('<p>html body</p>')
    expect(entity.attachments).toHaveLength(1)
    expect(entity.attachments[0]).toMatchObject({ filename: 'report.pdf', mimeType: 'application/pdf' })
    expect(new TextDecoder().decode(entity.attachments[0].content)).toBe('Hello!')
  })
})
