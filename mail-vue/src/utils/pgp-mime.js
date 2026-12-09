/**
 * Best-effort support for PGP/MIME (RFC 3156) mail.
 *
 * Mail that other clients encrypt arrives as `multipart/encrypted` with an
 * `application/octet-stream` part (usually named `encrypted.asc`) holding an
 * armored OpenPGP message. Decrypting it yields a complete MIME entity — headers,
 * body parts and attachments — which this module turns into text and HTML.
 *
 * Outgoing mail is always inline PGP (the Worker sends structured fields, not
 * raw MIME), so this is read-only. It is also why a PGP/MIME *signature* over the
 * message can not be checked: that needs the original MIME bytes, which the
 * Worker does not keep. A signature made inside the encryption is still
 * verified, because it travels in the OpenPGP stream.
 *
 * postal-mime is only loaded when such a mail is actually opened.
 */

/** Names the encrypted part of a PGP/MIME mail commonly carries. */
export const PGP_MIME_PART_NAME = /^encrypted\.asc$/i

/** The attachment of a received mail that holds the encrypted PGP/MIME payload. */
export function findPgpMimeAttachment(attachments) {
  return (attachments || []).find((attachment) => PGP_MIME_PART_NAME.test(String(attachment?.filename || ''))) || null
}

/**
 * Parse the decrypted bytes of a PGP/MIME mail.
 *
 * @param {Uint8Array} bytes
 * @returns {Promise<{
 *   text: string,
 *   html: string,
 *   attachments: Array<{ filename: string, mimeType: string, content: Uint8Array }>,
 * }>}
 */
export async function parsePgpMime(bytes) {
  const { default: PostalMime } = await import('postal-mime')
  const parsed = await PostalMime.parse(bytes)
  return {
    text: parsed.text || '',
    html: parsed.html || '',
    attachments: (parsed.attachments || []).map((attachment, index) => ({
      filename: attachment.filename || `attachment-${index + 1}`,
      mimeType: attachment.mimeType || 'application/octet-stream',
      content: new Uint8Array(attachment.content),
    })),
  }
}
