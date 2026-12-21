import { describe, it, expect } from 'vitest';
import PostalMime from 'postal-mime';
import emailUtils from '../src/utils/email-utils.js';
import { MAIL_BODY, bodyViewFor, resolveMailBody } from '../src/lib/mail-body.js';
import { parseBimiSelectorHeader } from '../src/lib/bimi.js';

// The inbound handler (src/email/email.js) decodes the raw message to a string and
// hands it to PostalMime.parse. These tests call the parser the same way, so an
// update of the dependency that changes what the Worker stores shows up here.

/** A raw message: `headers` first, then the fixed ones, then `body`. */
function raw(headers, body = 'body') {
	return [...headers, 'To: alice@example.com', 'Subject: test', 'Message-ID: <1@example.com>', '', body, ''].join('\r\n');
}

/** The sender address the handler stores for a message with these header lines. */
async function storedSender(...headers) {
	const email = await PostalMime.parse(raw(headers));
	return emailUtils.normalizeEmail(email.from?.address);
}

describe('the sender the Worker records (review M2)', () => {
	// postal-mime before 4.2.1 cut the domain of an address at whitespace before a
	// dot. A sender who owns `attacker.test` could then pass SPF, DKIM and DMARC for
	// it while the Worker recorded `ceo@bank.example`, an address the reader holds a
	// key for.
	it('keeps the whole domain when whitespace or a fold comes before a dot', async () => {
		const spoofs = [
			'From: ceo@bank.example .attacker.test',
			'From: <ceo@bank.example .attacker.test>',
			'From: ceo@bank.example\r\n .attacker.test',
			'From: ceo@bank.example (x).attacker.test',
			'From: <ceo@bank.example (x).attacker.test>',
			'From: ceo@bank (x).example.attacker.test',
		];
		for (const header of spoofs) {
			const sender = await storedSender(header);
			expect(sender, JSON.stringify(header)).not.toBe('ceo@bank.example');
			expect(emailUtils.getDomain(sender), JSON.stringify(header)).not.toBe('bank.example');
		}
	});

	it('still reads an ordinary address, a display name and a real subdomain', async () => {
		expect(await storedSender('From: ceo@bank.example')).toBe('ceo@bank.example');
		expect(await storedSender('From: CEO <Ceo@Bank.Example>')).toBe('ceo@bank.example');
		expect(await storedSender('From: ceo@bank.example.attacker.test')).toBe('ceo@bank.example.attacker.test');
		expect(await storedSender('From: "Bank, The" <ceo@bank.example>')).toBe('ceo@bank.example');
	});

	it('does not take an address out of the display name', async () => {
		const email = await PostalMime.parse(raw(['From: "ceo@bank.example" <attacker@attacker.test>']));
		expect(emailUtils.normalizeEmail(email.from.address)).toBe('attacker@attacker.test');
	});

	// postal-mime 3.0 changed which of two From (or Subject) headers it reports:
	// 2.x took the last, 3.x and later take the first. A message with two From
	// headers is malformed and receivers disagree about it, so this is pinned: if a
	// later release changes the choice again, someone should look at it.
	it('records the first of two From headers', async () => {
		expect(await storedSender('From: first@example.org', 'From: second@example.org')).toBe('first@example.org');
	});
});

describe('a deeply nested multipart message (review M2)', () => {
	// Before 4.2.1 every boundary line was compared with every open boundary, so
	// cost grew faster than size: 8 MB took about 4 seconds, which anyone who can
	// send mail to the Worker (or to a reader who opens a decrypted PGP/MIME mail)
	// gets for free.
	function nested(lines, depth = 250, length = 1000) {
		const boundary = (index) => 'x'.repeat(length) + String(index).padStart(3, '0');
		let mime = '';
		for (let index = 0; index < depth; index += 1) {
			mime += `Content-Type: multipart/mixed; boundary=${boundary(index)}\r\n\r\n--${boundary(index)}\r\n`;
		}
		return mime + 'Content-Type: text/plain\r\n\r\n' + `--${'x'.repeat(length)}zzz\r\n`.repeat(lines);
	}

	it('is parsed in well under a second', async () => {
		const mime = nested(8000);
		expect(mime.length).toBeGreaterThan(8_000_000);

		const started = performance.now();
		await PostalMime.parse(mime);
		const elapsed = performance.now() - started;

		expect(elapsed).toBeLessThan(1500);
	}, 60_000);
});

describe('what the handler reads from a parsed mail', () => {
	const alternative = [
		'From: Bob <bob@example.org>',
		'To: Alice <alice@example.com>, Carol <carol@example.com>',
		'Cc: Dan <dan@example.com>, Erin <erin@example.com>',
		'Subject: =?UTF-8?B?w5xtbGF1dGU=?=',
		'Message-ID: <abc@example.org>',
		'In-Reply-To: <prev@example.org>',
		'References: <first@example.org> <prev@example.org>',
		'BIMI-Selector: v=BIMI1; s=brand1',
		'MIME-Version: 1.0',
		'Content-Type: multipart/alternative; boundary="alt"',
		'',
		'--alt',
		'Content-Type: text/plain; charset=utf-8',
		'Content-Transfer-Encoding: quoted-printable',
		'',
		'Gr=C3=BC=C3=9Fe aus Bonn',
		'--alt',
		'Content-Type: text/html; charset=utf-8',
		'',
		'<p>Gr\u00fc\u00dfe aus <b>Bonn</b></p>',
		'--alt--',
		'',
	].join('\r\n');

	it('reads the envelope fields', async () => {
		const email = await PostalMime.parse(alternative);

		expect(email.from).toMatchObject({ name: 'Bob', address: 'bob@example.org' });
		expect(email.subject).toBe('\u00dcmlaute');
		expect(email.to.map((entry) => entry.address)).toEqual(['alice@example.com', 'carol@example.com']);
		expect(email.cc.map((entry) => entry.address)).toEqual(['dan@example.com', 'erin@example.com']);
		expect(email.messageId).toBe('<abc@example.org>');
		expect(email.inReplyTo).toBe('<prev@example.org>');
		expect(email.references).toBe('<first@example.org> <prev@example.org>');
	});

	it('keeps the header list the BIMI lookup reads', async () => {
		const email = await PostalMime.parse(alternative);

		const header = email.headers.find((entry) => String(entry.key).trim().toLowerCase() === 'bimi-selector');
		expect(parseBimiSelectorHeader(header.value)).toBe('brand1');
	});

	it('reads a BIMI-Selector header that is folded over two lines', async () => {
		// postal-mime 3.0 stopped collapsing the folding whitespace in header values.
		const email = await PostalMime.parse(raw(['From: bob@example.org', 'BIMI-Selector: v=BIMI1;\r\n s=brand1']));

		const header = email.headers.find((entry) => String(entry.key).trim().toLowerCase() === 'bimi-selector');
		expect(parseBimiSelectorHeader(header.value)).toBe('brand1');
	});

	it('gives the reader both bodies of a multipart/alternative, html first', async () => {
		const email = await PostalMime.parse(alternative);
		const body = resolveMailBody(email);

		expect(body.bodyType).toBe(MAIL_BODY.HTML);
		expect(body.html).toContain('<b>Bonn</b>');
		expect(body.html).toContain('Gr\u00fc\u00dfe');
		expect(body.text).toContain('Gr\u00fc\u00dfe aus Bonn');
		expect(bodyViewFor(email, body).text).toContain('aus Bonn');
	});

	it('reads a plain text mail', async () => {
		const email = await PostalMime.parse(raw(['From: bob@example.org', 'Content-Type: text/plain; charset=utf-8'], 'Hello there'));
		const body = resolveMailBody(email);

		expect(body.bodyType).toBe(MAIL_BODY.PLAIN);
		expect(body.text.trim()).toBe('Hello there');
	});

	it('hands a markdown body over as a part, which is the body and not a file', async () => {
		const message = [
			'From: bob@example.org',
			'To: alice@example.com',
			'Subject: notes',
			'Message-ID: <md@example.org>',
			'MIME-Version: 1.0',
			'Content-Type: text/markdown; charset=utf-8; name="body.md"',
			'Content-Disposition: inline; filename="body.md"',
			'',
			'# Heading',
			'',
			'Some *emphasis*.',
			'',
		].join('\r\n');
		const email = await PostalMime.parse(message);
		const body = resolveMailBody(email);

		expect(body.bodyType).toBe(MAIL_BODY.MARKDOWN);
		expect(body.markdown).toContain('# Heading');
		expect(body.markdownPart).toBe(email.attachments[0]);
	});

	it('reads an attachment and an inline image with their names, types and bytes', async () => {
		const message = [
			'From: bob@example.org',
			'To: alice@example.com',
			'Subject: files',
			'Message-ID: <files@example.org>',
			'MIME-Version: 1.0',
			'Content-Type: multipart/mixed; boundary="mix"',
			'',
			'--mix',
			'Content-Type: multipart/related; boundary="rel"',
			'',
			'--rel',
			'Content-Type: text/html; charset=utf-8',
			'',
			'<p>See <img src="cid:logo@example.org"></p>',
			'--rel',
			'Content-Type: image/png; name="logo.png"',
			'Content-Disposition: inline; filename="logo.png"',
			'Content-ID: <logo@example.org>',
			'Content-Transfer-Encoding: base64',
			'',
			'iVBORw0KGgo=',
			'--rel--',
			'--mix',
			'Content-Type: application/pdf; name="report.pdf"',
			'Content-Disposition: attachment; filename="report.pdf"',
			'Content-Transfer-Encoding: base64',
			'',
			'SGVsbG8h',
			'--mix--',
			'',
		].join('\r\n');
		const email = await PostalMime.parse(message);

		expect(email.html).toContain('cid:logo@example.org');
		expect(email.attachments).toHaveLength(2);
		const [image, pdf] = email.attachments;
		expect(image).toMatchObject({ filename: 'logo.png', mimeType: 'image/png', contentId: '<logo@example.org>' });
		expect(pdf).toMatchObject({ filename: 'report.pdf', mimeType: 'application/pdf' });
		expect(pdf.contentId ?? null).toBe(null);
		expect(pdf.content).toBeInstanceOf(ArrayBuffer);
		expect(new TextDecoder().decode(pdf.content)).toBe('Hello!');
		expect(pdf.content.byteLength).toBe(6);
	});
});
