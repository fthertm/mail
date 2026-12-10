import { describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ resendSend: vi.fn() }));

vi.mock('resend', () => ({
	Resend: class {
		constructor() { this.emails = { send: mocks.resendSend }; }
	},
}));

import emailService from '../src/service/email-service';

describe('outbound Cc/Bcc provider payloads', () => {
	it('keeps To-only Resend payloads unchanged', async () => {
		mocks.resendSend.mockResolvedValue({ data: { id: 'to-only' } });
		await emailService.sendByResend('token', {
			name: 'Mail', accountEmail: 'sender@example.com', receiveEmail: ['to@example.net'],
			subject: 'To only', text: 'body', html: '<p>body</p>', attachments: [],
			idempotencyKey: 'operation-123',
		});
		const payload = mocks.resendSend.mock.calls.at(-1)[0];
		expect(payload.to).toEqual(['to@example.net']);
		expect(payload).not.toHaveProperty('cc');
		expect(payload).not.toHaveProperty('bcc');
		expect(mocks.resendSend.mock.calls.at(-1)[1]).toEqual({ idempotencyKey: 'operation-123' });
	});

	it('leaves out an empty HTML or text part instead of sending an empty string', async () => {
		mocks.resendSend.mockResolvedValue({ data: { id: 'plain-text-only' } });
		const base = {
			name: 'Mail', accountEmail: 'sender@example.com', receiveEmail: ['to@example.net'],
			subject: 'Armored', attachments: [],
		};

		// Encrypted / signed PGP mail: plain text, no HTML.
		await emailService.sendByResend('token', { ...base, text: '-----BEGIN PGP MESSAGE-----', html: '' });
		let payload = mocks.resendSend.mock.calls.at(-1)[0];
		expect(payload.text).toBe('-----BEGIN PGP MESSAGE-----');
		expect(payload).not.toHaveProperty('html');

		await emailService.sendByResend('token', { ...base, text: '', html: '<p>only html</p>' });
		payload = mocks.resendSend.mock.calls.at(-1)[0];
		expect(payload.html).toBe('<p>only html</p>');
		expect(payload).not.toHaveProperty('text');

		// Ordinary mail keeps both parts.
		await emailService.sendByResend('token', { ...base, text: 'body', html: '<p>body</p>' });
		expect(mocks.resendSend.mock.calls.at(-1)[0]).toMatchObject({ text: 'body', html: '<p>body</p>' });
	});

	it('adds Cc and Bcc only when supplied', async () => {
		mocks.resendSend.mockResolvedValue({ data: { id: 'cc-bcc' } });
		await emailService.sendByResend('token', {
			name: 'Mail', accountEmail: 'sender@example.com', receiveEmail: ['to@example.net'],
			cc: ['cc@example.net'], bcc: ['bcc@example.net'],
			subject: 'Recipients', text: 'body', html: '<p>body</p>', attachments: [],
		});
		expect(mocks.resendSend.mock.calls.at(-1)[0]).toMatchObject({
			to: ['to@example.net'], cc: ['cc@example.net'], bcc: ['bcc@example.net'],
		});
	});
});
