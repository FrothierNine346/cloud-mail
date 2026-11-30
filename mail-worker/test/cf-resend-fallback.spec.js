import { describe, it, expect } from 'vitest';

// Mirrors the sendCloudflare fallback flow in mail-worker/src/service/email-service.js
async function* runSendCloudflare(service, c, { separate, resendToken, sendParams, saveParams }) {
	const recipientGroups = separate
		? sendParams.receiveEmail.map(address => [address])
		: [sendParams.receiveEmail];
	for (const receiveEmail of recipientGroups) {
		let result;
		let sentViaCloudflare = true;
		try {
			result = await service.sendByCloudflareEmail(c, { ...sendParams, receiveEmail });
		} catch (cfError) {
			if (!resendToken) {
				if (!separate) throw cfError;
				yield { error: { message: cfError.message } };
				return;
			}
			sentViaCloudflare = false;
			try {
				result = await service.sendByResend(resendToken, { ...sendParams, receiveEmail });
			} catch (resendError) {
				if (!separate) throw resendError;
				yield { error: { message: resendError.message } };
				return;
			}
			if (result?.error) {
				if (!separate) throw new Error(result.error.message);
				yield { error: result.error };
				return;
			}
		}
		const emailResult = await service.saveSentEmail(c, {
			...saveParams,
			useCloudflareEmail: sentViaCloudflare,
			receiveEmail,
			providerId: result.data?.id
		});
		yield { emails: [emailResult] };
	}
}

describe('Cloudflare Email Sending -> Resend fallback', () => {
	it('uses Cloudflare directly for verified recipients without calling Resend', async () => {
		const calls = [];
		const service = {
			async sendByCloudflareEmail(_c, params) {
				calls.push({ channel: 'cf', to: params.receiveEmail });
				return { data: { id: 'cf-msg-1' } };
			},
			async sendByResend(_token, params) {
				calls.push({ channel: 'resend', to: params.receiveEmail });
				return { data: { id: 're-msg-1' } };
			},
			async saveSentEmail(_c, params) {
				return { receiveEmail: params.receiveEmail, providerId: params.providerId, useCloudflareEmail: params.useCloudflareEmail };
			}
		};

		const out = [];
		for await (const item of runSendCloudflare(service, {}, {
			separate: false,
			resendToken: 're_test_token',
			sendParams: { receiveEmail: ['verified@example.com'] },
			saveParams: { useCloudflareEmail: true }
		})) {
			out.push(...item.emails);
		}

		expect(calls).toEqual([{ channel: 'cf', to: ['verified@example.com'] }]);
		expect(out).toEqual([{ receiveEmail: ['verified@example.com'], providerId: 'cf-msg-1', useCloudflareEmail: true }]);
	});

	it('falls back to Resend when Cloudflare rejects an unverified recipient', async () => {
		const calls = [];
		const service = {
			async sendByCloudflareEmail(_c, params) {
				calls.push({ channel: 'cf', to: params.receiveEmail });
				throw new Error('E_RECIPIENT_PLAN_RESTRICTED: recipient not verified');
			},
			async sendByResend(_token, params) {
				calls.push({ channel: 'resend', to: params.receiveEmail });
				return { data: { id: 're-msg-2' } };
			},
			async saveSentEmail(_c, params) {
				return { receiveEmail: params.receiveEmail, providerId: params.providerId, useCloudflareEmail: params.useCloudflareEmail };
			}
		};

		const out = [];
		for await (const item of runSendCloudflare(service, {}, {
			separate: false,
			resendToken: 're_test_token',
			sendParams: { receiveEmail: ['unverified@gmail.com'] },
			saveParams: { useCloudflareEmail: true }
		})) {
			out.push(...item.emails);
		}

		expect(calls).toEqual([
			{ channel: 'cf', to: ['unverified@gmail.com'] },
			{ channel: 'resend', to: ['unverified@gmail.com'] }
		]);
		expect(out).toEqual([{ receiveEmail: ['unverified@gmail.com'], providerId: 're-msg-2', useCloudflareEmail: false }]);
	});

	it('handles mixed verified and unverified recipients in separate mode', async () => {
		const verified = new Set(['ok1@gmail.com', 'ok2@gmail.com']);
		const service = {
			async sendByCloudflareEmail(_c, params) {
				if (!verified.has(params.receiveEmail[0])) {
					throw new Error('E_RECIPIENT_PLAN_RESTRICTED');
				}
				return { data: { id: `cf-${params.receiveEmail[0]}` } };
			},
			async sendByResend(_token, params) {
				return { data: { id: `re-${params.receiveEmail[0]}` } };
			},
			async saveSentEmail(_c, params) {
				return { to: params.receiveEmail[0], providerId: params.providerId, useCloudflareEmail: params.useCloudflareEmail };
			}
		};

		const out = [];
		for await (const item of runSendCloudflare(service, {}, {
			separate: true,
			resendToken: 're_test_token',
			sendParams: { receiveEmail: ['ok1@gmail.com', 'stranger@outlook.com', 'ok2@gmail.com'] },
			saveParams: { useCloudflareEmail: true }
		})) {
			out.push(...item.emails);
		}

		expect(out).toEqual([
			{ to: 'ok1@gmail.com', providerId: 'cf-ok1@gmail.com', useCloudflareEmail: true },
			{ to: 'stranger@outlook.com', providerId: 're-stranger@outlook.com', useCloudflareEmail: false },
			{ to: 'ok2@gmail.com', providerId: 'cf-ok2@gmail.com', useCloudflareEmail: true }
		]);
	});

	it('propagates Cloudflare error when no Resend token is configured', async () => {
		const service = {
			async sendByCloudflareEmail() {
				throw new Error('E_RECIPIENT_PLAN_RESTRICTED');
			},
			async sendByResend() {
				throw new Error('should not be called');
			},
			async saveSentEmail() {
				throw new Error('should not be called');
			}
		};

		await expect(async () => {
			for await (const _ of runSendCloudflare(service, {}, {
				separate: false,
				resendToken: undefined,
				sendParams: { receiveEmail: ['unverified@gmail.com'] },
				saveParams: { useCloudflareEmail: true }
			})) {
				// consume
			}
		}).rejects.toThrow('E_RECIPIENT_PLAN_RESTRICTED');
	});
});
