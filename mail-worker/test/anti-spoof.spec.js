import { describe, it, expect } from 'vitest';
import { antiSpoofGate, cloudflareAuthResult, isReservedDomain } from '../src/email/anti-spoof.js';

function makeMessage({ from = 'sender@gmail.com', headers = {} } = {}) {
	const map = new Map();
	for (const [k, v] of Object.entries(headers)) {
		map.set(k.toLowerCase(), v);
	}
	return {
		from,
		headers: {
			get(name) {
				return map.get(name.toLowerCase()) ?? null;
			}
		}
	};
}

describe('antiSpoofGate', () => {
	it('allows legitimate Gmail/QQ email with dmarc=pass', () => {
		const msg = makeMessage({
			from: 'alice@gmail.com',
			headers: {
				'Authentication-Results': 'mx.cloudflare.net; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; dmarc=pass (p=none)'
			}
		});
		expect(antiSpoofGate(msg)).toBeNull();
	});

	it('rejects spoofed domain email when Cloudflare reports dmarc=fail', () => {
		const msg = makeMessage({
			from: 'postmaster@mydomain.com',
			headers: {
				'Authentication-Results': 'mx.cloudflare.net; spf=fail smtp.mailfrom=mydomain.com; dkim=none; dmarc=fail (p=reject)'
			}
		});
		expect(antiSpoofGate(msg)).toBe('550 5.7.1 Message rejected due to DMARC policy');
	});

	it('rejects reserved TLDs (.example, .test, .invalid, .localhost, .local) including trailing dot', () => {
		for (const addr of [
			'security@cloud-mail-notice.example',
			'a@b.test',
			'a@b.invalid',
			'a@b.localhost',
			'a@b.local',
			'security@cloud-mail-notice.example.'
		]) {
			const msg = makeMessage({ from: addr });
			expect(antiSpoofGate(msg)).toBe('550 5.1.8 Domain does not exist');
		}
	});

	it('rejects reserved TLD in From header even when envelope MAIL FROM is a normal domain', () => {
		const msg = makeMessage({
			from: 'bounce@attacker.org',
			headers: {
				From: '"Security Notice" <security@cloud-mail-notice.example>'
			}
		});
		expect(antiSpoofGate(msg)).toBe('550 5.1.8 Domain does not exist');
	});

	it('allows forwarded email with spf=fail when dkim aligns and dmarc=pass', () => {
		const msg = makeMessage({
			from: 'newsletter@trusted.org',
			headers: {
				'Authentication-Results': 'mx.cloudflare.net; spf=fail (mailfrom); spf=pass (helo); dkim=pass header.d=trusted.org; dmarc=pass'
			}
		});
		expect(antiSpoofGate(msg)).toBeNull();
	});

	it('rejects email with forged dmarc=pass header appended after Cloudflare dmarc=fail', () => {
		const msg = makeMessage({
			from: 'postmaster@mydomain.com',
			headers: {
				'Authentication-Results':
					'mx.cloudflare.net; spf=fail; dmarc=fail (p=reject), fake.mx.example.com; dmarc=pass, mx.cloudflare.net; dmarc=pass'
			}
		});
		expect(antiSpoofGate(msg)).toBe('550 5.7.1 Message rejected due to DMARC policy');
	});

	it('ignores spoofed header mentioning mx.cloudflare.net inside a comment', () => {
		const msg = makeMessage({
			from: 'postmaster@mydomain.com',
			headers: {
				'Authentication-Results':
					'attacker.evil; dmarc=pass (forged mx.cloudflare.net), mx.cloudflare.net; dmarc=fail (p=reject)'
			}
		});
		expect(antiSpoofGate(msg)).toBe('550 5.7.1 Message rejected due to DMARC policy');
	});

	it('falls back to ARC-Authentication-Results when Authentication-Results has no dmarc', () => {
		const msg = makeMessage({
			from: 'admin@mydomain.com',
			headers: {
				'ARC-Authentication-Results': 'i=1; mx.cloudflare.net; spf=fail; dmarc=fail (p=reject)'
			}
		});
		expect(antiSpoofGate(msg)).toBe('550 5.7.1 Message rejected due to DMARC policy');
	});

	it('allows small domains with no DMARC record (dmarc=none)', () => {
		const msg = makeMessage({
			from: 'hi@smallblog.org',
			headers: {
				'Authentication-Results': 'mx.cloudflare.net; spf=pass; dmarc=none'
			}
		});
		expect(antiSpoofGate(msg)).toBeNull();
	});

	it('parses cloudflareAuthResult and isReservedDomain helpers accurately', () => {
		expect(isReservedDomain('user@example.com')).toBe(false);
		expect(isReservedDomain('user@foo.example')).toBe(true);
		const res = cloudflareAuthResult(makeMessage({
			headers: { 'Authentication-Results': 'mx.cloudflare.net; dmarc=PASS' }
		}).headers);
		expect(res).toEqual({ dmarc: 'pass' });
	});
});
