const RESERVED_TLDS = ['.example', '.test', '.invalid', '.localhost', '.local'];

/**
 * Extract normalized domain from an email address or RFC 5322 mailbox header.
 * Strips angle brackets and any trailing FQDN dot.
 */
function extractDomain(rawAddress) {
	if (!rawAddress || typeof rawAddress !== 'string') return '';
	const bracketMatch = rawAddress.match(/<([^>]+)>/);
	const address = (bracketMatch ? bracketMatch[1] : rawAddress).trim().toLowerCase();
	const atIndex = address.lastIndexOf('@');
	if (atIndex === -1) return '';
	return address.slice(atIndex + 1).replace(/\.+$/, '');
}

/**
 * Check whether an address belongs to a reserved / non-routable TLD (RFC 2606 / local).
 */
export function isReservedDomain(rawAddress) {
	const domain = extractDomain(rawAddress);
	if (!domain) return false;
	return RESERVED_TLDS.some((tld) => domain.endsWith(tld));
}

/**
 * Parse Cloudflare's trusted authentication results from inbound headers.
 * Only trusts segments whose authserv-id is mx.cloudflare.net; ignores any
 * sender-supplied forged Authentication-Results headers.
 */
export function cloudflareAuthResult(headers) {
	if (!headers || typeof headers.get !== 'function') return null;

	const ar = headers.get('authentication-results');
	if (ar) {
		// Multiple Authentication-Results headers are joined with ", " by Headers.get().
		// Cloudflare prepends its own mx.cloudflare.net header first, so iterating in
		// order ensures Cloudflare's verdict takes precedence over any appended spoofed header.
		const instances = ar.split(/,\s*(?=[^\s;,()"]+\s*;)/);
		for (const instance of instances) {
			const text = instance.trim();
			if (!/^mx\.cloudflare\.net(?:\s+\d+)?\s*;/i.test(text)) continue;
			const dmarc = /(?:^|[;\s])dmarc=(pass|fail|none|neutral|bestguesspass|temperror|permerror)\b/i.exec(text);
			if (dmarc) return { dmarc: dmarc[1].toLowerCase() };
		}
	}

	const arc = headers.get('arc-authentication-results');
	if (arc) {
		const instances = arc.split(/,\s*(?=i=\d+\s*;)/i);
		for (const instance of instances) {
			const text = instance.trim();
			if (!/^i=\d+\s*;\s*mx\.cloudflare\.net\s*;/i.test(text)) continue;
			const dmarc = /(?:^|[;\s])dmarc=(pass|fail|none|neutral|bestguesspass|temperror|permerror)\b/i.exec(text);
			if (dmarc) return { dmarc: dmarc[1].toLowerCase() };
		}
	}

	return null;
}

/**
 * Inbound anti-spoofing gate executed at the very start of the Worker email() handler:
 * 1) Rejects reserved/non-existent TLDs (.example, .test, .invalid, .localhost, .local)
 *    on both envelope sender (message.from) and From header.
 * 2) Rejects emails where Cloudflare's mx.cloudflare.net verdict explicitly reports
 *    dmarc=fail. Does NOT reject on spf=fail alone (forwarded mail) or dmarc=none.
 *
 * Returns a rejection reason string, or null if the message should proceed.
 */
export function antiSpoofGate(message) {
	if (!message) return null;

	const envelopeFrom = message.from || '';
	const headerFrom = message.headers?.get?.('from') || '';

	if (isReservedDomain(envelopeFrom) || isReservedDomain(headerFrom)) {
		return '550 5.1.8 Domain does not exist';
	}

	const cfResult = cloudflareAuthResult(message.headers);
	if (cfResult && cfResult.dmarc === 'fail') {
		return '550 5.7.1 Message rejected due to DMARC policy';
	}

	return null;
}
