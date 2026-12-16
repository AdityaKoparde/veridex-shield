export const PRIVACY_ROUTE_PATH = '/privacy';

export function isPrivacyPath(pathname: string): boolean {
  const normalized = (pathname || '/').replace(/\/+$/, '') || '/';
  return normalized.toLowerCase() === PRIVACY_ROUTE_PATH;
}

export const PRIVACY_CONTACT_EMAIL = 'preetamsk17@gmail.com';

export function buildDataDeletionMailto(userEmail?: string | null): string {
  const subject = encodeURIComponent('Veridex Shield Data Deletion Request');
  const accountLine = userEmail
    ? `Account Email: ${userEmail}\n`
    : 'Account Email: (please enter your signed-in Google email or review name)\n';
  const body = encodeURIComponent(
    `Hello Veridex Shield Team,\n\nI would like to request deletion of my Veridex Shield data.\n${accountLine}Data to remove (Account & Synced Scan History / Community Review): \n\nThank you.`
  );
  return `mailto:${PRIVACY_CONTACT_EMAIL}?subject=${subject}&body=${body}`;
}

export interface PiiScrubResult {
  scrubbedText: string;
  maskedCount: number;
  types: string[];
}

/**
 * Pure, deterministic client-side PII scrubber.
 * Runs locally in browser memory BEFORE any payload is dispatched to /api/scan.
 * Masks:
 *  - 10-char Indian PAN ([A-Z]{5}[0-9]{4}[A-Z]) -> [PAN-REDACTED]
 *  - 4-to-6 digit OTP codes preceded/followed by OTP/verification keywords -> [OTP-REDACTED]
 *  - 12-digit Aadhaar numbers (with or without spaces/hyphens) -> [AADHAAR-REDACTED]
 *  - 11-to-16 digit bank account / payment card numbers -> [ACCOUNT-REDACTED]
 */
export function scrubSensitivePII(text: string): PiiScrubResult {
  if (!text) {
    return { scrubbedText: text || '', maskedCount: 0, types: [] };
  }

  let output = text;
  let maskedCount = 0;
  const detectedTypes = new Set<string>();

  const recordMask = (typeLabel: string, replacement: string): string => {
    maskedCount += 1;
    detectedTypes.add(typeLabel);
    return replacement;
  };

  // 1. 10-character Indian PAN numbers ([A-Z]{5}[0-9]{4}[A-Z])
  output = output.replace(/(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])/g, () =>
    recordMask('PAN', '[PAN-REDACTED]')
  );

  // 2. 4-to-6 digit OTP codes preceded by OTP / verification keywords (preserves keyword for threat scoring)
  output = output.replace(
    /(\b(?:otp|one[- ]?time[- ]?pass(?:word|code)?|verification\s+code|verify\s+code|security\s+code|login\s+code|auth(?:entication)?\s+code|passcode)\b(?:\s*(?:is|code|no\.?|number|#|:|=|-))*\s*)(\d{4,6})(?![\dA-Za-z])/gi,
    (_match, prefix: string) => `${prefix}${recordMask('OTP', '[OTP-REDACTED]')}`
  );

  // 2b. 4-to-6 digit OTP codes followed by OTP / verification keywords
  output = output.replace(
    /(?<![\dA-Za-z])(\d{4,6})(\s+(?:is\s+(?:your\s+|the\s+)?)?(?:otp|one[- ]?time[- ]?pass(?:word|code)?|verification\s+code|verify\s+code|security\s+code|login\s+code|auth(?:entication)?\s+code|passcode)\b)/gi,
    (_match, _digits: string, suffix: string) => `${recordMask('OTP', '[OTP-REDACTED]')}${suffix}`
  );

  // 3. 16-digit grouped payment card numbers (4-4-4-4) before 12-digit Aadhaar grouping
  output = output.replace(
    /(?<![\dA-Za-z-])\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4}(?![\dA-Za-z-])/g,
    () => recordMask('Account/Card', '[ACCOUNT-REDACTED]')
  );

  // 4. Explicitly labeled 11-to-16 digit bank account / card numbers (handles 12-digit bank accounts explicitly)
  output = output.replace(
    /(\b(?:a\/c|acct|account|bank\s+account|card|debit\s+card|credit\s+card)\b(?:\s*(?:no\.?|number|#|:|=|-))*\s*)(\d{11,16})(?![\dA-Za-z])/gi,
    (_match, prefix: string) => `${prefix}${recordMask('Account/Card', '[ACCOUNT-REDACTED]')}`
  );

  // 5. 12-digit Aadhaar numbers (grouped 4-4-4 with spaces/hyphens OR standalone 12 digits)
  output = output.replace(
    /(?<![\dA-Za-z-])(?:\d{4}[\s-]\d{4}[\s-]\d{4}|\d{12})(?![\dA-Za-z-])/g,
    () => recordMask('Aadhaar', '[AADHAAR-REDACTED]')
  );

  // 6. Remaining ungrouped 11-digit or 13-to-16 digit bank account / card numbers
  output = output.replace(
    /(?<![\dA-Za-z-])(?:\d{11}|\d{13,16})(?![\dA-Za-z-])/g,
    () => recordMask('Account/Card', '[ACCOUNT-REDACTED]')
  );

  return {
    scrubbedText: output,
    maskedCount,
    types: Array.from(detectedTypes),
  };
}
