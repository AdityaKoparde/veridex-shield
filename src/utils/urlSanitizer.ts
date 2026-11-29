/**
 * Validates and sanitizes URLs rendered in <a href> or <img src> attributes
 * to prevent javascript:, vbscript:, or data:text/html XSS vectors.
 */
export function sanitizeSafeHref(
  rawUrl: string | undefined | null,
  options: { allowContactSchemes?: boolean; allowBlob?: boolean } = {
    allowContactSchemes: true,
    allowBlob: false,
  }
): string {
  if (!rawUrl || typeof rawUrl !== 'string') return '#';
  const cleaned = rawUrl.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (!cleaned) return '#';

  const lower = cleaned.toLowerCase();
  if (lower.startsWith('blob:')) {
    return options.allowBlob ? cleaned : '#';
  }
  if (lower.startsWith('data:image/png;base64,') || lower.startsWith('data:image/jpeg;base64,')) {
    return options.allowBlob ? cleaned : '#';
  }

  try {
    const parsed = new URL(cleaned, 'https://veridex.local');
    const protocol = parsed.protocol.toLowerCase();
    if (protocol === 'https:' || protocol === 'http:') {
      return cleaned;
    }
    if (
      options.allowContactSchemes &&
      (protocol === 'tel:' || protocol === 'sms:' || protocol === 'mailto:')
    ) {
      return cleaned;
    }
    return '#';
  } catch {
    return '#';
  }
}

export function sanitizePlainInput(value: string, maxLength = 300): string {
  return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, maxLength);
}
