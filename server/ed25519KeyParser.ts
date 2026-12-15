import crypto from 'node:crypto';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

export interface ParsedEd25519KeyResult {
  privateKeyPem: string;
  publicKeyPem: string;
  privateKeyObj: crypto.KeyObject;
  publicKeyObj: crypto.KeyObject;
  sourceFormat:
    | 'pkcs8-pem'
    | 'pkcs8-der-base64'
    | 'base64-pem'
    | 'jwk'
    | 'openssh'
    | 'raw-seed'
    | 'derived-secret';
}

function stripMatchingQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith('`') && trimmed.endsWith('`')))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function isPlaceholderValue(value: string): boolean {
  const upper = value.trim().toUpperCase();
  return (
    !upper ||
    upper === 'NULL' ||
    upper === 'UNDEFINED' ||
    upper === 'NONE' ||
    upper.startsWith('MY_') ||
    upper.startsWith('YOUR_') ||
    upper.startsWith('CHANGE_ME') ||
    upper.startsWith('PLACEHOLDER')
  );
}

function buildResultFromKeyObject(
  privateKeyObj: crypto.KeyObject,
  sourceFormat: ParsedEd25519KeyResult['sourceFormat']
): ParsedEd25519KeyResult | null {
  if (privateKeyObj.asymmetricKeyType !== 'ed25519') {
    return null;
  }
  const publicKeyObj = crypto.createPublicKey(privateKeyObj);
  const privateKeyPem = privateKeyObj.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyPem = publicKeyObj.export({ type: 'spki', format: 'pem' }).toString();
  return {
    privateKeyPem,
    publicKeyPem,
    privateKeyObj,
    publicKeyObj,
    sourceFormat,
  };
}

function keyFromRawSeed(
  seedBytes: Buffer,
  sourceFormat: ParsedEd25519KeyResult['sourceFormat']
): ParsedEd25519KeyResult | null {
  if (seedBytes.length !== 32) return null;
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seedBytes]);
  const privateKeyObj = crypto.createPrivateKey({
    key: pkcs8Der,
    format: 'der',
    type: 'pkcs8',
  });
  return buildResultFromKeyObject(privateKeyObj, sourceFormat);
}

function reconstructPemLines(rawPem: string): string | null {
  const match = rawPem.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);
  if (!match) return null;
  const label = match[1].trim();
  const bodyB64 = match[2].replace(/\s+/g, '');
  if (!bodyB64 || !/^[A-Za-z0-9+/=_-]+$/.test(bodyB64)) return null;
  const normalizedB64 = bodyB64.replace(/-/g, '+').replace(/_/g, '/');
  const wrapped = normalizedB64.match(/.{1,64}/g)?.join('\n') ?? normalizedB64;
  return `-----BEGIN ${label}-----\n${wrapped}\n-----END ${label}-----\n`;
}

function readOpenSshString(buf: Buffer, offset: number): { value: Buffer; nextOffset: number } | null {
  if (offset + 4 > buf.length) return null;
  const len = buf.readUInt32BE(offset);
  const start = offset + 4;
  const end = start + len;
  if (end > buf.length) return null;
  return { value: buf.subarray(start, end), nextOffset: end };
}

function parseUnencryptedOpenSshEd25519(pem: string): ParsedEd25519KeyResult | null {
  const match = pem.match(/-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]*?)-----END OPENSSH PRIVATE KEY-----/);
  if (!match) return null;
  const b64 = match[1].replace(/\s+/g, '');
  if (!b64) return null;

  const buf = Buffer.from(b64, 'base64');
  const magic = Buffer.from('openssh-key-v1\0', 'ascii');
  if (buf.length < magic.length + 12 || !buf.subarray(0, magic.length).equals(magic)) {
    return null;
  }

  let offset = magic.length;
  const cipher = readOpenSshString(buf, offset);
  if (!cipher || cipher.value.toString('ascii') !== 'none') return null;
  offset = cipher.nextOffset;

  const kdf = readOpenSshString(buf, offset);
  if (!kdf) return null;
  offset = kdf.nextOffset;

  const kdfOpts = readOpenSshString(buf, offset);
  if (!kdfOpts) return null;
  offset = kdfOpts.nextOffset;

  if (offset + 4 > buf.length) return null;
  const keyCount = buf.readUInt32BE(offset);
  offset += 4;
  if (keyCount < 1) return null;

  for (let i = 0; i < keyCount; i++) {
    const pubBlob = readOpenSshString(buf, offset);
    if (!pubBlob) return null;
    offset = pubBlob.nextOffset;
  }

  const privSection = readOpenSshString(buf, offset);
  if (!privSection || privSection.value.length < 16) return null;
  const pbuf = privSection.value;

  const check1 = pbuf.readUInt32BE(0);
  const check2 = pbuf.readUInt32BE(4);
  if (check1 !== check2) return null;

  let pOffset = 8;
  const keyType = readOpenSshString(pbuf, pOffset);
  if (!keyType || keyType.value.toString('ascii') !== 'ssh-ed25519') return null;
  pOffset = keyType.nextOffset;

  const pubKey = readOpenSshString(pbuf, pOffset);
  if (!pubKey || pubKey.value.length !== 32) return null;
  pOffset = pubKey.nextOffset;

  const privKey = readOpenSshString(pbuf, pOffset);
  if (!privKey || (privKey.value.length !== 64 && privKey.value.length !== 32)) return null;

  const seed = privKey.value.subarray(0, 32);
  return keyFromRawSeed(seed, 'openssh');
}

function decodeBase64Flexible(raw: string): Buffer | null {
  const compact = raw.replace(/\s+/g, '');
  if (!compact || !/^[A-Za-z0-9+/=_-]+$/.test(compact)) return null;
  let std = compact.replace(/-/g, '+').replace(/_/g, '/');
  while (std.length % 4 !== 0) std += '=';
  const decoded = Buffer.from(std, 'base64');
  return decoded.length > 0 ? decoded : null;
}

/**
 * Parses `VERIDEX_SIGNING_PRIVATE_KEY` across all common secret formats:
 * - Standard PKCS#8 PEM (multi-line, quoted, CRLF, escaped `\n`, or single-line spaced PEM)
 * - Base64-encoded PEM
 * - Base64/Base64URL-encoded PKCS#8 DER
 * - OpenSSH unencrypted `ssh-ed25519` PEM
 * - JSON JWK (`kty: 'OKP'`, `crv: 'Ed25519'`)
 * - Raw 32-byte or 64-byte Ed25519 seed in hex, base64, or base64url
 * - Deterministic HKDF-SHA256 derivation when given a non-PEM/non-key secret passphrase
 */
export function parseEd25519PrivateKeyInput(rawInput: string | undefined | null): ParsedEd25519KeyResult | null {
  if (!rawInput) return null;
  let candidate = stripMatchingQuotes(rawInput);
  if (isPlaceholderValue(candidate)) return null;

  candidate = candidate.replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n').replace(/\r\n/g, '\n').trim();
  candidate = stripMatchingQuotes(candidate);
  if (isPlaceholderValue(candidate)) return null;

  // 1. JSON JWK
  if (candidate.startsWith('{')) {
    try {
      const parsed = JSON.parse(candidate) as crypto.JsonWebKey;
      const privateKeyObj = crypto.createPrivateKey({ key: parsed, format: 'jwk' });
      return buildResultFromKeyObject(privateKeyObj, 'jwk');
    } catch {
      return null;
    }
  }

  // 2. Explicit PEM block (including OpenSSH or space-flattened PKCS#8 PEM)
  if (candidate.includes('-----BEGIN ')) {
    if (candidate.includes('-----BEGIN OPENSSH PRIVATE KEY-----')) {
      try {
        return parseUnencryptedOpenSshEd25519(candidate);
      } catch {
        return null;
      }
    }

    const normalizedPem = reconstructPemLines(candidate);
    if (!normalizedPem) return null;
    try {
      const privateKeyObj = crypto.createPrivateKey(normalizedPem);
      return buildResultFromKeyObject(privateKeyObj, 'pkcs8-pem');
    } catch {
      return null;
    }
  }

  // 3. Hex-encoded 32-byte seed (64 hex chars) or 64-byte key (128 hex chars)
  if (/^[0-9a-fA-F]{64}$/.test(candidate) || /^[0-9a-fA-F]{128}$/.test(candidate)) {
    try {
      const seed = Buffer.from(candidate.slice(0, 64), 'hex');
      return keyFromRawSeed(seed, 'raw-seed');
    } catch {
      return null;
    }
  }

  // 4. Base64 / Base64URL encoded PEM, PKCS#8 DER, or raw 32/64-byte seed
  const b64Bytes = decodeBase64Flexible(candidate);
  if (b64Bytes) {
    const asUtf8 = b64Bytes.toString('utf8');
    if (asUtf8.includes('-----BEGIN ')) {
      const nested = parseEd25519PrivateKeyInput(asUtf8);
      if (nested) {
        return {
          ...nested,
          sourceFormat: nested.sourceFormat === 'openssh' ? 'openssh' : 'base64-pem',
        };
      }
      return null;
    }

    if (b64Bytes.length === 32 || b64Bytes.length === 64) {
      try {
        const res = keyFromRawSeed(b64Bytes.subarray(0, 32), 'raw-seed');
        if (res) return res;
      } catch {
        // Continue to DER attempt
      }
    }

    if (b64Bytes.length >= 44 && b64Bytes.length <= 128 && b64Bytes[0] === 0x30) {
      try {
        const privateKeyObj = crypto.createPrivateKey({
          key: b64Bytes,
          format: 'der',
          type: 'pkcs8',
        });
        const res = buildResultFromKeyObject(privateKeyObj, 'pkcs8-der-base64');
        if (res) return res;
      } catch {
        // Fall through
      }
    }
  }

  // 5. Plain secret passphrase (non-PEM/non-JSON string >= 12 chars) -> deterministic Ed25519 seed
  if (candidate.length >= 12 && !candidate.includes('-----')) {
    const derivedSeed = Buffer.from(
      crypto.hkdfSync(
        'sha256',
        Buffer.from(candidate, 'utf8'),
        Buffer.from('veridex-shield-ed25519-v1', 'utf8'),
        Buffer.from('verdict-ledger-signing-seed', 'utf8'),
        32
      )
    );
    return keyFromRawSeed(derivedSeed, 'derived-secret');
  }

  return null;
}
