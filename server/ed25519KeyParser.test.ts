import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { parseEd25519PrivateKeyInput } from './ed25519KeyParser';

function makeOpenSshEd25519Pem(seed: Buffer, pub: Buffer): string {
  const str = (b: Buffer | string): Buffer => {
    const data = typeof b === 'string' ? Buffer.from(b, 'ascii') : b;
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    return Buffer.concat([len, data]);
  };
  const u32 = (n: number): Buffer => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n, 0);
    return b;
  };
  const pubBlob = Buffer.concat([str('ssh-ed25519'), str(pub)]);
  const privUnpadded = Buffer.concat([
    u32(0x12345678),
    u32(0x12345678),
    str('ssh-ed25519'),
    str(pub),
    str(Buffer.concat([seed, pub])),
    str('test@veridex'),
  ]);
  const padLen = (8 - (privUnpadded.length % 8)) % 8;
  const padding = Buffer.from(Array.from({ length: padLen }, (_, i) => i + 1));
  const privBlob = Buffer.concat([privUnpadded, padding]);

  const raw = Buffer.concat([
    Buffer.from('openssh-key-v1\0', 'ascii'),
    str('none'),
    str('none'),
    str(Buffer.alloc(0)),
    u32(1),
    str(pubBlob),
    str(privBlob),
  ]);
  const b64 = raw.toString('base64').match(/.{1,70}/g)!.join('\n');
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

test('parses standard, quoted, single-line spaced, escaped, and base64-encoded Ed25519 PEM keys identically', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const variants = [
    privateKey,
    `"${privateKey.replace(/\n/g, '\\n')}"`,
    `'${privateKey.replace(/\n/g, ' ')}'`,
    privateKey.replace(/\n/g, ' '),
    Buffer.from(privateKey, 'utf8').toString('base64'),
  ];

  for (const variant of variants) {
    const parsed = parseEd25519PrivateKeyInput(variant);
    assert.ok(parsed, `Expected variant to parse cleanly: ${variant.slice(0, 32)}`);
    assert.equal(parsed.publicKeyPem, publicKey);
    const sig = crypto.sign(null, Buffer.from('veridex-test', 'utf8'), parsed.privateKeyObj);
    assert.equal(crypto.verify(null, Buffer.from('veridex-test', 'utf8'), parsed.publicKeyObj, sig), true);
  }
});

test('parses PKCS#8 DER base64, JSON JWK, raw 32-byte hex/base64 seeds, and OpenSSH Ed25519 keys', () => {
  const kp = crypto.generateKeyPairSync('ed25519');
  const pkcs8Der = kp.privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer;
  const seed = pkcs8Der.subarray(pkcs8Der.length - 32);
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const pubRaw = spkiDer.subarray(spkiDer.length - 32);
  const expectedPubPem = kp.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const jwk = kp.privateKey.export({ format: 'jwk' });

  const derParsed = parseEd25519PrivateKeyInput(pkcs8Der.toString('base64'));
  assert.ok(derParsed);
  assert.equal(derParsed.sourceFormat, 'pkcs8-der-base64');
  assert.equal(derParsed.publicKeyPem, expectedPubPem);

  const jwkParsed = parseEd25519PrivateKeyInput(JSON.stringify(jwk));
  assert.ok(jwkParsed);
  assert.equal(jwkParsed.sourceFormat, 'jwk');
  assert.equal(jwkParsed.publicKeyPem, expectedPubPem);

  const hexParsed = parseEd25519PrivateKeyInput(seed.toString('hex'));
  assert.ok(hexParsed);
  assert.equal(hexParsed.sourceFormat, 'raw-seed');
  assert.equal(hexParsed.publicKeyPem, expectedPubPem);

  const b64SeedParsed = parseEd25519PrivateKeyInput(seed.toString('base64url'));
  assert.ok(b64SeedParsed);
  assert.equal(b64SeedParsed.sourceFormat, 'raw-seed');
  assert.equal(b64SeedParsed.publicKeyPem, expectedPubPem);

  const openSshParsed = parseEd25519PrivateKeyInput(makeOpenSshEd25519Pem(seed, pubRaw));
  assert.ok(openSshParsed);
  assert.equal(openSshParsed.sourceFormat, 'openssh');
  assert.equal(openSshParsed.publicKeyPem, expectedPubPem);
});

test('derives deterministic Ed25519 key from plain secret passphrases and returns null for placeholders/corrupt PEMs', () => {
  assert.equal(parseEd25519PrivateKeyInput(''), null);
  assert.equal(parseEd25519PrivateKeyInput('MY_SIGNING_KEY'), null);
  assert.equal(parseEd25519PrivateKeyInput('-----BEGIN PRIVATE KEY-----\nbad!\n-----END PRIVATE KEY-----'), null);

  const derivedA = parseEd25519PrivateKeyInput('veridex-cloudrun-signing-secret-2026');
  const derivedB = parseEd25519PrivateKeyInput('veridex-cloudrun-signing-secret-2026');
  assert.ok(derivedA);
  assert.ok(derivedB);
  assert.equal(derivedA.sourceFormat, 'derived-secret');
  assert.equal(derivedA.publicKeyPem, derivedB.publicKeyPem);
});
