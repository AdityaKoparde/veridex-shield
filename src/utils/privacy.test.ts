import assert from 'node:assert/strict';
import test from 'node:test';
import { buildDataDeletionMailto, isPrivacyPath } from './privacy.ts';

test('isPrivacyPath matches /privacy and /privacy/ without matching unrelated paths', () => {
  assert.equal(isPrivacyPath('/privacy'), true);
  assert.equal(isPrivacyPath('/privacy/'), true);
  assert.equal(isPrivacyPath('/Privacy'), true);
  assert.equal(isPrivacyPath('/'), false);
  assert.equal(isPrivacyPath('/history'), false);
  assert.equal(isPrivacyPath('/privacy-other'), false);
});

test('buildDataDeletionMailto creates valid encoded mailto URI with account details', () => {
  const withEmail = buildDataDeletionMailto('user@example.com');
  assert.ok(withEmail.startsWith('mailto:preetamsk17@gmail.com?subject='));
  assert.ok(withEmail.includes('Veridex%20Shield%20Data%20Deletion%20Request'));
  assert.ok(withEmail.includes('user%40example.com'));

  const withoutEmail = buildDataDeletionMailto(null);
  assert.ok(withoutEmail.startsWith('mailto:preetamsk17@gmail.com?subject='));
  assert.ok(withoutEmail.includes('Account%20Email'));
});
