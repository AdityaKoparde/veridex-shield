import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// Static & structural security rule verification matching security_spec.md Dirty Dozen invariants
const rules = fs.readFileSync('DRAFT_firestore.rules', 'utf8');

test('Firestore rules include global default-deny catch-all', () => {
  assert.match(rules, /match \/\{document=\*\*\} \{\s*allow read, write: if false;\s*\}/);
});

test('Firestore rules enforce strict ID regex and length bounds', () => {
  assert.match(rules, /function isValidId\(id\)/);
  assert.match(rules, /id\.size\(\) <= 128/);
  assert.match(rules, /id\.matches\('\^\[a-zA-Z0-9_\\\\-\]\+\$'\)/);
});

test('Firestore rules enforce email_verified and prevent self-assigned admin roles', () => {
  assert.match(rules, /request\.auth\.token\.email_verified == true/);
  assert.match(rules, /incoming\(\)\.role == 'member' \|\| isAdmin\(\)/);
});

test('Firestore rules block client-forged timestamps and shadow fields via hasOnly', () => {
  assert.match(rules, /incoming\(\)\.createdAt == request\.time/);
  assert.match(rules, /incoming\(\)\.updatedAt == request\.time/);
  assert.match(rules, /data\.keys\(\)\.hasOnly\(/);
  assert.match(rules, /affectedKeys\(\)\.hasOnly\(/);
});

test('Firestore rules enforce query-side resource.data restrictions on list operations', () => {
  assert.match(rules, /allow list: if isVerified\(\) && \(resource\.data\.ownerId == request\.auth\.uid \|\| isAdmin\(\)\);/);
  assert.match(rules, /allow list: if isSignedIn\(\) && \(resource\.data\.verified == true \|\| resource\.data\.reportedByUid == request\.auth\.uid \|\| isAdmin\(\)\);/);
});

test('Firestore rules allow verified account owners to delete their own profile and scans', () => {
  const prodRules = fs.readFileSync('firestore.rules', 'utf8');
  assert.match(prodRules, /allow delete: if isValidId\(userId\) && \(isOwner\(userId\) \|\| isAdmin\(\)\);/);
  assert.match(prodRules, /allow delete: if isValidId\(scanId\) && \(isAdmin\(\) \|\| \(isVerified\(\) && existing\(\)\.ownerId == request\.auth\.uid\)\);/);
});

