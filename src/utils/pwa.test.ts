import assert from 'node:assert/strict';
import test from 'node:test';
import {
  detectInstallPlatform,
  getInstallInstructions,
  isStandaloneDisplayMode,
} from './pwa.ts';

test('detectInstallPlatform identifies iPhone, iPadOS, Android, and Desktop cleanly', () => {
  assert.equal(
    detectInstallPlatform('Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X)'),
    'ios'
  );
  assert.equal(
    detectInstallPlatform('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 5),
    'ios'
  );
  assert.equal(
    detectInstallPlatform('Mozilla/5.0 (Linux; Android 14; Pixel 8)'),
    'android'
  );
  assert.equal(
    detectInstallPlatform('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/125.0'),
    'desktop'
  );
});

test('isStandaloneDisplayMode detects display-mode standalone or iOS navigator.standalone', () => {
  assert.equal(isStandaloneDisplayMode(true, false), true);
  assert.equal(isStandaloneDisplayMode(false, true), true);
  assert.equal(isStandaloneDisplayMode(false, false), false);
  assert.equal(isStandaloneDisplayMode(false, undefined), false);
});

test('getInstallInstructions returns tailored, non-empty steps for every platform', () => {
  for (const platform of ['ios', 'android', 'desktop'] as const) {
    const guide = getInstallInstructions(platform);
    assert.ok(guide.title.includes('Veridex Shield'));
    assert.ok(guide.steps.length >= 3);
    assert.ok(guide.note.length > 10);
  }
  const iosGuide = getInstallInstructions('ios');
  assert.ok(iosGuide.steps.some((step) => step.includes('Add to Home Screen')));
});
