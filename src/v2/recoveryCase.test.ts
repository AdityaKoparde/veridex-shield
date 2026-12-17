import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BLANK_PLACEHOLDER,
  RECOVERY_CASE_STORAGE_KEY,
  buildBankFraudEmail,
  buildShortPortalSummary,
  buildThirtySecondCallScript,
  computeElapsedSinceLoss,
  createEmptyRecoveryCase,
  deleteRecoveryCase,
  loadRecoveryCase,
  saveRecoveryCase,
} from './recoveryCase';
import {
  RECOVERY_LOCALE_PACKS,
  RECOVERY_STEP_DEFINITIONS,
} from './recoveryContent';
import type { SupportedLanguage } from '../data/veridexData';

function createMockStorage() {
  const map = new Map<string, string>();
  return {
    getItem: (k: string) => (map.has(k) ? map.get(k)! : null),
    setItem: (k: string, v: string) => {
      map.set(k, v);
    },
    removeItem: (k: string) => {
      map.delete(k);
    },
  };
}

test('recoveryCase saves, reloads, and deletes cleanly in storage', () => {
  const store = createMockStorage();
  const initial = createEmptyRecoveryCase();
  initial.form.amount = '45000';
  initial.form.utrOrTxId = 'UTR412345678901';
  initial.form.bankName = 'SBI';
  initial.steps[1] = 'done';
  initial.steps[2] = 'done';

  assert.equal(saveRecoveryCase(initial, store), true);
  assert.ok(store.getItem(RECOVERY_CASE_STORAGE_KEY));

  const reloaded = loadRecoveryCase(store);
  assert.equal(reloaded.form.amount, '45000');
  assert.equal(reloaded.form.utrOrTxId, 'UTR412345678901');
  assert.equal(reloaded.form.bankName, 'SBI');
  assert.equal(reloaded.steps[1], 'done');
  assert.equal(reloaded.steps[2], 'done');
  assert.equal(reloaded.steps[3], 'todo');

  assert.equal(deleteRecoveryCase(store), true);
  assert.equal(store.getItem(RECOVERY_CASE_STORAGE_KEY), null);
  const afterDelete = loadRecoveryCase(store);
  assert.equal(afterDelete.form.amount, '');
  assert.equal(afterDelete.steps[1], 'todo');
});

test('recoveryCase storage helpers never throw when storage fails', () => {
  const brokenStore = {
    getItem: () => {
      throw new Error('SecurityError');
    },
    setItem: () => {
      throw new Error('QuotaExceededError');
    },
    removeItem: () => {
      throw new Error('SecurityError');
    },
  };

  assert.equal(loadRecoveryCase(brokenStore).form.amount, '');
  assert.equal(saveRecoveryCase(createEmptyRecoveryCase(), brokenStore), false);
  assert.equal(deleteRecoveryCase(brokenStore), false);
});

test('copy templates fill provided fields and use [fill in] for blanks', () => {
  const empty = createEmptyRecoveryCase().form;
  const emptyCall = buildThirtySecondCallScript(empty);
  const emptyEmail = buildBankFraudEmail(empty);
  const emptyPortal = buildShortPortalSummary(empty);

  assert.ok(emptyCall.includes(BLANK_PLACEHOLDER));
  assert.ok(emptyEmail.includes(BLANK_PLACEHOLDER));
  assert.ok(emptyPortal.includes(BLANK_PLACEHOLDER));

  const partial = {
    ...empty,
    amount: '18500',
    lossDateTime: '2026-12-16T09:15',
    utrOrTxId: '435199001122',
    receiverUpiOrAccount: 'scammer@upi',
    bankName: 'HDFC Bank',
    ncrpAckNumber: '31122600123456',
  };
  const callText = buildThirtySecondCallScript(partial);
  const emailText = buildBankFraudEmail(partial);
  const portalText = buildShortPortalSummary(partial);

  assert.ok(callText.includes('HDFC Bank'));
  assert.ok(callText.includes('18500'));
  assert.ok(callText.includes('435199001122'));
  assert.ok(callText.includes('scammer@upi'));
  assert.ok(callText.includes('31122600123456'));
  assert.ok(!callText.includes(BLANK_PLACEHOLDER));

  // Unfilled fields in email & portal still show [fill in]
  assert.ok(emailText.includes('HDFC Bank'));
  assert.ok(emailText.includes(BLANK_PLACEHOLDER));
  assert.ok(portalText.includes('435199001122'));
  assert.ok(portalText.includes(BLANK_PLACEHOLDER));
});

test('elapsed timer computes days/hours/minutes cleanly', () => {
  const now = Date.parse('2026-12-16T12:00:00Z');
  const twoHoursTenAgo = computeElapsedSinceLoss('2026-12-16T09:50:00Z', now);
  assert.equal(twoHoursTenAgo.valid, true);
  assert.equal(twoHoursTenAgo.isFuture, false);
  assert.equal(twoHoursTenAgo.compact, '2h 10m');

  const empty = computeElapsedSinceLoss('', now);
  assert.equal(empty.valid, false);
});

test('every recovery step has an official HTTPS source URL, verified date, and 7-language copy', () => {
  assert.equal(RECOVERY_STEP_DEFINITIONS.length, 10);
  const langs: SupportedLanguage[] = ['en', 'kn', 'hi', 'ta', 'te', 'mr', 'bn'];

  for (const step of RECOVERY_STEP_DEFINITIONS) {
    assert.match(step.sourceUrl, /^https:\/\//);
    assert.match(step.lastVerified, /^\d{4}-\d{2}-\d{2}$/);
    if (step.directTelHref) {
      assert.equal(step.directTelHref, 'tel:1930');
    }
    for (const lang of langs) {
      const pack = RECOVERY_LOCALE_PACKS[lang];
      assert.ok(pack.steps[step.id].title.trim().length > 0, `Missing title for ${lang} step ${step.id}`);
      assert.ok(pack.steps[step.id].note.trim().length > 0, `Missing note for ${lang} step ${step.id}`);
    }
  }

  assert.equal(
    RECOVERY_LOCALE_PACKS.en.topBanner,
    'Veridex cannot recover money. Acting fast improves the chance that funds are held. Recovery is not guaranteed.'
  );
  assert.equal(RECOVERY_LOCALE_PACKS.en.notLegalAdvice, 'Not legal advice');
});
