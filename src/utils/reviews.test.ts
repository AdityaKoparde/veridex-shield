import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_QUERY_SUMMARY_LENGTH,
  MAX_REVIEW_COMMENT_LENGTH,
  REVIEWS_PAGE_SIZE,
  computeReviewSummary,
  groupUserScansByUser,
  summarizeQueryText,
  validateReviewPayload,
} from './reviews';
import {
  EN_TRANSLATIONS,
  TRANSLATIONS,
  translateKey,
  translateVerdict,
} from '../i18n/translations';
import type { SupportedLanguage } from '../data/veridexData';

test('validateReviewPayload accepts valid review payload and enforces 250-char comment cap', () => {
  const res = validateReviewPayload({
    authorName: '  Ananya\u0000 Rao  ',
    rating: 5,
    category: 'Threat Scanner',
    comment: 'Detected a suspicious KYC message quickly and gave clear 1930 steps.',
  });
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.data.authorName, 'Ananya  Rao');
    assert.equal(res.data.rating, 5);
    assert.equal(res.data.category, 'Threat Scanner');
  }

  const tooLong = 'x'.repeat(MAX_REVIEW_COMMENT_LENGTH + 1);
  assert.equal(
    validateReviewPayload({
      authorName: 'Priya Sharma',
      rating: 4,
      category: 'Overall Experience',
      comment: tooLong,
    }).ok,
    false
  );

  const exactMax = 'x'.repeat(MAX_REVIEW_COMMENT_LENGTH);
  assert.equal(
    validateReviewPayload({
      authorName: 'Priya Sharma',
      rating: 4,
      category: 'Overall Experience',
      comment: exactMax,
    }).ok,
    true
  );
});

test('validateReviewPayload rejects invalid ratings, short comments, and unlisted categories', () => {
  assert.equal(validateReviewPayload(null).ok, false);
  assert.equal(
    validateReviewPayload({ authorName: 'A', rating: 5, comment: 'Too short name' }).ok,
    false
  );
  assert.equal(
    validateReviewPayload({ authorName: 'Priya', rating: 6, comment: 'Out of range star rating.' }).ok,
    false
  );
  assert.equal(
    validateReviewPayload({
      authorName: 'Priya',
      rating: 4,
      category: 'UnknownModule',
      comment: 'Valid feedback comment here.',
    }).ok,
    false
  );
  assert.equal(
    validateReviewPayload({ authorName: 'Priya', rating: 4, comment: 'Hi' }).ok,
    false
  );
});

test('computeReviewSummary aggregates ratings and pagination metadata accurately', () => {
  assert.deepEqual(computeReviewSummary([]), {
    totalCount: 0,
    averageRating: 0,
    page: 1,
    pageSize: REVIEWS_PAGE_SIZE,
    totalPages: 1,
  });

  const many = Array.from({ length: 25 }, (_, i) => ({ rating: i % 2 === 0 ? 5 : 4 }));
  const summary = computeReviewSummary(many, 2, 20);
  assert.equal(summary.totalCount, 25);
  assert.equal(summary.page, 2);
  assert.equal(summary.pageSize, 20);
  assert.equal(summary.totalPages, 2);
});

test('summarizeQueryText collapses whitespace and caps summary at 120 chars', () => {
  assert.equal(summarizeQueryText('   '), 'Scan Check');
  const longText = 'Urgent   CBI   Digital Arrest\n\n' + 'word '.repeat(40);
  const summary = summarizeQueryText(longText);
  assert.ok(summary.length <= MAX_QUERY_SUMMARY_LENGTH);
  assert.ok(!summary.includes('\n'));
  assert.ok(summary.endsWith('…'));
});

test('groupUserScansByUser isolates scans by userUid and sorts newest first', () => {
  const groups = groupUserScansByUser([
    {
      id: 's1',
      userUid: 'uid_a',
      userName: 'Alice',
      userEmail: 'alice@example.com',
      scanType: 'SMS',
      querySummary: 'Older scan',
      verdict: 'Safe',
      riskScore: 0,
      createdAt: '2026-12-01T10:00:00.000Z',
    },
    {
      id: 's2',
      userUid: 'uid_b',
      userName: 'Bob',
      userEmail: 'bob@example.com',
      scanType: 'URL',
      querySummary: 'Bob scan',
      verdict: 'Suspicious',
      riskScore: 45,
      createdAt: '2026-12-03T10:00:00.000Z',
    },
    {
      id: 's3',
      userUid: 'uid_a',
      userName: 'Alice',
      userEmail: 'alice@example.com',
      scanType: 'SMS',
      querySummary: 'Newer scan',
      verdict: 'Potentially Fraudulent',
      riskScore: 88,
      createdAt: '2026-12-02T10:00:00.000Z',
    },
  ]);

  assert.equal(groups.length, 2);
  assert.equal(groups[0].userUid, 'uid_b');
  assert.equal(groups[1].userUid, 'uid_a');
  assert.equal(groups[1].totalScans, 2);
  assert.equal(groups[1].scans[0].id, 's3');
  assert.equal(groups[1].scans[1].id, 's1');
});

test('all 7 languages have nav, verdict, and review translations defined', () => {
  const langs: SupportedLanguage[] = ['en', 'kn', 'hi', 'ta', 'te', 'mr', 'bn'];
  const navLabels = langs.map((l) => translateKey(l, 'nav.history'));
  const safeLabels = langs.map((l) => translateVerdict(l, 'Safe'));
  const fraudLabels = langs.map((l) => translateVerdict(l, 'Potentially Fraudulent'));
  assert.ok(new Set(navLabels).size >= 6);
  assert.ok(new Set(safeLabels).size >= 6);
  assert.equal(new Set(fraudLabels).size, 7);
  for (const lang of langs) {
    assert.ok(TRANSLATIONS[lang]);
    if (lang !== 'en') {
      assert.notEqual(translateKey(lang, 'nav.scanner'), EN_TRANSLATIONS['nav.scanner']);
      assert.notEqual(translateVerdict(lang, 'Safe'), 'Safe');
    }
  }
});
