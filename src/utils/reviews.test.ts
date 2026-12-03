import test from 'node:test';
import assert from 'node:assert/strict';
import { computeReviewSummary, validateReviewPayload } from './reviews';

test('validateReviewPayload accepts valid review payload and strips control chars', () => {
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
});

test('validateReviewPayload rejects invalid ratings, short comments, and unlisted categories', () => {
  assert.equal(validateReviewPayload(null).ok, false);
  assert.equal(
    validateReviewPayload({ authorName: 'A', rating: 5, comment: 'Too short' }).ok,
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

test('computeReviewSummary aggregates empty and non-empty review lists accurately', () => {
  assert.deepEqual(computeReviewSummary([]), { totalCount: 0, averageRating: 0 });
  assert.deepEqual(computeReviewSummary([{ rating: 5 }, { rating: 4 }, { rating: 5 }]), {
    totalCount: 3,
    averageRating: 4.7,
  });
});
