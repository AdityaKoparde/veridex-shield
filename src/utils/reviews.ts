export const REVIEW_CATEGORIES = [
  'Threat Scanner',
  'Social Shield',
  'Link Killer',
  'Panic Mode',
  'Overall Experience',
] as const;

export type ReviewCategory = (typeof REVIEW_CATEGORIES)[number];

export interface UserReview {
  id: string;
  authorName: string;
  rating: number;
  category: ReviewCategory;
  comment: string;
  createdAt: string;
}

export interface ReviewSummary {
  totalCount: number;
  averageRating: number;
}

export interface ValidatedReviewInput {
  authorName: string;
  rating: number;
  category: ReviewCategory;
  comment: string;
}

function stripControlChars(value: string, keepNewlines: boolean): string {
  return value.replace(
    keepNewlines ? /[\u0000-\u0009\u000B-\u001F\u007F]/g : /[\u0000-\u001F\u007F]/g,
    ' '
  );
}

export function isValidReviewCategory(value: unknown): value is ReviewCategory {
  return typeof value === 'string' && (REVIEW_CATEGORIES as readonly string[]).includes(value);
}

export function validateReviewPayload(
  input: unknown
): { ok: true; data: ValidatedReviewInput } | { ok: false; error: string } {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: 'Review submission payload must be a JSON object.' };
  }

  const raw = input as Record<string, unknown>;

  const rawName = typeof raw.authorName === 'string' ? stripControlChars(raw.authorName, false).trim() : '';
  if (rawName.length < 2 || rawName.length > 60) {
    return { ok: false, error: 'Please enter a name between 2 and 60 characters.' };
  }

  const rating = typeof raw.rating === 'number' ? raw.rating : Number.NaN;
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    return { ok: false, error: 'Please choose a rating between 1 and 5 stars.' };
  }

  let category: ReviewCategory = 'Overall Experience';
  if (raw.category !== undefined && raw.category !== null && raw.category !== '') {
    if (!isValidReviewCategory(raw.category)) {
      return { ok: false, error: 'Please select a valid feature category.' };
    }
    category = raw.category;
  }

  const rawComment = typeof raw.comment === 'string' ? stripControlChars(raw.comment, true).trim() : '';
  if (rawComment.length < 5 || rawComment.length > 600) {
    return { ok: false, error: 'Review feedback must be between 5 and 600 characters.' };
  }

  return {
    ok: true,
    data: {
      authorName: rawName,
      rating,
      category,
      comment: rawComment,
    },
  };
}

export function computeReviewSummary(
  reviews: ReadonlyArray<Pick<UserReview, 'rating'>>
): ReviewSummary {
  if (!reviews.length) {
    return { totalCount: 0, averageRating: 0 };
  }
  const sum = reviews.reduce((acc, item) => acc + item.rating, 0);
  return {
    totalCount: reviews.length,
    averageRating: Math.round((sum / reviews.length) * 10) / 10,
  };
}
