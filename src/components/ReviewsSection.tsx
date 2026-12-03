import React, { useEffect, useState } from 'react';
import { CheckCircle2, Loader2, MessageSquarePlus, Star } from 'lucide-react';
import {
  REVIEW_CATEGORIES,
  validateReviewPayload,
  type ReviewCategory,
  type ReviewSummary,
  type UserReview,
} from '../utils/reviews';

interface ReviewsSectionProps {
  defaultAuthorName?: string | null;
}

function StarRow({ rating, size = 'sm' }: { rating: number; size?: 'sm' | 'md' }) {
  const iconClass = size === 'md' ? 'w-4 h-4' : 'w-3.5 h-3.5';
  return (
    <div className="inline-flex items-center gap-0.5" aria-label={`${rating} out of 5 stars`}>
      {[1, 2, 3, 4, 5].map((value) => (
        <Star
          key={value}
          className={`${iconClass} ${
            value <= rating ? 'fill-amber-400 text-amber-400' : 'text-slate-600'
          }`}
          aria-hidden="true"
        />
      ))}
    </div>
  );
}

export const ReviewsSection: React.FC<ReviewsSectionProps> = ({ defaultAuthorName }) => {
  const [reviews, setReviews] = useState<UserReview[]>([]);
  const [summary, setSummary] = useState<ReviewSummary>({ totalCount: 0, averageRating: 0 });
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');

  const [authorName, setAuthorName] = useState('');
  const [rating, setRating] = useState<number>(5);
  const [category, setCategory] = useState<ReviewCategory>('Threat Scanner');
  const [comment, setComment] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState('');
  const [submitSuccess, setSubmitSuccess] = useState(false);

  useEffect(() => {
    if (defaultAuthorName && !authorName.trim()) {
      setAuthorName(defaultAuthorName.slice(0, 60));
    }
  }, [defaultAuthorName]);

  const loadReviews = async () => {
    setLoading(true);
    setLoadError('');
    try {
      const resp = await fetch('/api/reviews');
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const data = (await resp.json()) as {
        reviews?: UserReview[];
        summary?: ReviewSummary;
      };
      setReviews(Array.isArray(data.reviews) ? data.reviews : []);
      if (data.summary) {
        setSummary(data.summary);
      }
    } catch {
      setLoadError('Unable to load community reviews right now.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadReviews();
  }, []);

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setFormError('');
    setSubmitSuccess(false);

    const validated = validateReviewPayload({
      authorName,
      rating,
      category,
      comment,
    });
    if (!validated.ok) {
      setFormError(validated.error);
      return;
    }

    setSubmitting(true);
    try {
      const resp = await fetch('/api/reviews', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(validated.data),
      });
      const data = (await resp.json().catch(() => ({}))) as {
        review?: UserReview;
        summary?: ReviewSummary;
        error?: string;
      };
      if (!resp.ok || !data.review) {
        setFormError(data.error || 'Could not submit your review. Please try again.');
        return;
      }

      setReviews((prev) => [data.review!, ...prev]);
      if (data.summary) {
        setSummary(data.summary);
      } else {
        setSummary((prev) => {
          const nextCount = prev.totalCount + 1;
          const nextAvg =
            Math.round(((prev.averageRating * prev.totalCount + data.review!.rating) / nextCount) * 10) /
            10;
          return { totalCount: nextCount, averageRating: nextAvg };
        });
      }

      setComment('');
      setRating(5);
      setSubmitSuccess(true);
      window.setTimeout(() => setSubmitSuccess(false), 4000);
    } catch {
      setFormError('Network error while saving your review. Please retry.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section
      aria-label="Community Reviews"
      className="max-w-6xl mx-auto mt-8 pt-8 border-t border-white/10 space-y-6"
    >
      {/* Section Header & Rating Summary */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h2 className="text-lg sm:text-xl font-bold text-white tracking-tight">
            Community Reviews
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Honest feedback from people who used Veridex Shield to check sketchy messages, links, and calls.
          </p>
        </div>

        <div className="inline-flex items-center gap-3 rounded-xl border border-white/12 bg-[#09122B]/80 px-4 py-2.5 self-start sm:self-auto shrink-0">
          <div className="flex items-center gap-1.5">
            <Star className="w-4 h-4 fill-amber-400 text-amber-400" aria-hidden="true" />
            <span className="font-mono text-base font-bold text-white tabular-nums">
              {summary.totalCount > 0 ? summary.averageRating.toFixed(1) : '—'}
            </span>
            <span className="text-xs text-slate-400">/ 5</span>
          </div>
          <span className="h-4 w-px bg-white/15" aria-hidden="true" />
          <span className="text-xs font-medium text-slate-300 tabular-nums">
            {summary.totalCount} {summary.totalCount === 1 ? 'review' : 'reviews'}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Submit Review Form */}
        <form
          onSubmit={handleSubmit}
          noValidate
          className="lg:col-span-5 hud-card rounded-2xl p-5 space-y-4"
        >
          <div className="flex items-center gap-2 text-sm font-bold text-white">
            <MessageSquarePlus className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
            <span>Leave a Review</span>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="review-author-name" className="block text-xs font-medium text-slate-300">
              Your Name
            </label>
            <input
              id="review-author-name"
              type="text"
              value={authorName}
              onChange={(e) => setAuthorName(e.target.value)}
              maxLength={60}
              placeholder="e.g., Priya Sharma"
              className="w-full rounded-xl border border-white/15 bg-[#060B19]/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-[#00F0FF] focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <span id="review-rating-label" className="block text-xs font-medium text-slate-300">
                Rating
              </span>
              <div
                role="radiogroup"
                aria-labelledby="review-rating-label"
                className="flex items-center gap-1 rounded-xl border border-white/15 bg-[#060B19]/80 px-2.5 py-2"
              >
                {[1, 2, 3, 4, 5].map((starVal) => {
                  const selected = rating === starVal;
                  const active = starVal <= rating;
                  return (
                    <button
                      key={starVal}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      aria-label={`${starVal} ${starVal === 1 ? 'star' : 'stars'}`}
                      onClick={() => setRating(starVal)}
                      className="p-1 rounded-md hover:bg-white/10 transition-colors focus:outline-none focus:ring-1 focus:ring-[#00F0FF]"
                    >
                      <Star
                        className={`w-4 h-4 transition-colors ${
                          active ? 'fill-amber-400 text-amber-400' : 'text-slate-600'
                        }`}
                        aria-hidden="true"
                      />
                    </button>
                  );
                })}
                <span className="ml-auto font-mono text-xs text-slate-300 tabular-nums">
                  {rating}/5
                </span>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="review-category" className="block text-xs font-medium text-slate-300">
                Feature Used
              </label>
              <select
                id="review-category"
                value={category}
                onChange={(e) => setCategory(e.target.value as ReviewCategory)}
                className="w-full rounded-xl border border-white/15 bg-[#060B19]/80 px-3 py-2.5 text-xs sm:text-sm text-white focus:border-[#00F0FF] focus:outline-none"
              >
                {REVIEW_CATEGORIES.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="review-comment" className="font-medium text-slate-300">
                Experience &amp; Feedback
              </label>
              <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                {comment.length}/600
              </span>
            </div>
            <textarea
              id="review-comment"
              rows={3}
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              maxLength={600}
              placeholder="Did Veridex Shield help you verify a message, block a scam link, or stay safe?"
              className="w-full resize-none rounded-xl border border-white/15 bg-[#060B19]/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-[#00F0FF] focus:outline-none"
            />
          </div>

          {formError && (
            <p role="alert" className="text-xs font-medium text-[#FF8AA8]">
              {formError}
            </p>
          )}

          {submitSuccess && (
            <p
              role="status"
              className="flex items-center gap-1.5 text-xs font-semibold text-emerald-300"
            >
              <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Thanks! Your review is live and saved.</span>
            </p>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-[#00F0FF] px-4 py-2.5 text-sm font-bold text-[#060B19] hover:bg-[#47f4ff] transition-colors disabled:opacity-60 disabled:cursor-wait"
          >
            {submitting && <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />}
            <span>{submitting ? 'Posting Review...' : 'Post Review'}</span>
          </button>
        </form>

        {/* Submitted Reviews Feed */}
        <div className="lg:col-span-7 space-y-3">
          {loading ? (
            <div className="space-y-3" aria-label="Loading reviews">
              {[1, 2, 3].map((idx) => (
                <div
                  key={idx}
                  className="hud-card rounded-2xl p-4 space-y-2.5 animate-pulse"
                >
                  <div className="h-4 w-40 rounded bg-white/10" />
                  <div className="h-3 w-full rounded bg-white/10" />
                  <div className="h-3 w-3/4 rounded bg-white/10" />
                </div>
              ))}
            </div>
          ) : loadError ? (
            <div className="hud-card rounded-2xl p-5 flex items-center justify-between gap-3">
              <p className="text-xs sm:text-sm text-[#FF8AA8]">{loadError}</p>
              <button
                type="button"
                onClick={() => void loadReviews()}
                className="rounded-lg border border-white/15 bg-white/5 px-3 py-1.5 text-xs font-semibold text-white hover:border-[#00F0FF]/50 hover:text-[#00F0FF]"
              >
                Retry
              </button>
            </div>
          ) : reviews.length === 0 ? (
            <div className="hud-card rounded-2xl p-6 text-center space-y-1.5">
              <p className="text-sm font-semibold text-white">No reviews yet</p>
              <p className="text-xs text-slate-400">
                Used the scanner or recovery tools? Leave the first note to help others know what to expect.
              </p>
            </div>
          ) : (
            <div className="space-y-3 max-h-[520px] overflow-y-auto pr-1">
              {reviews.map((rev) => {
                const initial = rev.authorName.trim().charAt(0).toUpperCase() || 'U';
                const formattedDate = (() => {
                  const parsed = Date.parse(rev.createdAt);
                  if (Number.isNaN(parsed)) return '';
                  return new Date(parsed).toLocaleDateString('en-IN', {
                    day: 'numeric',
                    month: 'short',
                    year: 'numeric',
                  });
                })();

                return (
                  <article
                    key={rev.id}
                    className="hud-card rounded-2xl p-4 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <div
                          className="w-8 h-8 rounded-lg bg-[#00F0FF]/12 border border-[#00F0FF]/35 flex items-center justify-center text-xs font-bold text-[#00F0FF] shrink-0"
                          aria-hidden="true"
                        >
                          {initial}
                        </div>
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-white truncate">
                            {rev.authorName}
                          </div>
                          <div className="text-[11px] text-slate-400 truncate">
                            {rev.category}
                            {formattedDate ? ` · ${formattedDate}` : ''}
                          </div>
                        </div>
                      </div>
                      <StarRow rating={rev.rating} />
                    </div>

                    <p className="text-xs sm:text-sm text-slate-200 leading-relaxed whitespace-pre-wrap break-words">
                      {rev.comment}
                    </p>
                  </article>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
