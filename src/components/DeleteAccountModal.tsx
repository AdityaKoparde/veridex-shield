import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { AlertTriangle, FileText, Loader2, Trash2, X } from 'lucide-react';
import { useLanguage } from '../contexts/LanguageContext';

interface DeleteAccountModalProps {
  open: boolean;
  userEmail: string | null;
  syncedScansCount: number;
  onClose: () => void;
  onConfirmDelete: () => Promise<void>;
  onOpenPrivacyPolicy: () => void;
}

export const DeleteAccountModal: React.FC<DeleteAccountModalProps> = ({
  open,
  userEmail,
  syncedScansCount,
  onClose,
  onConfirmDelete,
  onOpenPrivacyPolicy,
}) => {
  const { t } = useLanguage();
  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setErrorMessage(null);
      setBusy(false);
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !busy) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, busy, onClose]);

  if (!open || typeof document === 'undefined') {
    return null;
  }

  const handleConfirm = async () => {
    setBusy(true);
    setErrorMessage(null);
    try {
      await onConfirmDelete();
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : 'Could not complete deletion right now. Please sign in again or contact support via the Privacy Policy page.'
      );
      setBusy(false);
    }
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="delete-account-modal-title"
      onClick={() => {
        if (!busy) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-2xl border border-[#FF2E63]/35 bg-[#0A1024] p-6 shadow-2xl shadow-black/90 space-y-4"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#FF2E63]/40 bg-[#FF2E63]/15">
              <AlertTriangle className="h-5 w-5 text-[#FF2E63]" aria-hidden="true" />
            </div>
            <div>
              <h2 id="delete-account-modal-title" className="text-base font-bold text-white">
                {t('del.title')}
              </h2>
              <p className="text-xs text-slate-400 truncate">
                {userEmail || 'Signed-in Google account'}
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            aria-label="Close delete account dialog"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white disabled:opacity-50 transition-colors"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="rounded-xl border border-white/10 bg-[#060B19]/75 p-3.5 space-y-2 text-xs text-slate-300 leading-relaxed">
          <p className="font-semibold text-white">{t('del.confirmLead')}</p>
          <ul className="list-disc pl-4 space-y-1">
            <li>{t('del.item1')}</li>
            <li>{t('del.item2', { count: syncedScansCount })}</li>
            <li>{t('del.item3')}</li>
          </ul>
        </div>

        <p className="text-xs text-slate-400 leading-relaxed">
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              onClose();
              onOpenPrivacyPolicy();
            }}
            className="inline-flex items-center gap-1 font-semibold text-[#00F0FF] underline underline-offset-2 hover:text-[#47f4ff]"
          >
            <FileText className="w-3 h-3" aria-hidden="true" />
            <span>{t('footer.privacyPolicy')} (/privacy)</span>
          </button>
        </p>

        {errorMessage && (
          <div className="rounded-xl border border-[#FF2E63]/40 bg-[#FF2E63]/10 px-3 py-2 text-xs text-[#FF8AA8]">
            {errorMessage}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="rounded-xl border border-white/15 bg-white/5 px-4 py-2 text-xs font-semibold text-slate-200 hover:bg-white/10 disabled:opacity-50 transition-colors"
          >
            {t('del.cancel')}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleConfirm}
            className="inline-flex items-center gap-1.5 rounded-xl bg-[#FF2E63] px-4 py-2 text-xs font-bold text-white hover:bg-[#e11d52] disabled:opacity-60 shadow-[0_0_16px_rgba(255,46,99,0.28)] transition-colors"
          >
            {busy ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                <span>{t('del.deleting')}</span>
              </>
            ) : (
              <>
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t('del.confirmBtn')}</span>
              </>
            )}
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};
