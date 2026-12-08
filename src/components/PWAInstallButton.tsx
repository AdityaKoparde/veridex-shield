import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { Download, Smartphone, X } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';
import { getInstallInstructions } from '../utils/pwa';
import { useLanguage } from '../contexts/LanguageContext';

interface PWAInstallButtonProps {
  variant?: 'header' | 'card';
  alwaysShowLabel?: boolean;
  onOpenAndroidCenter?: () => void;
}

export const PWAInstallButton: React.FC<PWAInstallButtonProps> = ({
  variant = 'card',
  alwaysShowLabel = false,
  onOpenAndroidCenter,
}) => {
  const { t } = useLanguage();
  const { isInstallable, isInstalled, platform, install } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);

  useEffect(() => {
    if (!showGuide) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setShowGuide(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [showGuide]);

  if (isInstalled) {
    return null;
  }

  const handleInstallClick = async () => {
    if (isInstallable) {
      const outcome = await install();
      if (outcome === 'unavailable') {
        setShowGuide(true);
      }
      return;
    }

    if (variant === 'card' && onOpenAndroidCenter) {
      onOpenAndroidCenter();
      return;
    }

    setShowGuide(true);
  };

  const guide = getInstallInstructions(platform);

  const buttonClass =
    variant === 'header'
      ? isInstallable
        ? 'inline-flex items-center gap-1.5 rounded-lg border border-[#00F0FF]/45 bg-[#00F0FF]/12 px-2.5 py-1.5 text-xs font-semibold text-[#00F0FF] hover:bg-[#00F0FF]/20 transition-colors whitespace-nowrap shrink-0'
        : 'inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/45 hover:bg-white/[0.08] hover:text-white transition-colors whitespace-nowrap shrink-0'
      : isInstallable
      ? 'inline-flex items-center gap-2 rounded-lg bg-[#00F0FF] px-3.5 py-2 text-xs font-bold text-[#060B19] hover:bg-[#47f4ff] transition-colors whitespace-nowrap shrink-0'
      : 'inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/50 transition-colors whitespace-nowrap shrink-0';

  const modalContent =
    showGuide && typeof document !== 'undefined'
      ? createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="pwa-install-guide-title"
            onClick={() => setShowGuide(false)}
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
          >
            <div
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-md rounded-2xl border border-white/15 bg-[#0A1024] p-6 shadow-2xl shadow-black/80"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[#00F0FF]/35 bg-[#00F0FF]/12">
                    <Smartphone className="h-4 w-4 text-[#00F0FF]" aria-hidden="true" />
                  </div>
                  <div>
                    <h3 id="pwa-install-guide-title" className="text-base font-bold text-white">
                      {guide.title}
                    </h3>
                    <p className="mt-0.5 text-xs text-slate-400">{guide.subtitle}</p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setShowGuide(false)}
                  aria-label="Close install instructions"
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white transition-colors"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>

              <ol className="mt-4 space-y-2.5 text-sm text-slate-200">
                {guide.steps.map((step, index) => (
                  <li
                    key={step}
                    className="flex items-start gap-2.5 rounded-xl border border-white/10 bg-white/[0.03] px-3 py-2.5"
                  >
                    <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#00F0FF]/15 text-xs font-bold text-[#00F0FF] tabular-nums">
                      {index + 1}
                    </span>
                    <span className="text-xs leading-relaxed text-slate-200">{step}</span>
                  </li>
                ))}
              </ol>

              <p className="mt-3 text-xs leading-relaxed text-slate-400">{guide.note}</p>

              <button
                type="button"
                onClick={() => setShowGuide(false)}
                className="mt-5 w-full rounded-xl bg-[#00F0FF] py-2.5 text-sm font-bold text-[#060B19] hover:bg-[#47f4ff] transition-colors"
              >
                {t('pwa.gotIt')}
              </button>
            </div>
          </div>,
          document.body
        )
      : null;

  return (
    <>
      <button
        type="button"
        onClick={handleInstallClick}
        aria-label={t('header.installApp')}
        title={t('header.installTip')}
        className={buttonClass}
      >
        {variant === 'header' || isInstallable ? (
          <Download
            className={`w-3.5 h-3.5 shrink-0 ${
              variant === 'header' ? 'text-[#00F0FF]' : ''
            }`}
            aria-hidden="true"
          />
        ) : (
          <Smartphone className="w-3.5 h-3.5 text-[#00F0FF] shrink-0" aria-hidden="true" />
        )}
        {variant === 'header' && !alwaysShowLabel ? (
          <span className="hidden min-[430px]:inline">{t('header.installApp')}</span>
        ) : (
          <span>{t('header.installApp')}</span>
        )}
      </button>

      {modalContent}
    </>
  );
};
