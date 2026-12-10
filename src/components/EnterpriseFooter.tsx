import React from 'react';
import { Shield } from 'lucide-react';
import type { GovernanceTopicId } from '../data/governanceContent';
import { useLanguage } from '../contexts/LanguageContext';

export type FooterNavTab = 'analyzer' | 'social' | 'matrix' | 'pipeline3d' | 'history' | 'privacy';

interface EnterpriseFooterProps {
  enginesOnline: boolean;
  onNavigateTab: (tab: FooterNavTab) => void;
  onOpenSampleAudit: () => void;
  onOpenGovernanceModal: (topic: GovernanceTopicId) => void;
}

export const EnterpriseFooter: React.FC<EnterpriseFooterProps> = ({
  enginesOnline,
  onNavigateTab,
  onOpenSampleAudit,
  onOpenGovernanceModal,
}) => {
  const { t } = useLanguage();

  const linkCls =
    'text-left text-xs text-slate-400 hover:text-[#00F0FF] transition-colors cursor-pointer';

  return (
    <footer className="no-print border-t border-white/10 bg-[#040711] text-slate-300">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 pt-8 pb-24 sm:pb-10 sm:pr-44 space-y-8">
        {/* Top Command Status Strip */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-6 border-b border-white/10">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#00F0FF]/12 border border-[#00F0FF]/40 flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
            </div>
            <span className="font-mono text-xs sm:text-sm font-bold tracking-wider text-white">
              {t('footer.brandBanner')}
            </span>
            <span className="rounded-md border border-[#00F0FF]/35 bg-[#00F0FF]/10 px-2 py-0.5 font-mono text-[10px] font-bold text-[#00F0FF]">
              v0.2
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            <span
              className={`rounded-md border px-2.5 py-1 font-semibold ${
                enginesOnline
                  ? 'border-emerald-400/35 bg-emerald-500/10 text-emerald-300'
                  : 'border-[#00F0FF]/35 bg-[#00F0FF]/10 text-[#00F0FF]'
              }`}
            >
              {enginesOnline ? t('footer.engineOnline') : t('footer.engineStandby')}
            </span>
            <span className="rounded-md border border-white/15 bg-white/[0.04] px-2.5 py-1 text-slate-300">
              {t('footer.ephemeralPipeline')}
            </span>
          </div>
        </div>

        {/* 3-Column Enterprise Directory */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-8">
          {/* Column 1: Platform */}
          <div className="space-y-3">
            <h3 className="font-mono text-[11px] font-bold uppercase tracking-wider text-slate-200">
              {t('footer.colPlatform')}
            </h3>
            <ul className="space-y-2">
              <li>
                <button type="button" onClick={() => onNavigateTab('analyzer')} className={linkCls}>
                  {t('footer.linkScanner')}
                </button>
              </li>
              <li>
                <button type="button" onClick={() => onNavigateTab('social')} className={linkCls}>
                  {t('footer.linkSocial')}
                </button>
              </li>
              <li>
                <button type="button" onClick={() => onNavigateTab('matrix')} className={linkCls}>
                  {t('footer.linkMatrix')}
                </button>
              </li>
              <li>
                <button type="button" onClick={() => onNavigateTab('pipeline3d')} className={linkCls}>
                  {t('footer.linkPipeline')}
                </button>
              </li>
              <li>
                <button type="button" onClick={onOpenSampleAudit} className={linkCls}>
                  {t('footer.linkSampleAudit')}
                </button>
              </li>
            </ul>
          </div>

          {/* Column 2: Methodology */}
          <div className="space-y-3">
            <h3 className="font-mono text-[11px] font-bold uppercase tracking-wider text-slate-200">
              {t('footer.colMethodology')}
            </h3>
            <ul className="space-y-2">
              <li>
                <button
                  type="button"
                  onClick={() => onOpenGovernanceModal('methodology')}
                  className={linkCls}
                >
                  {t('footer.linkMethodology')}
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => onOpenGovernanceModal('limitations')}
                  className={linkCls}
                >
                  {t('footer.linkLimitations')}
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => onOpenGovernanceModal('zeroRetention')}
                  className={linkCls}
                >
                  {t('footer.linkZeroRetention')}
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => onOpenGovernanceModal('about')}
                  className={linkCls}
                >
                  {t('footer.linkAbout')}
                </button>
              </li>
            </ul>
          </div>

          {/* Column 3: Knowledge & Legal */}
          <div className="space-y-3">
            <h3 className="font-mono text-[11px] font-bold uppercase tracking-wider text-slate-200">
              {t('footer.colKnowledge')}
            </h3>
            <ul className="space-y-2">
              <li>
                <button
                  type="button"
                  onClick={() => onOpenGovernanceModal('fieldGuide')}
                  className={linkCls}
                >
                  {t('footer.linkFieldGuide')}
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => onOpenGovernanceModal('helpline1930')}
                  className={linkCls}
                >
                  {t('footer.linkHelpline1930')}
                </button>
              </li>
              <li>
                <a
                  href="/privacy"
                  onClick={(e) => {
                    e.preventDefault();
                    onNavigateTab('privacy');
                  }}
                  className={linkCls}
                >
                  {t('footer.privacyPolicy')}
                </a>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => onOpenGovernanceModal('terms')}
                  className={linkCls}
                >
                  {t('footer.linkTerms')}
                </button>
              </li>
            </ul>
          </div>
        </div>

        {/* Helplines & Creator Attribution */}
        <div className="border-t border-white/10 pt-5 space-y-2 text-xs text-slate-400">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div>
              {t('footer.helpline')} <strong className="text-white">1930</strong> ·{' '}
              {t('footer.teleManas')} <strong className="text-white">14416</strong>
            </div>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span>{t('footer.keepOriginals')}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="font-semibold text-slate-200">{t('footer.builtBy')}</span>
            </div>
          </div>

          <p className="text-[11px] text-slate-400 leading-relaxed">
            <span className="font-semibold text-slate-200">{t('footer.aboutTitle')}</span>{' '}
            {t('footer.aboutBody')}
          </p>
        </div>
      </div>
    </footer>
  );
};
