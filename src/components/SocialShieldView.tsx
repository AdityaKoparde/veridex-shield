import React, { useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  FileCheck2,
  FileText,
  Megaphone,
  PhoneCall,
  Scale,
  ShieldAlert,
  UserCheck,
  UserX,
} from 'lucide-react';
import { generateStoryAlertPng } from '../utils/forensics';
import { sanitizePlainInput, sanitizeSafeHref } from '../utils/urlSanitizer';
import { useLanguage } from '../contexts/LanguageContext';

interface SocialShieldViewProps {
  onGoToAnalyzer: () => void;
  onGoToBankFreeze: () => void;
}

type SocialPlatform = 'Instagram' | 'WhatsApp' | 'Facebook' | 'X' | 'Telegram';

const TAKEDOWN_FORMS: Record<SocialPlatform, { label: string; url: string }> = {
  Instagram: {
    label: 'Instagram Impersonation Form',
    url: 'https://help.instagram.com/contact/636276399721841',
  },
  WhatsApp: {
    label: 'WhatsApp Hijack Support',
    url: 'https://www.whatsapp.com/contact/',
  },
  Facebook: {
    label: 'Facebook Impersonation Form',
    url: 'https://www.facebook.com/help/contact/295309487309948',
  },
  X: {
    label: 'X Impersonation Report',
    url: 'https://help.twitter.com/forms/impersonation',
  },
  Telegram: {
    label: 'Email Telegram Abuse',
    url: 'mailto:abuse@telegram.org',
  },
};

const FIELD_CLASS =
  'mt-1.5 min-h-[44px] w-full rounded-lg border border-slate-400/20 bg-[#05080F] px-3 py-2 text-xs text-[#E8EEF7] placeholder:text-[#64748B] focus:border-[#7DB2FF] focus:outline-none focus:ring-2 focus:ring-[#7DB2FF]/25 transition-colors';

export const SocialShieldView: React.FC<SocialShieldViewProps> = ({
  onGoToAnalyzer,
  onGoToBankFreeze,
}) => {
  const { t } = useLanguage();
  const [situation, setSituation] = useState<'cloned' | 'hacked'>('cloned');
  const [platform, setPlatform] = useState<SocialPlatform>('Instagram');
  const [fakeHandle, setFakeHandle] = useState('@fake_profile_id');
  const [victimName, setVictimName] = useState('');
  const [ticketRef, setTicketRef] = useState('');
  const [storyPreviewUrl, setStoryPreviewUrl] = useState<string>('');
  const [copiedId, setCopiedId] = useState<string>('');

  const whatsappBroadcast = `URGENT SECURITY ALERT: Someone created a fake/cloned ${platform} account (${fakeHandle}) using my photo and name. Do NOT send money or accept requests. Open ${fakeHandle} -> Tap '...' -> Report -> Pretending to be someone else.`;
  const massReportGuide = `3-Tap Friend Report (${platform}):\n1. Open ${fakeHandle}\n2. Tap (...) -> Report -> Pretending to be someone else\n3. Select "Someone I know" & submit.`;
  const gacAppealDraft = `Subject: IT Rules Appeal — Unresolved Impersonation (${fakeHandle} on ${platform})\n\nTo Grievance Appellate Committee (gac.gov.in),\n\nMy identity is impersonated via ${fakeHandle} on ${platform}. Under IT Rules 3(2)(b), takedown is mandatory within 24–72h. Platform Ticket #${ticketRef || '[Ticket Ref]'} remains unresolved.\n\nComplainant: ${victimName || '[Your Full Name]'}\nAttached: Veridex Forensic Proof PDF & Impersonation URL.\nRequested Relief: Immediate removal of ${fakeHandle}.`;

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(''), 1800);
  };

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      {/* Header & Situation Triage Toggle */}
      <header className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-slate-400/15 pb-5">
        <div className="min-w-0">
          <p className="font-mono text-[11px] uppercase tracking-wider text-[#7DB2FF]">
            Identity &amp; Account Triage Bench
          </p>
          <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-[#E8EEF7] mt-1">
            {t('social.title')}
          </h1>
          <p className="text-xs sm:text-sm text-[#8A94A6] mt-1 leading-relaxed">
            {t('social.subtitle')}
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Account incident type"
          className="grid grid-cols-1 sm:inline-flex items-stretch gap-1 rounded-xl border border-slate-400/20 bg-[#0B1120] p-1 w-full md:w-auto shrink-0"
        >
          <button
            type="button"
            role="tab"
            aria-selected={situation === 'cloned'}
            onClick={() => setSituation('cloned')}
            className={`min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
              situation === 'cloned'
                ? 'bg-[#7DB2FF] text-[#05080F]'
                : 'text-[#C2CBD9] hover:text-[#E8EEF7] hover:bg-white/[0.04]'
            }`}
          >
            <UserX className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{t('social.tabCloned')}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={situation === 'hacked'}
            onClick={() => setSituation('hacked')}
            className={`min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
              situation === 'hacked'
                ? 'bg-[#7DB2FF] text-[#05080F]'
                : 'text-[#C2CBD9] hover:text-[#E8EEF7] hover:bg-white/[0.04]'
            }`}
          >
            <UserCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{t('social.tabHacked')}</span>
          </button>
        </div>
      </header>

      {situation === 'cloned' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
          {/* Step 1: Warn Friends Immediately */}
          <section className="lg:col-span-4 vx-bench-panel p-5 flex flex-col justify-between gap-5">
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-2 border-b border-slate-400/15 pb-3">
                <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#7DB2FF]">
                  {t('social.step1Label')}
                </span>
                <Megaphone className="w-4 h-4 text-[#7DB2FF] shrink-0" aria-hidden="true" />
              </div>

              <div>
                <h2 className="text-base font-semibold text-[#E8EEF7]">{t('social.step1Title')}</h2>
                <p className="text-xs text-[#8A94A6] mt-1 leading-relaxed">{t('social.step1Desc')}</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="block text-[11px] font-medium text-[#8A94A6]">
                  <span>{t('social.platform')}</span>
                  <select
                    value={platform}
                    onChange={(e) => setPlatform(e.target.value as SocialPlatform)}
                    className={FIELD_CLASS}
                  >
                    {(['Instagram', 'WhatsApp', 'Facebook', 'X', 'Telegram'] as SocialPlatform[]).map(
                      (p) => (
                        <option key={p} value={p} className="bg-[#0B1120] text-[#E8EEF7]">
                          {p}
                        </option>
                      )
                    )}
                  </select>
                </label>
                <label className="block text-[11px] font-medium text-[#8A94A6]">
                  <span>{t('social.fakeHandle')}</span>
                  <input
                    type="text"
                    value={fakeHandle}
                    onChange={(e) => setFakeHandle(sanitizePlainInput(e.target.value, 120))}
                    className={`${FIELD_CLASS} font-mono`}
                  />
                </label>
              </div>

              <div className="flex flex-wrap gap-2.5">
                <button
                  type="button"
                  onClick={() => setStoryPreviewUrl(generateStoryAlertPng(fakeHandle, platform))}
                  className="min-h-[44px] flex-1 inline-flex items-center justify-center rounded-lg bg-[#7DB2FF] px-4 py-2 text-xs font-semibold text-[#05080F] hover:bg-[#93C0FF] transition-colors"
                >
                  {t('social.generateStory')}
                </button>
                {storyPreviewUrl && (
                  <a
                    href={sanitizeSafeHref(storyPreviewUrl, { allowBlob: true })}
                    download={`Veridex-Alert-${platform}.png`}
                    className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-400/25 bg-[#05080F] px-3.5 py-2 text-xs font-medium text-[#E8EEF7] hover:border-[#7DB2FF]/60 hover:text-[#7DB2FF] transition-colors"
                  >
                    <Download className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>{t('social.downloadPng')}</span>
                  </a>
                )}
              </div>

              {storyPreviewUrl && (
                <div className="flex items-center gap-3 rounded-xl border border-slate-400/20 bg-[#05080F] p-3">
                  <img
                    src={sanitizeSafeHref(storyPreviewUrl, { allowBlob: true })}
                    alt="Impersonation Story Alert Preview"
                    className="w-12 h-20 object-cover rounded border border-slate-400/25 shrink-0"
                  />
                  <span className="text-xs text-[#C2CBD9] leading-relaxed">
                    {t('social.storyNote')}
                  </span>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => copyText('wa-broadcast', whatsappBroadcast)}
              className="min-h-[44px] w-full inline-flex items-center justify-center gap-2 rounded-lg border border-slate-400/25 bg-[#05080F] px-3.5 py-2.5 text-xs font-semibold text-[#E8EEF7] hover:border-[#7DB2FF]/60 hover:text-[#7DB2FF] transition-colors"
            >
              {copiedId === 'wa-broadcast' ? (
                <Check className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
              ) : (
                <Copy className="w-4 h-4 shrink-0" aria-hidden="true" />
              )}
              <span>{copiedId === 'wa-broadcast' ? t('social.copiedWa') : t('social.copyWa')}</span>
            </button>
          </section>

          {/* Step 2: Certify & Mass-Report Takedown */}
          <section className="lg:col-span-4 vx-bench-panel p-5 flex flex-col justify-between gap-5">
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-2 border-b border-slate-400/15 pb-3">
                <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#7DB2FF]">
                  {t('social.step2Label')}
                </span>
                <FileCheck2 className="w-4 h-4 text-[#7DB2FF] shrink-0" aria-hidden="true" />
              </div>

              <div>
                <h2 className="text-base font-semibold text-[#E8EEF7]">{t('social.step2Title')}</h2>
                <p className="text-xs text-[#8A94A6] mt-1 leading-relaxed">{t('social.step2Desc')}</p>
              </div>

              <div className="space-y-2.5">
                <a
                  href={sanitizeSafeHref(TAKEDOWN_FORMS[platform].url)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="min-h-[44px] w-full inline-flex items-center justify-between gap-2 rounded-lg border border-slate-400/25 bg-[#05080F] px-3.5 py-2.5 text-xs font-semibold text-[#E8EEF7] hover:border-[#7DB2FF]/60 hover:text-[#7DB2FF] transition-colors"
                >
                  <span className="text-left">{TAKEDOWN_FORMS[platform].label}</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>

                <button
                  type="button"
                  onClick={() => copyText('mass-report', massReportGuide)}
                  className="min-h-[44px] w-full inline-flex items-center justify-between gap-2 rounded-lg border border-slate-400/20 bg-[#05080F] px-3.5 py-2.5 text-xs font-medium text-[#C2CBD9] hover:border-[#7DB2FF]/50 hover:text-[#E8EEF7] transition-colors"
                >
                  <span className="text-left">
                    {copiedId === 'mass-report' ? t('social.copiedMass') : t('social.copyMass')}
                  </span>
                  {copiedId === 'mass-report' ? (
                    <Check className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                  ) : (
                    <Copy className="w-4 h-4 shrink-0" aria-hidden="true" />
                  )}
                </button>
              </div>

              <div className="rounded-lg border border-slate-400/15 bg-[#05080F] p-3 font-mono text-[11px] text-[#8A94A6] leading-relaxed whitespace-pre-wrap break-words">
                {massReportGuide}
              </div>
            </div>

            <button
              type="button"
              onClick={onGoToAnalyzer}
              className="min-h-[44px] w-full inline-flex items-center justify-center rounded-lg border border-[#7DB2FF]/45 bg-[#7DB2FF]/10 px-3.5 py-2.5 text-xs font-semibold text-[#7DB2FF] hover:bg-[#7DB2FF]/20 transition-colors"
            >
              {t('social.hashScanner')}
            </button>
          </section>

          {/* Step 3: Statutory GAC & Cybercrime Escalation */}
          <section className="lg:col-span-4 vx-bench-panel p-5 flex flex-col justify-between gap-4">
            <div className="space-y-3.5">
              <div className="flex items-center justify-between gap-2 border-b border-slate-400/15 pb-3">
                <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#FCA5A5]">
                  {t('social.step3Label')}
                </span>
                <Scale className="w-4 h-4 text-[#FCA5A5] shrink-0" aria-hidden="true" />
              </div>

              <div>
                <h2 className="text-base font-semibold text-[#E8EEF7]">{t('social.step3Title')}</h2>
                <p className="text-xs text-[#8A94A6] mt-1 leading-relaxed">{t('social.step3Desc')}</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <input
                  type="text"
                  aria-label={t('social.yourName')}
                  placeholder={t('social.yourName')}
                  value={victimName}
                  onChange={(e) => setVictimName(sanitizePlainInput(e.target.value, 120))}
                  className="min-h-[44px] w-full rounded-lg border border-slate-400/20 bg-[#05080F] px-3 py-2 text-xs text-[#E8EEF7] placeholder:text-[#64748B] focus:border-[#7DB2FF] focus:outline-none focus:ring-2 focus:ring-[#7DB2FF]/25"
                />
                <input
                  type="text"
                  aria-label={t('social.ticketRef')}
                  placeholder={t('social.ticketRef')}
                  value={ticketRef}
                  onChange={(e) => setTicketRef(sanitizePlainInput(e.target.value, 120))}
                  className="min-h-[44px] w-full rounded-lg border border-slate-400/20 bg-[#05080F] px-3 py-2 font-mono text-xs text-[#E8EEF7] placeholder:text-[#64748B] focus:border-[#7DB2FF] focus:outline-none focus:ring-2 focus:ring-[#7DB2FF]/25"
                />
              </div>

              {/* Light Case-File Document Sheet (#E9EDF3) for Statutory Appeal Draft */}
              <div className="vx-casefile-sheet overflow-hidden">
                <div className="flex items-center justify-between gap-2 border-b border-[#101828]/15 px-3 py-2 bg-[#E2E7F0]">
                  <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#344054]">
                    <FileText className="w-3 h-3 text-[#1D5FBF] shrink-0" aria-hidden="true" />
                    <span>IT Rules 3(2)(b) Draft</span>
                  </span>
                  <span className="font-mono text-[10px] text-[#1D5FBF]">gac.gov.in</span>
                </div>
                <pre className="whitespace-pre-wrap break-words p-3 font-sans text-xs text-[#101828] max-h-40 overflow-y-auto leading-relaxed">
                  {gacAppealDraft}
                </pre>
              </div>
            </div>

            <div className="space-y-2.5">
              <button
                type="button"
                onClick={() => copyText('gac-appeal', gacAppealDraft)}
                className="min-h-[44px] w-full inline-flex items-center justify-center gap-2 rounded-lg border border-slate-400/25 bg-[#05080F] px-3.5 py-2 text-xs font-semibold text-[#E8EEF7] hover:border-[#7DB2FF]/60 hover:text-[#7DB2FF] transition-colors"
              >
                {copiedId === 'gac-appeal' ? (
                  <Check className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                ) : (
                  <Copy className="w-4 h-4 shrink-0" aria-hidden="true" />
                )}
                <span>{copiedId === 'gac-appeal' ? t('social.copiedGac') : t('social.copyGac')}</span>
              </button>

              <div className="grid grid-cols-2 gap-2.5">
                <a
                  href="https://gac.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-400/25 bg-[#05080F] px-3 py-2 text-xs font-semibold text-[#E8EEF7] hover:border-[#7DB2FF]/60 hover:text-[#7DB2FF] transition-colors"
                >
                  <span>gac.gov.in</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>
                <a
                  href="https://cybercrime.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#B3122F] px-3 py-2 text-xs font-semibold text-white hover:bg-[#960F27] transition-colors"
                >
                  <span>Cybercrime</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>
              </div>
            </div>
          </section>
        </div>
      ) : (
        /* Hacked Account & WhatsApp GhostPairing 3-Step Forensic Bench */
        <div className="grid grid-cols-1 md:grid-cols-3 gap-5 items-stretch">
          <section className="vx-bench-panel p-5 flex flex-col justify-between gap-4">
            <div className="space-y-3.5">
              <div className="border-b border-slate-400/15 pb-3">
                <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#7DB2FF]">
                  {t('social.hackStep1Label')}
                </span>
              </div>
              <div>
                <h2 className="text-base font-semibold text-[#E8EEF7]">{t('social.hackStep1Title')}</h2>
                <p className="text-xs text-[#8A94A6] mt-1 leading-relaxed">{t('social.hackStep1Desc')}</p>
              </div>
              <div className="space-y-2.5 pt-1">
                {[
                  { label: 'instagram.com/hacked (Video Selfie)', url: 'https://www.instagram.com/hacked/' },
                  { label: 'facebook.com/hacked', url: 'https://www.facebook.com/hacked' },
                  { label: 'Google Account Recovery', url: 'https://accounts.google.com/signin/recovery' },
                ].map((portal) => (
                  <a
                    key={portal.label}
                    href={sanitizeSafeHref(portal.url)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="min-h-[44px] flex items-center justify-between gap-2 rounded-lg border border-slate-400/20 bg-[#05080F] px-3.5 py-2.5 text-xs font-medium text-[#E8EEF7] hover:border-[#7DB2FF]/60 hover:text-[#7DB2FF] transition-colors"
                  >
                    <span>{portal.label}</span>
                    <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  </a>
                ))}
              </div>
            </div>
          </section>

          <section className="vx-bench-panel p-5 space-y-3.5">
            <div className="border-b border-slate-400/15 pb-3">
              <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-amber-300">
                {t('social.hackStep2Label')}
              </span>
            </div>
            <div>
              <h2 className="text-base font-semibold text-[#E8EEF7]">{t('social.hackStep2Title')}</h2>
              <p className="text-xs text-[#8A94A6] mt-1 leading-relaxed">{t('social.hackStep2Desc')}</p>
            </div>
            <ol className="space-y-2.5 pt-1">
              {[
                t('social.hackStep2List1'),
                t('social.hackStep2List2'),
                t('social.hackStep2List3'),
                t('social.hackStep2List4'),
              ].map((stepText, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-2.5 rounded-lg border border-slate-400/15 bg-[#05080F] p-3 text-xs text-[#C2CBD9] leading-relaxed"
                >
                  <span className="font-mono font-semibold text-amber-300 tabular-nums shrink-0">
                    0{idx + 1}
                  </span>
                  <span>{stepText}</span>
                </li>
              ))}
            </ol>
          </section>

          <section className="vx-bench-panel border-[#F43F5E]/35 p-5 flex flex-col justify-between gap-5">
            <div className="space-y-3.5">
              <div className="flex items-center gap-2 border-b border-[#F43F5E]/25 pb-3 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#FCA5A5]">
                <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{t('social.hackStep3Label')}</span>
              </div>
              <div>
                <h2 className="text-base font-semibold text-[#E8EEF7]">{t('social.hackStep3Title')}</h2>
                <p className="text-xs text-[#C2CBD9] mt-1 leading-relaxed">{t('social.hackStep3Desc')}</p>
              </div>
            </div>

            <div className="space-y-2.5">
              <a
                href="tel:1930"
                className="min-h-[44px] w-full flex items-center justify-center gap-2 rounded-lg bg-[#B3122F] px-4 py-2.5 text-xs font-semibold text-white hover:bg-[#960F27] transition-colors"
              >
                <PhoneCall className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{t('social.dial1930')}</span>
              </a>
              <button
                type="button"
                onClick={onGoToBankFreeze}
                className="min-h-[44px] w-full rounded-lg border border-[#7DB2FF]/45 bg-[#7DB2FF]/10 px-4 py-2.5 text-xs font-semibold text-[#7DB2FF] hover:bg-[#7DB2FF]/20 transition-colors"
              >
                {t('social.draftFreeze')}
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
