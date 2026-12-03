import React, { useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  FileCheck2,
  Megaphone,
  PhoneCall,
  Scale,
  ShieldAlert,
  UserCheck,
  UserX,
} from 'lucide-react';
import { generateStoryAlertPng } from '../utils/forensics';
import { sanitizePlainInput, sanitizeSafeHref } from '../utils/urlSanitizer';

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

export const SocialShieldView: React.FC<SocialShieldViewProps> = ({
  onGoToAnalyzer,
  onGoToBankFreeze,
}) => {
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
      {/* Header & Situation Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white">Social Account Recovery</h1>
          <p className="text-xs text-slate-400 mt-1">
            Practical steps to take back hacked accounts or get fake profiles removed.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-xl border border-white/10 bg-[#0B132B] p-1">
          <button
            type="button"
            onClick={() => setSituation('cloned')}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap ${
              situation === 'cloned'
                ? 'bg-[#00F0FF] text-[#060B19]'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            <UserX className="w-3.5 h-3.5" aria-hidden="true" />
            Fake / Cloned Account
          </button>
          <button
            type="button"
            onClick={() => setSituation('hacked')}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap ${
              situation === 'hacked'
                ? 'bg-[#00F0FF] text-[#060B19]'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            <UserCheck className="w-3.5 h-3.5" aria-hidden="true" />
            Hacked / WhatsApp Hijack
          </button>
        </div>
      </div>

      {situation === 'cloned' ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 items-stretch">
          {/* Step 1: Warn Friends Immediately */}
          <section className="hud-card rounded-2xl p-5 flex flex-col justify-between gap-4">
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-mono font-bold text-[#00F0FF]">STEP 1</span>
                <Megaphone className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-base font-bold text-white">Warn Friends Right Away</h2>
                <p className="text-xs text-slate-400 mt-1">
                  Let people know before anyone sends UPI money thinking the fake profile is you.
                </p>
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <label className="block text-[11px] text-slate-400">
                  Platform
                  <select
                    value={platform}
                    onChange={(e) => setPlatform(e.target.value as SocialPlatform)}
                    className="mt-1 w-full rounded-lg hud-input px-2.5 py-2 text-xs"
                  >
                    {(['Instagram', 'WhatsApp', 'Facebook', 'X', 'Telegram'] as SocialPlatform[]).map(
                      (p) => (
                        <option key={p} value={p}>
                          {p}
                        </option>
                      )
                    )}
                  </select>
                </label>
                <label className="block text-[11px] text-slate-400">
                  Fake Handle
                  <input
                    type="text"
                    value={fakeHandle}
                    onChange={(e) => setFakeHandle(sanitizePlainInput(e.target.value, 120))}
                    className="mt-1 w-full rounded-lg hud-input px-2.5 py-2 text-xs"
                  />
                </label>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => setStoryPreviewUrl(generateStoryAlertPng(fakeHandle, platform))}
                  className="rounded-lg bg-[#00F0FF] px-3.5 py-2 text-xs font-bold text-[#060B19] hover:bg-[#47f4ff] transition-colors"
                >
                  Generate Story Alert Card
                </button>
                {storyPreviewUrl && (
                  <a
                    href={sanitizeSafeHref(storyPreviewUrl, { allowBlob: true })}
                    download={`Veridex-Alert-${platform}.png`}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-3 py-2 text-xs font-medium text-white hover:border-[#00F0FF]/50"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    Download PNG
                  </a>
                )}
              </div>

              {storyPreviewUrl && (
                <div className="flex items-center gap-3 rounded-xl border border-white/10 bg-[#060B19]/70 p-2.5">
                  <img
                    src={sanitizeSafeHref(storyPreviewUrl, { allowBlob: true })}
                    alt="Impersonation Story Alert Preview"
                    className="w-12 h-20 object-cover rounded border border-white/15"
                  />
                  <span className="text-[11px] text-slate-300">
                    1080×1920 warning card ready for Instagram / WhatsApp Status.
                  </span>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => copyText('wa-broadcast', whatsappBroadcast)}
              className="w-full inline-flex items-center justify-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3.5 py-2.5 text-xs font-semibold text-white hover:border-[#00F0FF]/50 hover:text-[#00F0FF] transition-colors"
            >
              {copiedId === 'wa-broadcast' ? (
                <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              ) : (
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              {copiedId === 'wa-broadcast' ? 'Copied Broadcast Warning' : 'Copy WhatsApp Broadcast Warning'}
            </button>
          </section>

          {/* Step 2: Certify & Mass-Report Takedown */}
          <section className="hud-card rounded-2xl p-5 flex flex-col justify-between gap-4">
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-mono font-bold text-[#00F0FF]">STEP 2</span>
                <FileCheck2 className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-base font-bold text-white">Report &amp; Request Removal</h2>
                <p className="text-xs text-slate-400 mt-1">
                  Use the platform’s official report links—these work even if the scammer blocked you.
                </p>
              </div>

              <div className="space-y-2.5">
                <a
                  href={sanitizeSafeHref(TAKEDOWN_FORMS[platform].url)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="w-full inline-flex items-center justify-between rounded-xl bg-white/10 border border-white/15 px-3.5 py-2.5 text-xs font-bold text-white hover:border-[#00F0FF]/60 hover:text-[#00F0FF] transition-colors"
                >
                  <span>{TAKEDOWN_FORMS[platform].label}</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </a>

                <button
                  type="button"
                  onClick={() => copyText('mass-report', massReportGuide)}
                  className="w-full inline-flex items-center justify-between rounded-xl border border-white/12 bg-[#060B19]/60 px-3.5 py-2.5 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/40"
                >
                  <span>
                    {copiedId === 'mass-report'
                      ? 'Copied 3-Tap Friend Guide'
                      : 'Copy 3-Tap Friend Mass-Report Guide'}
                  </span>
                  <Copy className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                </button>
              </div>
            </div>

            <button
              type="button"
              onClick={onGoToAnalyzer}
              className="w-full rounded-xl border border-[#00F0FF]/35 bg-[#00F0FF]/10 px-3.5 py-2.5 text-xs font-semibold text-[#00F0FF] hover:bg-[#00F0FF]/20 transition-colors"
            >
              Hash Morphed Photos in Scanner →
            </button>
          </section>

          {/* Step 3: Statutory GAC & Cybercrime Escalation */}
          <section className="hud-card rounded-2xl p-5 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-mono font-bold text-[#FF2E63]">STEP 3</span>
                <Scale className="w-4 h-4 text-[#FF2E63]" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-base font-bold text-white">Escalate if They Don&apos;t Respond</h2>
                <p className="text-xs text-slate-400 mt-1">
                  If the platform hasn’t acted in 24–72 hours, file an official appeal under IT Rules.
                </p>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  placeholder="Your Name"
                  value={victimName}
                  onChange={(e) => setVictimName(sanitizePlainInput(e.target.value, 120))}
                  className="rounded-lg hud-input px-2.5 py-2 text-xs"
                />
                <input
                  type="text"
                  placeholder="Ticket Ref #"
                  value={ticketRef}
                  onChange={(e) => setTicketRef(sanitizePlainInput(e.target.value, 120))}
                  className="rounded-lg hud-input px-2.5 py-2 text-xs"
                />
              </div>

              <pre className="whitespace-pre-wrap rounded-xl border border-white/10 bg-[#060B19]/75 p-3 font-sans text-[11px] text-slate-300 max-h-32 overflow-y-auto">
                {gacAppealDraft}
              </pre>
            </div>

            <div className="space-y-2">
              <button
                type="button"
                onClick={() => copyText('gac-appeal', gacAppealDraft)}
                className="w-full inline-flex items-center justify-center gap-1.5 rounded-xl bg-white/10 border border-white/15 px-3 py-2 text-xs font-semibold text-white hover:border-[#00F0FF]/50"
              >
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                {copiedId === 'gac-appeal' ? 'Copied GAC Appeal' : 'Copy GAC Escalation Appeal'}
              </button>
              <div className="grid grid-cols-2 gap-2">
                <a
                  href="https://gac.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-center gap-1 rounded-lg border border-white/12 bg-white/5 px-2.5 py-2 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/50"
                >
                  <span>gac.gov.in</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
                <a
                  href="https://cybercrime.gov.in/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-center gap-1 rounded-lg bg-[#FF2E63] px-2.5 py-2 text-xs font-bold text-white hover:bg-[#e11d52]"
                >
                  <span>Cybercrime</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              </div>
            </div>
          </section>
        </div>
      ) : (
        /* Hacked Account & WhatsApp GhostPairing 3-Step Wizard */
        <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
          <section className="hud-card rounded-2xl p-5 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <span className="text-xs font-mono font-bold text-[#00F0FF]">STEP 1 · RECOVER</span>
              <h2 className="text-base font-bold text-white">Use Official Account Recovery</h2>
              <p className="text-xs text-slate-400">
                Never pay random &ldquo;recovery agents&rdquo; online. Use only the real platform links below:
              </p>
              <div className="space-y-2">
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
                    className="flex items-center justify-between rounded-xl border border-white/12 bg-[#060B19]/65 px-3.5 py-2.5 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/50 hover:text-[#00F0FF] transition-colors"
                  >
                    <span>{portal.label}</span>
                    <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  </a>
                ))}
              </div>
            </div>
          </section>

          <section className="hud-card rounded-2xl p-5 space-y-3">
            <span className="text-xs font-mono font-bold text-amber-400">STEP 2 · LINKED DEVICES</span>
            <h2 className="text-base font-bold text-white">Log Out Hidden Devices</h2>
            <p className="text-xs text-slate-400">
              Scammers can sneak in through WhatsApp Web QR codes without touching your SIM card:
            </p>
            <ol className="space-y-2 text-xs text-slate-300 list-decimal pl-4">
              <li>Open WhatsApp → <strong className="text-white">Settings → Linked Devices</strong>.</li>
              <li>Log out every unfamiliar Chrome, Windows, or macOS session.</li>
              <li>Turn on <strong className="text-white">Two-Step Verification PIN</strong> under Account.</li>
              <li>If locked out, re-register via SMS OTP to force-disconnect the hijack.</li>
            </ol>
          </section>

          <section className="hud-card rounded-2xl border-[#FF2E63]/35 bg-[#1B0B1A]/60 p-5 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-center gap-1.5 text-xs font-mono font-bold text-[#FF2E63]">
                <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                <span>STEP 3 · CONTAIN LOSS</span>
              </div>
              <h2 className="text-base font-bold text-white">Friend Sent Money?</h2>
              <p className="text-xs text-slate-300">
                If a contact transferred UPI funds to the hijacker, trigger Golden Hour bank freezing immediately.
              </p>
            </div>
            <div className="space-y-2">
              <a
                href="tel:1930"
                className="flex items-center justify-center gap-2 rounded-xl bg-[#FF2E63] px-3.5 py-2.5 text-xs font-bold text-white hover:bg-[#e11d52]"
              >
                <PhoneCall className="w-3.5 h-3.5" aria-hidden="true" />
                Dial 1930 Immediately
              </a>
              <button
                type="button"
                onClick={onGoToBankFreeze}
                className="w-full rounded-xl border border-white/15 bg-white/5 px-3.5 py-2.5 text-xs font-semibold text-white hover:border-[#00F0FF]/50 hover:text-[#00F0FF]"
              >
                Draft Bank Freeze Email →
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
