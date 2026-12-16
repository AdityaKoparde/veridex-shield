import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  FileText,
  Globe,
  Landmark,
  Layers,
  Link2,
  Mail,
  MessageSquareWarning,
  PhoneCall,
  ScanText,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import { createWorker } from 'tesseract.js';
import {
  BANK_NODAL_OFFICERS,
  VIRAL_REFERRAL_TIERS,
  type ViralReferralTier,
} from '../data/veridexData';
import {
  RESOLUTION_BLUEPRINTS,
  parseDomainParts,
  parsePaymentScreenshotText,
  parseUrlIndicator,
  type ParsedUrlIndicator,
  type ScamTaxonomyId,
  type ThreatVerdict,
} from '../utils/scamEngine';
import {
  buildBankFreezeMailto,
  buildChargebackLetter,
  buildRegistrarAbuseEmail,
} from '../utils/forensics';
import { sanitizePlainInput, sanitizeSafeHref } from '../utils/urlSanitizer';
import { useLanguage } from '../contexts/LanguageContext';

interface WhoisLookupResult {
  checked: boolean;
  provider: 'Domain Age Radar' | 'Domain Fallback Engine' | 'ICANN RDAP' | 'Heuristic';
  domain: string | null;
  domainAgeDays: number | null;
  isFreshDomain: boolean;
  createdDate: string | null;
  registrarName: string | null;
  abuseEmail: string | null;
  status: string;
  safeBrowsing?: { checked: boolean; flaggedUrls: string[]; status: string } | null;
  urlAnalysis?: ParsedUrlIndicator | null;
  deterministicScore?: number;
  deterministicVerdict?: ThreatVerdict;
  deterministicReasons?: string[];
}

const MATRIX_CATEGORIES: ScamTaxonomyId[] = [
  'deepfake_sextortion',
  'voice_clone_digital_arrest',
  'upi_phishing_bank_fraud',
  'fake_loan_apk',
  'fake_ecommerce_crypto_task',
];

const UPI_AUTOPAY_GUIDES: Record<'gpay' | 'phonepe' | 'paytm', { label: string; steps: string[] }> = {
  gpay: {
    label: 'Google Pay',
    steps: [
      'Open Google Pay -> tap Profile Photo (top-right).',
      'Tap "Autopay" -> inspect active or pending mandates.',
      'Select unfamiliar mandate -> tap "Cancel autopay" + UPI PIN.',
    ],
  },
  phonepe: {
    label: 'PhonePe',
    steps: [
      'Open PhonePe -> Profile Icon -> "Payment Management".',
      'Tap "Autopay" to view all debit mandates.',
      'Select suspicious mandate -> tap "Revoke / Delete Autopay".',
    ],
  },
  paytm: {
    label: 'Paytm',
    steps: [
      'Open Paytm -> Profile -> "UPI & Payment Settings".',
      'Scroll to "UPI Automatic Payments".',
      'Tap unauthorized merchant -> "Cancel Automatic Payment".',
    ],
  },
};

const INPUT_CLASS =
  'mt-1.5 min-h-[44px] w-full rounded-lg border border-slate-400/20 bg-[#05080F] px-3 py-2 text-xs text-[#E8EEF7] placeholder:text-[#64748B] focus:border-[#7DB2FF] focus:outline-none focus:ring-2 focus:ring-[#7DB2FF]/25 transition-colors';

export const LinkKillerAndMatrixView: React.FC<{ initialStep?: 1 | 2 | 3 }> = ({
  initialStep = 1,
}) => {
  const { t } = useLanguage();
  const [wizardStep, setWizardStep] = useState<1 | 2 | 3>(initialStep);
  useEffect(() => {
    setWizardStep(initialStep);
  }, [initialStep]);
  const [selectedTier, setSelectedTier] = useState<ViralReferralTier['id']>('before_caught');
  const [suspiciousUrl, setSuspiciousUrl] = useState('https://bviac.buzz/LCZvU/in-en?11122797&s=wa');
  const [copiedId, setCopiedId] = useState('');
  const [whoisLoading, setWhoisLoading] = useState(false);
  const [whoisData, setWhoisData] = useState<WhoisLookupResult | null>(null);
  const [upiTab, setUpiTab] = useState<'gpay' | 'phonepe' | 'paytm'>('gpay');

  // OCR & Bank Freeze State
  const [ocrStatus, setOcrStatus] = useState('');
  const [ocrLoading, setOcrLoading] = useState(false);
  const [selectedBankIdx, setSelectedBankIdx] = useState(0);
  const [victimName, setVictimName] = useState('');
  const [accountLast4, setAccountLast4] = useState('');
  const [utr, setUtr] = useState('');
  const [amountInr, setAmountInr] = useState('');
  const [txnDate, setTxnDate] = useState('');
  const [scammerUpiOrLink, setScammerUpiOrLink] = useState('');
  const [merchantName, setMerchantName] = useState('');
  const [letterMode, setLetterMode] = useState<'bank' | 'chargeback'>('bank');

  const activeTier =
    VIRAL_REFERRAL_TIERS.find((tier) => tier.id === selectedTier) || VIRAL_REFERRAL_TIERS[0];

  const parsedDomain = (() => {
    try {
      return new URL(
        /^https?:\/\//i.test(suspiciousUrl) ? suspiciousUrl : `https://${suspiciousUrl}`
      ).hostname;
    } catch {
      return suspiciousUrl;
    }
  })();

  const instantUrlCheck = suspiciousUrl.trim()
    ? parseUrlIndicator(suspiciousUrl.trim()).indicator
    : null;

  const targetRootDomain =
    whoisData?.domain ||
    instantUrlCheck?.registrableDomain ||
    parseDomainParts(parsedDomain).registrableDomain ||
    parsedDomain;

  const dissectedUrl = (() => {
    const raw = suspiciousUrl.trim();
    if (!raw) return null;
    try {
      const normalized = /^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(raw) ? raw : `https://${raw}`;
      const parsed = new URL(normalized);
      const parts = parseDomainParts(parsed.hostname);
      const registrable =
        instantUrlCheck?.registrableDomain || parts.registrableDomain || parsed.hostname;
      const subdomain = instantUrlCheck?.subdomain || parts.subdomain || '(none)';
      const pathWithQuery = `${parsed.pathname || '/'}${parsed.search || ''}${parsed.hash || ''}`;
      return {
        protocol: parsed.protocol || 'https:',
        subdomain,
        domain: registrable,
        path: pathWithQuery || '/',
      };
    } catch {
      return {
        protocol: 'invalid:',
        subdomain: '(none)',
        domain: parsedDomain || raw,
        path: '/',
      };
    }
  })();

  const registrarEmail = buildRegistrarAbuseEmail(
    suspiciousUrl,
    targetRootDomain,
    whoisData
      ? {
          registrarName: whoisData.registrarName,
          abuseEmail: whoisData.abuseEmail,
          domainAgeDays: whoisData.domainAgeDays,
        }
      : undefined
  );
  const selectedBank = BANK_NODAL_OFFICERS[selectedBankIdx] || BANK_NODAL_OFFICERS[0];
  const bankEmail = buildBankFreezeMailto({
    bank: selectedBank,
    victimName,
    accountLast4,
    utr,
    amountInr,
    txnDate,
    scammerUpiOrLink,
  });
  const chargebackLetter = buildChargebackLetter({
    cardLast4: accountLast4,
    merchantName,
    domain: parsedDomain,
    amountInr,
    txnDate,
    utr,
  });

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(''), 1800);
  };

  const handleWhoisLookup = async () => {
    if (!suspiciousUrl.trim()) return;
    setWhoisLoading(true);
    try {
      const resp = await fetch('/api/whois-lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ urlOrDomain: suspiciousUrl.trim() }),
      });
      if (resp.ok) {
        const json = (await resp.json()) as WhoisLookupResult;
        setWhoisData(json);
      }
    } catch {
      setWhoisData({
        checked: false,
        provider: 'Heuristic',
        domain: parsedDomain,
        domainAgeDays: null,
        isFreshDomain: false,
        createdDate: null,
        registrarName: null,
        abuseEmail: null,
        status: 'WHOIS unreachable; local registrar draft ready.',
      });
    } finally {
      setWhoisLoading(false);
    }
  };

  const handleOcrUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setOcrLoading(true);
    setOcrStatus('Extracting UTR & amount locally in volatile browser RAM...');

    try {
      const worker = await createWorker('eng');
      const { data } = await worker.recognize(file);
      await worker.terminate();

      const extracted = parsePaymentScreenshotText(data.text || '');
      if (extracted.utr) setUtr(extracted.utr);
      if (extracted.amountInr) setAmountInr(extracted.amountInr);
      if (extracted.date) setTxnDate(extracted.date);
      if (extracted.upiId) setScammerUpiOrLink(extracted.upiId);

      if (extracted.utr || extracted.upiId || extracted.amountInr) {
        setOcrStatus('Extracted fields locally into your Bank Freeze draft.');
      } else {
        const reader = new FileReader();
        reader.onload = async () => {
          if (typeof reader.result !== 'string') return;
          try {
            const resp = await fetch('/api/ocr', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ imageBase64: reader.result, imageMimeType: file.type }),
            });
            if (resp.ok) {
              const aiOcr = (await resp.json()) as {
                utr?: string;
                amountInr?: string;
                date?: string;
                upiId?: string;
              };
              if (aiOcr.utr) setUtr(aiOcr.utr);
              if (aiOcr.amountInr) setAmountInr(aiOcr.amountInr);
              if (aiOcr.date) setTxnDate(aiOcr.date);
              if (aiOcr.upiId) setScammerUpiOrLink(aiOcr.upiId);
              setOcrStatus('Extracted fields via multimodal OCR into complaint generator.');
            } else {
              setOcrStatus('OCR finished; verify or enter UTR/amount manually.');
            }
          } catch {
            setOcrStatus('OCR finished locally; enter unclear fields manually.');
          }
        };
        reader.readAsDataURL(file);
      }
    } catch {
      setOcrStatus('Could not read image automatically; please enter UTR and amount.');
    } finally {
      setOcrLoading(false);
    }
  };

  const renderUpiAutoPayBox = () => (
    <div className="rounded-xl border border-slate-400/20 bg-[#05080F] p-4 space-y-3">
      <div className="space-y-2.5">
        <div>
          <div className="text-xs font-semibold text-[#E8EEF7]">Cancel UPI AutoPay Mandates</div>
          <p className="text-[11px] text-[#8A94A6] mt-0.5 leading-relaxed">
            Revoke recurring debit permissions inside your UPI app immediately.
          </p>
        </div>
        <div
          role="tablist"
          aria-label="UPI app selection"
          className="grid grid-cols-3 gap-1 rounded-lg bg-[#0B1120] p-1 border border-slate-400/20"
        >
          {(['gpay', 'phonepe', 'paytm'] as const).map((app) => (
            <button
              key={app}
              type="button"
              role="tab"
              aria-selected={upiTab === app}
              onClick={() => setUpiTab(app)}
              className={`min-h-[44px] px-2.5 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap ${
                upiTab === app
                  ? 'bg-[#7DB2FF] text-[#05080F]'
                  : 'text-[#C2CBD9] hover:text-[#E8EEF7]'
              }`}
            >
              {UPI_AUTOPAY_GUIDES[app].label}
            </button>
          ))}
        </div>
      </div>
      <ol className="space-y-1.5 text-xs text-[#C2CBD9]">
        {UPI_AUTOPAY_GUIDES[upiTab].steps.map((stepLine, idx) => (
          <li key={idx} className="flex items-start gap-2 leading-relaxed">
            <span className="font-mono text-[#7DB2FF] tabular-nums shrink-0">0{idx + 1}</span>
            <span>{stepLine}</span>
          </li>
        ))}
      </ol>
    </div>
  );

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      {/* Header + 3-Step Wizard Navigation */}
      <header className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-400/15 pb-5">
        <div className="min-w-0">
          <p className="font-mono text-[11px] uppercase tracking-wider text-[#7DB2FF]">
            Takedown &amp; Financial Recovery Bench
          </p>
          <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-[#E8EEF7] mt-1">
            {t('matrix.title')}
          </h1>
          <p className="text-xs sm:text-sm text-[#8A94A6] mt-1 leading-relaxed">
            {t('matrix.subtitle')}
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Link Killer wizard steps"
          className="grid grid-cols-1 sm:grid-cols-3 lg:inline-flex gap-1.5 rounded-xl border border-slate-400/20 bg-[#0B1120] p-1 w-full lg:w-auto shrink-0"
        >
          {[
            { step: 1 as const, label: t('matrix.step1'), icon: Link2 },
            { step: 2 as const, label: t('matrix.step2'), icon: Landmark },
            { step: 3 as const, label: t('matrix.step3'), icon: Layers },
          ].map(({ step, label, icon: Icon }) => (
            <button
              key={step}
              type="button"
              role="tab"
              aria-selected={wizardStep === step}
              onClick={() => setWizardStep(step)}
              className={`min-h-[44px] inline-flex items-center justify-start sm:justify-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors ${
                wizardStep === step
                  ? 'bg-[#7DB2FF] text-[#05080F]'
                  : 'text-[#C2CBD9] hover:text-[#E8EEF7] hover:bg-white/[0.04]'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{label}</span>
            </button>
          ))}
        </div>
      </header>

      {/* STEP 1: Viral WhatsApp Referral Takedown & WHOIS/Registrar Abuse */}
      {wizardStep === 1 && (
        <div className="space-y-5">
          {/* URL Dissection & Live WHOIS / RDAP Inspector */}
          <section className="vx-bench-panel p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
              <div className="flex-1 min-w-0">
                <label
                  htmlFor="link-killer-url"
                  className="block text-xs font-semibold text-[#C2CBD9]"
                >
                  {t('matrix.urlLabel')}
                </label>
                <input
                  id="link-killer-url"
                  type="text"
                  value={suspiciousUrl}
                  onChange={(e) => setSuspiciousUrl(sanitizePlainInput(e.target.value, 1000))}
                  className={`${INPUT_CLASS} font-mono`}
                />
              </div>
              <button
                type="button"
                disabled={whoisLoading}
                onClick={handleWhoisLookup}
                className="min-h-[44px] inline-flex items-center justify-center gap-2 rounded-lg bg-[#7DB2FF] px-4 py-2.5 text-xs font-semibold text-[#05080F] hover:bg-[#93C0FF] disabled:opacity-60 transition-colors whitespace-nowrap shrink-0"
              >
                <Globe className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{whoisLoading ? t('matrix.whoisChecking') : t('matrix.whoisCta')}</span>
              </button>
            </div>

            {/* Dissected URL Parts (protocol, subdomain, domain, path) */}
            {dissectedUrl && (
              <div
                aria-label="Dissected URL components"
                className="grid grid-cols-2 lg:grid-cols-4 gap-2.5"
              >
                <div className="rounded-lg border border-slate-400/15 bg-[#05080F] px-3 py-2.5 min-w-0">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#8A94A6]">
                    Protocol
                  </div>
                  <div className="font-mono text-xs font-semibold text-[#E8EEF7] mt-1 break-all tabular-nums">
                    {dissectedUrl.protocol}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-400/15 bg-[#05080F] px-3 py-2.5 min-w-0">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#8A94A6]">
                    Subdomain
                  </div>
                  <div className="font-mono text-xs font-semibold text-[#C2CBD9] mt-1 break-all">
                    {dissectedUrl.subdomain}
                  </div>
                </div>
                <div className="rounded-lg border border-[#7DB2FF]/35 bg-[#05080F] px-3 py-2.5 min-w-0">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#8A94A6]">
                    Domain
                  </div>
                  <div className="font-mono text-xs font-semibold text-[#7DB2FF] mt-1 break-all">
                    {dissectedUrl.domain}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-400/15 bg-[#05080F] px-3 py-2.5 min-w-0">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#8A94A6]">
                    Path
                  </div>
                  <div className="font-mono text-xs text-[#C2CBD9] mt-1 break-all tabular-nums">
                    {dissectedUrl.path}
                  </div>
                </div>
              </div>
            )}

            {/* Instant Heuristic Flags */}
            {instantUrlCheck && (
              <div
                className={`rounded-xl border px-4 py-3 text-xs space-y-1.5 ${
                  instantUrlCheck.isCriticalSpoof ||
                  instantUrlCheck.hasCredentialSpoofing ||
                  instantUrlCheck.hasOpenRedirect
                    ? 'border-[#F43F5E]/45 bg-[#B3122F]/15 text-[#F1F5F9]'
                    : instantUrlCheck.isShortener || instantUrlCheck.suspiciousTld
                      ? 'border-amber-400/35 bg-amber-950/20 text-[#F1F5F9]'
                      : 'border-slate-400/15 bg-[#05080F] text-[#C2CBD9]'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-mono text-[#E8EEF7] flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
                    <span className="break-all">
                      Registrable Root:{' '}
                      <strong className="text-[#7DB2FF]">
                        {instantUrlCheck.registrableDomain || parsedDomain}
                      </strong>
                    </span>
                    {instantUrlCheck.publicSuffix && (
                      <span className="text-[#8A94A6]">Suffix: .{instantUrlCheck.publicSuffix}</span>
                    )}
                    {instantUrlCheck.subdomain && (
                      <span className="text-[#8A94A6] break-all">
                        Subdomain: {instantUrlCheck.subdomain}
                      </span>
                    )}
                  </div>
                  {instantUrlCheck.isCriticalSpoof && (
                    <span className="rounded border border-[#F43F5E]/50 bg-[#B3122F]/25 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#FCA5A5]">
                      Critical Brand Spoof
                    </span>
                  )}
                </div>
                {instantUrlCheck.decodedDomain &&
                  instantUrlCheck.decodedDomain !== instantUrlCheck.domain && (
                    <div className="font-mono text-[11px] text-amber-300 break-all">
                      Decoded Punycode / IDN Host: {instantUrlCheck.decodedDomain}
                    </div>
                  )}
                {instantUrlCheck.flags.length > 0 && (
                  <div className="text-[11px] text-[#E8EEF7] leading-relaxed">
                    {instantUrlCheck.flags.join(' · ')}
                  </div>
                )}
              </div>
            )}

            {/* Live WHOIS / RDAP Telemetry */}
            {whoisData && (
              <div
                className={`rounded-xl border px-4 py-3.5 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                  whoisData.isFreshDomain ||
                  whoisData.deterministicVerdict === 'Potentially Fraudulent' ||
                  whoisData.safeBrowsing?.flaggedUrls?.length
                    ? 'border-[#F43F5E]/45 bg-[#B3122F]/15 text-[#F1F5F9]'
                    : 'border-slate-400/20 bg-[#05080F] text-[#E8EEF7]'
                }`}
              >
                <div className="space-y-1.5 min-w-0">
                  <div className="font-semibold text-[#E8EEF7]">
                    {whoisData.status}{' '}
                    <span className="font-mono text-[#7DB2FF]">({whoisData.provider})</span>
                  </div>
                  <div className="text-[#C2CBD9] flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums">
                    <span className="break-all">
                      Root: <strong className="text-[#E8EEF7]">{whoisData.domain || targetRootDomain}</strong>
                    </span>
                    {whoisData.createdDate && (
                      <span>Created: {whoisData.createdDate.slice(0, 10)}</span>
                    )}
                    {typeof whoisData.domainAgeDays === 'number' && (
                      <span>Age: {whoisData.domainAgeDays}d</span>
                    )}
                    {whoisData.registrarName && (
                      <span className="break-all">Registrar: {whoisData.registrarName}</span>
                    )}
                    {whoisData.abuseEmail && (
                      <span className="break-all">Abuse: {whoisData.abuseEmail}</span>
                    )}
                  </div>
                  {(whoisData.safeBrowsing?.status ||
                    typeof whoisData.deterministicScore === 'number') && (
                    <div className="font-mono text-[11px] text-[#8A94A6] tabular-nums">
                      {whoisData.safeBrowsing?.status
                        ? `Threat Sandbox: ${whoisData.safeBrowsing.status}`
                        : ''}
                      {typeof whoisData.deterministicScore === 'number'
                        ? ` · Score: ${whoisData.deterministicScore}/100 (${whoisData.deterministicVerdict})`
                        : ''}
                    </div>
                  )}
                </div>
                <div className="flex flex-col sm:items-end gap-1.5 shrink-0">
                  {whoisData.isFreshDomain && (
                    <span className="inline-flex items-center gap-1 rounded border border-[#F43F5E]/50 bg-[#B3122F]/25 px-2.5 py-1 font-mono text-[11px] font-semibold text-[#FCA5A5] tabular-nums whitespace-nowrap">
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>&lt;30 Days Fresh Domain</span>
                    </span>
                  )}
                  {whoisData.safeBrowsing?.flaggedUrls &&
                    whoisData.safeBrowsing.flaggedUrls.length > 0 && (
                      <span className="inline-flex items-center gap-1 rounded border border-[#F43F5E]/50 bg-[#B3122F]/25 px-2.5 py-1 font-mono text-[11px] font-semibold text-[#FCA5A5] whitespace-nowrap">
                        Web Sandbox Blacklisted
                      </span>
                    )}
                </div>
              </div>
            )}
          </section>

          {/* 4 Exposure Situation Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {VIRAL_REFERRAL_TIERS.map((tier) => (
              <button
                key={tier.id}
                type="button"
                aria-pressed={selectedTier === tier.id}
                onClick={() => setSelectedTier(tier.id)}
                className={`min-h-[68px] rounded-xl border p-4 text-left transition-colors ${
                  selectedTier === tier.id
                    ? 'border-[#7DB2FF] bg-[#7DB2FF]/10 text-[#E8EEF7]'
                    : 'border-slate-400/16 bg-[#0B1120] text-[#C2CBD9] hover:border-slate-400/35'
                }`}
              >
                <div className="text-xs font-semibold text-[#E8EEF7]">{tier.stage}</div>
                <div className="text-[11px] text-[#8A94A6] mt-1">{tier.riskLabel}</div>
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <section className="lg:col-span-7 space-y-5">
              {/* Containment Action Steps */}
              <div className="vx-bench-panel p-5 space-y-4">
                <p className="text-xs text-[#C2CBD9] leading-relaxed">{activeTier.summary}</p>
                <ol className="space-y-2">
                  {activeTier.steps.map((step, idx) => (
                    <li
                      key={idx}
                      className="flex items-start gap-2.5 rounded-lg border border-slate-400/15 bg-[#05080F] p-3 text-xs text-[#E8EEF7] leading-relaxed"
                    >
                      <span className="font-mono font-semibold text-[#7DB2FF] tabular-nums shrink-0">
                        0{idx + 1}
                      </span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ol>

                <div className="flex flex-wrap gap-2.5 pt-1">
                  <a
                    href={sanitizeSafeHref(activeTier.primaryActionUrl)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#7DB2FF] px-4 py-2 text-xs font-semibold text-[#05080F] hover:bg-[#93C0FF] transition-colors"
                  >
                    <span>{activeTier.primaryActionLabel}</span>
                    <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  </a>

                  {selectedTier === 'level_a' && (
                    <a
                      href="sms:1909?body=START%200"
                      className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded-lg border border-[#7DB2FF]/45 bg-[#7DB2FF]/10 px-3.5 py-2 text-xs font-semibold text-[#7DB2FF] hover:bg-[#7DB2FF]/20 transition-colors"
                    >
                      <MessageSquareWarning className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>SMS START 0 to 1909</span>
                    </a>
                  )}

                  {selectedTier === 'level_b' && (
                    <a
                      href="https://support.google.com/googleplay/answer/2812853"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-400/25 bg-[#05080F] px-3.5 py-2 text-xs font-medium text-[#E8EEF7] hover:border-[#7DB2FF]/50 transition-colors"
                    >
                      <span>Google Play Protect</span>
                      <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    </a>
                  )}

                  {selectedTier === 'level_c' && (
                    <a
                      href="tel:1930"
                      className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#B3122F] px-4 py-2 text-xs font-semibold text-white hover:bg-[#960F27] transition-colors"
                    >
                      <PhoneCall className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>Call 1930 Now</span>
                    </a>
                  )}
                </div>

                {selectedTier === 'level_c' && renderUpiAutoPayBox()}
              </div>

              {/* Light Case-File Document Sheet (#E9EDF3) — Registrar Abuse Email */}
              <div className="vx-casefile-sheet overflow-hidden">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#101828]/15 bg-[#E2E7F0] px-4 py-3">
                  <div className="min-w-0">
                    <div className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#344054]">
                      <FileText className="w-3.5 h-3.5 text-[#1D5FBF] shrink-0" aria-hidden="true" />
                      <span>Registrar Abuse Takedown Notice</span>
                    </div>
                    <div className="font-mono text-[11px] text-[#1D5FBF] mt-0.5 break-all">
                      To: {whoisData?.abuseEmail || registrarEmail.toEmail}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <a
                      href={sanitizeSafeHref(registrarEmail.mailtoHref)}
                      className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded bg-[#101828] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#1D2939] transition-colors"
                    >
                      <Mail className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>Send Abuse Email</span>
                    </a>
                    <button
                      type="button"
                      onClick={() =>
                        copyText(
                          'registrar-abuse',
                          `To: ${registrarEmail.toEmail}\nSubject: ${registrarEmail.subject}\n\n${registrarEmail.body}`
                        )
                      }
                      className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded border border-[#101828]/20 bg-white px-3.5 py-2 text-xs font-semibold text-[#101828] hover:bg-[#F8FAFC] transition-colors"
                    >
                      {copiedId === 'registrar-abuse' ? (
                        <Check className="w-3.5 h-3.5 text-[#0F6B45] shrink-0" aria-hidden="true" />
                      ) : (
                        <Copy className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      )}
                      <span>
                        {copiedId === 'registrar-abuse' ? 'Copied Draft' : 'Copy Abuse Draft'}
                      </span>
                    </button>
                  </div>
                </div>

                <div className="border-b border-[#101828]/10 px-4 py-2 font-mono text-[11px] text-[#344054] break-words">
                  <strong className="text-[#101828]">Subject:</strong> {registrarEmail.subject}
                </div>
                <pre className="whitespace-pre-wrap break-words p-4 font-sans text-xs text-[#101828] max-h-64 overflow-y-auto leading-relaxed">
                  {registrarEmail.body}
                </pre>
              </div>
            </section>

            {/* Chain-Breaker Bilingual Broadcasts */}
            <aside className="lg:col-span-5 space-y-4">
              <div className="vx-bench-panel p-4 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[#E8EEF7]">
                    Chain-Breaker (English)
                  </span>
                  <button
                    type="button"
                    onClick={() => copyText('cb-en', activeTier.chainBreakerEn)}
                    className="min-h-[44px] inline-flex items-center gap-1.5 rounded-md border border-slate-400/20 bg-[#05080F] px-3.5 py-2 text-xs font-semibold text-[#7DB2FF] hover:border-[#7DB2FF]/50 transition-colors"
                  >
                    {copiedId === 'cb-en' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>{copiedId === 'cb-en' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <p className="text-xs text-[#C2CBD9] leading-relaxed">{activeTier.chainBreakerEn}</p>
              </div>

              <div className="vx-bench-panel p-4 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[#E8EEF7]">
                    Chain-Breaker (ಕನ್ನಡ)
                  </span>
                  <button
                    type="button"
                    onClick={() => copyText('cb-kn', activeTier.chainBreakerKn)}
                    className="min-h-[44px] inline-flex items-center gap-1.5 rounded-md border border-slate-400/20 bg-[#05080F] px-3.5 py-2 text-xs font-semibold text-[#7DB2FF] hover:border-[#7DB2FF]/50 transition-colors"
                  >
                    {copiedId === 'cb-kn' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>{copiedId === 'cb-kn' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <p className="text-xs text-[#C2CBD9] leading-relaxed">{activeTier.chainBreakerKn}</p>
              </div>

              <button
                type="button"
                onClick={() => setWizardStep(2)}
                className="min-h-[44px] w-full rounded-lg border border-[#7DB2FF]/45 bg-[#7DB2FF]/10 px-4 py-2.5 text-xs font-semibold text-[#7DB2FF] hover:bg-[#7DB2FF]/20 transition-colors"
              >
                {t('matrix.nextStep2')}
              </button>
            </aside>
          </div>
        </div>
      )}

      {/* STEP 2: UPI AutoPay + OCR Payment Screenshot Extractor + Bank Nodal Freeze / Chargeback */}
      {wizardStep === 2 && (
        <section className="vx-bench-panel p-5 sm:p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-400/15 pb-4">
            <div className="min-w-0">
              <h2 className="text-base sm:text-lg font-semibold text-[#E8EEF7]">
                {t('matrix.ocrTitle')}
              </h2>
              <p className="text-xs text-[#8A94A6] mt-1 leading-relaxed">
                {t('matrix.ocrSubtitle')}
              </p>
            </div>
            <label className="min-h-[44px] inline-flex items-center justify-center gap-2 rounded-lg bg-[#7DB2FF] px-4 py-2.5 text-xs font-semibold text-[#05080F] hover:bg-[#93C0FF] cursor-pointer transition-colors whitespace-nowrap shrink-0">
              <Upload className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{ocrLoading ? t('matrix.ocrReading') : t('matrix.ocrUpload')}</span>
              <input type="file" accept="image/*" onChange={handleOcrUpload} className="sr-only" />
            </label>
          </div>

          {ocrStatus && (
            <div className="flex items-center gap-2.5 rounded-lg border border-[#7DB2FF]/35 bg-[#7DB2FF]/10 px-4 py-3 text-xs text-[#E8EEF7]">
              <ScanText className="w-4 h-4 text-[#7DB2FF] shrink-0" aria-hidden="true" />
              <span>{ocrStatus}</span>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-5 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="sm:col-span-2 block text-xs font-medium text-[#C2CBD9]">
                  <span>Your Bank</span>
                  <select
                    value={selectedBankIdx}
                    onChange={(e) => setSelectedBankIdx(Number(e.target.value))}
                    className={INPUT_CLASS}
                  >
                    {BANK_NODAL_OFFICERS.map((b, i) => (
                      <option key={b.bank} value={i} className="bg-[#0B1120] text-[#E8EEF7]">
                        {b.bank}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block text-xs font-medium text-[#C2CBD9]">
                  <span>12-Digit UTR</span>
                  <input
                    type="text"
                    placeholder="632189440123"
                    value={utr}
                    onChange={(e) => setUtr(sanitizePlainInput(e.target.value, 60))}
                    className={`${INPUT_CLASS} font-mono tabular-nums`}
                  />
                </label>

                <label className="block text-xs font-medium text-[#C2CBD9]">
                  <span>Amount (INR)</span>
                  <input
                    type="text"
                    placeholder="14500"
                    value={amountInr}
                    onChange={(e) => setAmountInr(sanitizePlainInput(e.target.value, 40))}
                    className={`${INPUT_CLASS} font-mono tabular-nums`}
                  />
                </label>

                <label className="block text-xs font-medium text-[#C2CBD9]">
                  <span>Transaction Date</span>
                  <input
                    type="text"
                    placeholder="28 Nov 2026"
                    value={txnDate}
                    onChange={(e) => setTxnDate(sanitizePlainInput(e.target.value, 60))}
                    className={INPUT_CLASS}
                  />
                </label>

                <label className="block text-xs font-medium text-[#C2CBD9]">
                  <span>Card / Acct Last 4</span>
                  <input
                    type="text"
                    placeholder="4821"
                    value={accountLast4}
                    onChange={(e) => setAccountLast4(sanitizePlainInput(e.target.value, 16))}
                    className={`${INPUT_CLASS} font-mono tabular-nums`}
                  />
                </label>

                <label className="sm:col-span-2 block text-xs font-medium text-[#C2CBD9]">
                  <span>Scammer UPI ID / Domain</span>
                  <input
                    type="text"
                    placeholder="scammer@okicici or fake-store.xyz"
                    value={scammerUpiOrLink}
                    onChange={(e) => setScammerUpiOrLink(sanitizePlainInput(e.target.value, 300))}
                    className={`${INPUT_CLASS} font-mono`}
                  />
                </label>

                <label className="block text-xs font-medium text-[#C2CBD9]">
                  <span>Your Name</span>
                  <input
                    type="text"
                    placeholder="Full Name"
                    value={victimName}
                    onChange={(e) => setVictimName(sanitizePlainInput(e.target.value, 120))}
                    className={INPUT_CLASS}
                  />
                </label>

                <label className="block text-xs font-medium text-[#C2CBD9]">
                  <span>Merchant (Optional)</span>
                  <input
                    type="text"
                    placeholder="Store name"
                    value={merchantName}
                    onChange={(e) => setMerchantName(sanitizePlainInput(e.target.value, 120))}
                    className={INPUT_CLASS}
                  />
                </label>
              </div>

              <div className="rounded-xl border border-slate-400/20 bg-[#05080F] p-3.5 text-xs text-[#C2CBD9] leading-relaxed">
                <span className="font-mono font-semibold text-[#7DB2FF] uppercase tracking-wider text-[11px]">
                  Kill-Switch:
                </span>{' '}
                <span>{selectedBank.ussdFreezeCode}</span>
                <div className="font-mono text-[11px] text-[#8A94A6] mt-1 break-all">
                  Nodal Desk: {selectedBank.nodalEmail}
                </div>
              </div>

              {renderUpiAutoPayBox()}
            </div>

            <div className="lg:col-span-7 space-y-3.5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                <div
                  role="tablist"
                  aria-label="Dispute letter mode"
                  className="grid grid-cols-2 sm:inline-flex items-stretch gap-1 rounded-xl border border-slate-400/20 bg-[#05080F] p-1 w-full sm:w-auto"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={letterMode === 'bank'}
                    onClick={() => setLetterMode('bank')}
                    className={`min-h-[44px] px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors ${
                      letterMode === 'bank'
                        ? 'bg-[#7DB2FF] text-[#05080F]'
                        : 'text-[#C2CBD9] hover:text-[#E8EEF7]'
                    }`}
                  >
                    {t('matrix.bankEmailTab')}
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={letterMode === 'chargeback'}
                    onClick={() => setLetterMode('chargeback')}
                    className={`min-h-[44px] px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors ${
                      letterMode === 'chargeback'
                        ? 'bg-[#7DB2FF] text-[#05080F]'
                        : 'text-[#C2CBD9] hover:text-[#E8EEF7]'
                    }`}
                  >
                    {t('matrix.chargebackTab')}
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {letterMode === 'bank' && (
                    <a
                      href={sanitizeSafeHref(bankEmail.mailtoHref)}
                      className="min-h-[44px] flex-1 sm:flex-none inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#B3122F] px-4 py-2 text-xs font-semibold text-white hover:bg-[#960F27] transition-colors"
                    >
                      <Mail className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>{t('matrix.openMailto')}</span>
                    </a>
                  )}
                  <button
                    type="button"
                    onClick={() =>
                      copyText(
                        'dispute-draft',
                        letterMode === 'bank'
                          ? `To: ${selectedBank.nodalEmail}\nSubject: ${bankEmail.subject}\n\n${bankEmail.body}`
                          : chargebackLetter
                      )
                    }
                    className="min-h-[44px] flex-1 sm:flex-none inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-400/25 bg-[#05080F] px-3.5 py-2 text-xs font-semibold text-[#E8EEF7] hover:border-[#7DB2FF]/60 hover:text-[#7DB2FF] transition-colors"
                  >
                    {copiedId === 'dispute-draft' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                    ) : (
                      <Copy className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    )}
                    <span>
                      {copiedId === 'dispute-draft' ? t('matrix.copied') : t('matrix.copyDraft')}
                    </span>
                  </button>
                </div>
              </div>

              {/* Light Case-File Document Sheet (#E9EDF3) — Bank Freeze / Chargeback Letter */}
              <div className="vx-casefile-sheet overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#101828]/15 bg-[#E2E7F0] px-4 py-2.5">
                  <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#344054]">
                    <FileText className="w-3.5 h-3.5 text-[#1D5FBF] shrink-0" aria-hidden="true" />
                    <span>
                      {letterMode === 'bank'
                        ? 'RBI Zero-Liability Nodal Freeze Notice'
                        : 'Formal Card Chargeback Dispute Letter'}
                    </span>
                  </span>
                  <span className="font-mono text-[10px] text-[#1D5FBF] break-all">
                    {selectedBank.bank}
                  </span>
                </div>
                <pre className="whitespace-pre-wrap break-words p-4 font-sans text-xs text-[#101828] max-h-[380px] overflow-y-auto leading-relaxed">
                  {letterMode === 'bank'
                    ? `To: ${selectedBank.nodalEmail}\nSubject: ${bankEmail.subject}\n\n${bankEmail.body}`
                    : chargebackLetter}
                </pre>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* STEP 3: Scam-to-Solution Escalation Matrix (A–E) */}
      {wizardStep === 3 && (
        <section className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {MATRIX_CATEGORIES.map((catId) => {
              const bp = RESOLUTION_BLUEPRINTS[catId];
              return (
                <article
                  key={catId}
                  className="vx-bench-panel p-5 flex flex-col justify-between gap-4"
                >
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-400/15 pb-2.5 text-xs">
                      <span className="font-mono text-[11px] text-[#8A94A6] break-all">
                        {bp.scam_id}
                      </span>
                      <span className="inline-flex items-center gap-1 rounded border border-[#F43F5E]/40 bg-[#B3122F]/20 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#FCA5A5]">
                        <ShieldAlert className="w-3 h-3 shrink-0" aria-hidden="true" />
                        <span>{bp.urgency_level}</span>
                      </span>
                    </div>

                    <h3 className="text-sm font-semibold text-[#E8EEF7] leading-snug">
                      {bp.title}
                    </h3>

                    <ul className="space-y-2 text-xs text-[#C2CBD9]">
                      {bp.self_solve_actions.map((act) => (
                        <li key={act.step} className="leading-relaxed">
                          <strong className="font-mono text-[#7DB2FF] tabular-nums">
                            Step {act.step}:
                          </strong>{' '}
                          {act.action_name}
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="pt-3.5 border-t border-slate-400/15 space-y-2.5 text-xs">
                    <div className="text-[#8A94A6]">
                      Helpline{' '}
                      <strong className="font-mono text-[#E8EEF7] tabular-nums">
                        {bp.govt_escalation.helpline}
                      </strong>{' '}
                      · <span>{bp.govt_escalation.portal_name}</span>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <a
                        href={sanitizeSafeHref(bp.govt_escalation.portal_url)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#7DB2FF] px-3 py-2 font-semibold text-[#05080F] hover:bg-[#93C0FF] transition-colors"
                      >
                        <span>Primary Portal</span>
                        <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      </a>
                      {bp.govt_escalation.secondary_portals?.slice(0, 2).map((sp) => (
                        <a
                          key={sp.name}
                          href={sanitizeSafeHref(sp.url)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="min-h-[44px] inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-400/20 bg-[#05080F] px-3 py-2 text-[#E8EEF7] hover:border-[#7DB2FF]/50 hover:text-[#7DB2FF] transition-colors"
                        >
                          <span>{sp.name}</span>
                          <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        </a>
                      ))}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
};
