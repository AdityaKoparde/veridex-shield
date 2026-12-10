import React, { useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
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
      'Open Google Pay → tap Profile Photo (top-right).',
      'Tap "Autopay" → inspect active or pending mandates.',
      'Select unfamiliar mandate → tap "Cancel autopay" + UPI PIN.',
    ],
  },
  phonepe: {
    label: 'PhonePe',
    steps: [
      'Open PhonePe → Profile Icon → "Payment Management".',
      'Tap "Autopay" to view all debit mandates.',
      'Select suspicious mandate → tap "Revoke / Delete Autopay".',
    ],
  },
  paytm: {
    label: 'Paytm',
    steps: [
      'Open Paytm → Profile → "UPI & Payment Settings".',
      'Scroll to "UPI Automatic Payments".',
      'Tap unauthorized merchant → "Cancel Automatic Payment".',
    ],
  },
};

export const LinkKillerAndMatrixView: React.FC<{ initialStep?: 1 | 2 | 3 }> = ({
  initialStep = 1,
}) => {
  const { t } = useLanguage();
  const [wizardStep, setWizardStep] = useState<1 | 2 | 3>(initialStep);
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

  const activeTier = VIRAL_REFERRAL_TIERS.find((t) => t.id === selectedTier) || VIRAL_REFERRAL_TIERS[0];

  const parsedDomain = (() => {
    try {
      return new URL(/^https?:\/\//i.test(suspiciousUrl) ? suspiciousUrl : `https://${suspiciousUrl}`).hostname;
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

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      {/* Header + 3-Step Wizard Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white">{t('matrix.title')}</h1>
          <p className="text-xs text-slate-400 mt-1">{t('matrix.subtitle')}</p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 rounded-xl border border-white/10 bg-[#0B132B] p-1">
          {[
            { step: 1 as const, label: t('matrix.step1'), icon: Link2 },
            { step: 2 as const, label: t('matrix.step2'), icon: Landmark },
            { step: 3 as const, label: t('matrix.step3'), icon: Layers },
          ].map(({ step, label, icon: Icon }) => (
            <button
              key={step}
              type="button"
              onClick={() => setWizardStep(step)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap ${
                wizardStep === step
                  ? 'bg-[#00F0FF] text-[#060B19]'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* STEP 1: Viral WhatsApp Referral & WHOIS Domain Killer */}
      {wizardStep === 1 && (
        <div className="space-y-5">
          {/* Domain Age Inspector */}
          <section className="hud-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
              <div className="flex-1 min-w-0">
                <label htmlFor="link-killer-url" className="block text-xs font-semibold text-slate-300 mb-1.5">
                  {t('matrix.urlLabel')}
                </label>
                <input
                  id="link-killer-url"
                  type="text"
                  value={suspiciousUrl}
                  onChange={(e) => setSuspiciousUrl(sanitizePlainInput(e.target.value, 1000))}
                  className="w-full rounded-xl hud-input px-3.5 py-2.5 font-mono text-xs"
                />
              </div>
              <button
                type="button"
                disabled={whoisLoading}
                onClick={handleWhoisLookup}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#00F0FF] px-4 py-2.5 text-xs font-bold text-[#060B19] hover:bg-[#47f4ff] disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                <Globe className="w-4 h-4" aria-hidden="true" />
                {whoisLoading ? t('matrix.whoisChecking') : t('matrix.whoisCta')}
              </button>
            </div>

            {instantUrlCheck && (
              <div
                className={`rounded-xl border px-4 py-3 text-xs space-y-1.5 ${
                  instantUrlCheck.isCriticalSpoof || instantUrlCheck.hasCredentialSpoofing || instantUrlCheck.hasOpenRedirect
                    ? 'border-[#FF2E63]/55 bg-[#FF2E63]/12 text-slate-100'
                    : instantUrlCheck.isShortener || instantUrlCheck.suspiciousTld
                      ? 'border-amber-400/45 bg-amber-950/20 text-slate-100'
                      : 'border-white/10 bg-[#060B19]/60 text-slate-300'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-mono text-white flex flex-wrap items-center gap-x-3 gap-y-1">
                    <span>
                      Registrable Root:{' '}
                      <strong className="text-[#00F0FF]">{instantUrlCheck.registrableDomain || parsedDomain}</strong>
                    </span>
                    {instantUrlCheck.publicSuffix && (
                      <span className="text-slate-400">Suffix: .{instantUrlCheck.publicSuffix}</span>
                    )}
                    {instantUrlCheck.subdomain && (
                      <span className="text-slate-400">Subdomain: {instantUrlCheck.subdomain}</span>
                    )}
                  </div>
                  {instantUrlCheck.isCriticalSpoof && (
                    <span className="rounded bg-[#FF2E63]/20 border border-[#FF2E63]/50 px-2 py-0.5 font-mono text-[10px] font-bold text-[#FF8AA8]">
                      CRITICAL BRAND SPOOF
                    </span>
                  )}
                </div>
                {instantUrlCheck.decodedDomain && instantUrlCheck.decodedDomain !== instantUrlCheck.domain && (
                  <div className="font-mono text-[11px] text-amber-300">
                    Decoded Punycode / IDN Host: {instantUrlCheck.decodedDomain}
                  </div>
                )}
                {instantUrlCheck.flags.length > 0 && (
                  <div className="text-[11px] text-slate-200">
                    {instantUrlCheck.flags.join(' · ')}
                  </div>
                )}
              </div>
            )}

            {whoisData && (
              <div
                className={`rounded-xl border px-4 py-3 text-xs flex flex-wrap items-center justify-between gap-3 ${
                  whoisData.isFreshDomain ||
                  whoisData.deterministicVerdict === 'Potentially Fraudulent' ||
                  whoisData.safeBrowsing?.flaggedUrls?.length
                    ? 'border-[#FF2E63]/45 bg-[#FF2E63]/10 text-slate-100'
                    : 'border-white/10 bg-[#060B19]/70 text-slate-200'
                }`}
              >
                <div className="space-y-1">
                  <div className="font-semibold text-white">
                    {whoisData.status}{' '}
                    <span className="font-mono text-[#00F0FF]">({whoisData.provider})</span>
                  </div>
                  <div className="text-slate-300 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[11px]">
                    <span>Root: <span className="text-white">{whoisData.domain || targetRootDomain}</span></span>
                    {whoisData.createdDate && <span>Created: {whoisData.createdDate.slice(0, 10)}</span>}
                    {typeof whoisData.domainAgeDays === 'number' && <span>Age: {whoisData.domainAgeDays}d</span>}
                    {whoisData.registrarName && <span>Registrar: {whoisData.registrarName}</span>}
                    {whoisData.abuseEmail && <span>Abuse: {whoisData.abuseEmail}</span>}
                  </div>
                  {(whoisData.safeBrowsing?.status || typeof whoisData.deterministicScore === 'number') && (
                    <div className="text-[11px] text-slate-300">
                      {whoisData.safeBrowsing?.status ? `Threat Sandbox: ${whoisData.safeBrowsing.status}` : ''}
                      {typeof whoisData.deterministicScore === 'number'
                        ? ` · Score: ${whoisData.deterministicScore}/100 (${whoisData.deterministicVerdict})`
                        : ''}
                    </div>
                  )}
                </div>
                <div className="flex flex-col items-end gap-1 shrink-0">
                  {whoisData.isFreshDomain && (
                    <span className="font-bold text-[#FF2E63] tabular-nums whitespace-nowrap">
                      &lt;30 Days Fresh Domain Alert
                    </span>
                  )}
                  {whoisData.safeBrowsing?.flaggedUrls && whoisData.safeBrowsing.flaggedUrls.length > 0 && (
                    <span className="font-bold text-[#FF2E63] whitespace-nowrap">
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
                onClick={() => setSelectedTier(tier.id)}
                className={`rounded-2xl border p-4 text-left transition-all ${
                  selectedTier === tier.id
                    ? 'border-[#00F0FF] bg-[#00F0FF]/10 text-white'
                    : 'border-white/10 bg-[#0B132B]/70 text-slate-300 hover:border-white/25'
                }`}
              >
                <div className="text-xs font-bold">{tier.stage}</div>
                <div className="text-[11px] text-slate-400 mt-1">{tier.riskLabel}</div>
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <section className="lg:col-span-7 hud-card rounded-2xl p-5 space-y-4">
              <p className="text-xs text-slate-300 leading-relaxed">{activeTier.summary}</p>
              <ol className="space-y-2">
                {activeTier.steps.map((step, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-2.5 rounded-xl border border-white/10 bg-[#060B19]/65 p-3 text-xs text-slate-200"
                  >
                    <span className="font-mono font-bold text-[#00F0FF]">0{idx + 1}</span>
                    <span>{step}</span>
                  </li>
                ))}
              </ol>

              <div className="flex flex-wrap gap-2 pt-1">
                <a
                  href={sanitizeSafeHref(activeTier.primaryActionUrl)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-xl bg-[#00F0FF] px-3.5 py-2 text-xs font-bold text-[#060B19] hover:bg-[#47f4ff] whitespace-nowrap"
                >
                  <span>{activeTier.primaryActionLabel}</span>
                  <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                </a>

                {selectedTier === 'level_a' && (
                  <a
                    href="sms:1909?body=START%200"
                    className="inline-flex items-center gap-1.5 rounded-xl border border-[#00F0FF]/35 bg-[#00F0FF]/10 px-3 py-2 text-xs font-semibold text-[#00F0FF] whitespace-nowrap"
                  >
                    <MessageSquareWarning className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>SMS START 0 to 1909</span>
                  </a>
                )}

                {selectedTier === 'level_b' && (
                  <a
                    href="https://support.google.com/googleplay/answer/2812853"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3 py-2 text-xs font-medium text-white whitespace-nowrap"
                  >
                    <span>Google Play Protect</span>
                    <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                  </a>
                )}

                {selectedTier === 'level_c' && (
                  <a
                    href="tel:1930"
                    className="inline-flex items-center gap-1.5 rounded-xl bg-[#FF2E63] px-3.5 py-2 text-xs font-bold text-white hover:bg-[#e11d52] whitespace-nowrap"
                  >
                    <PhoneCall className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Call 1930 Now</span>
                  </a>
                )}

                <a
                  href={sanitizeSafeHref(registrarEmail.mailtoHref)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/45 whitespace-nowrap"
                >
                  <Mail className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Abuse Email ({whoisData?.abuseEmail || targetRootDomain})</span>
                </a>

                <button
                  type="button"
                  onClick={() =>
                    copyText('registrar-abuse', `${registrarEmail.subject}\n\n${registrarEmail.body}`)
                  }
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/45 whitespace-nowrap"
                >
                  {copiedId === 'registrar-abuse' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>{copiedId === 'registrar-abuse' ? 'Copied Draft' : 'Copy Abuse Draft'}</span>
                </button>
              </div>

              {selectedTier === 'level_c' && (
                <div className="rounded-xl border border-white/10 bg-[#060B19]/70 p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs font-bold text-white">Cancel UPI AutoPay Mandates</div>
                    <div className="flex items-center gap-1 rounded-lg bg-[#0B132B] p-0.5 border border-white/10">
                      {(['gpay', 'phonepe', 'paytm'] as const).map((app) => (
                        <button
                          key={app}
                          type="button"
                          onClick={() => setUpiTab(app)}
                          className={`px-2.5 py-1 rounded-md text-xs font-medium ${
                            upiTab === app ? 'bg-[#00F0FF] text-[#060B19] font-bold' : 'text-slate-300'
                          }`}
                        >
                          {UPI_AUTOPAY_GUIDES[app].label}
                        </button>
                      ))}
                    </div>
                  </div>
                  <ol className="space-y-1 text-xs text-slate-300 list-decimal pl-4">
                    {UPI_AUTOPAY_GUIDES[upiTab].steps.map((s, i) => (
                      <li key={i}>{s}</li>
                    ))}
                  </ol>
                </div>
              )}
            </section>

            {/* Chain-Breaker Bilingual Cards */}
            <aside className="lg:col-span-5 space-y-4">
              <div className="hud-card rounded-2xl p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-white">Chain-Breaker (English)</span>
                  <button
                    type="button"
                    onClick={() => copyText('cb-en', activeTier.chainBreakerEn)}
                    className="text-xs font-semibold text-[#00F0FF] hover:underline"
                  >
                    {copiedId === 'cb-en' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{activeTier.chainBreakerEn}</p>
              </div>

              <div className="hud-card rounded-2xl p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-white">Chain-Breaker (ಕನ್ನಡ)</span>
                  <button
                    type="button"
                    onClick={() => copyText('cb-kn', activeTier.chainBreakerKn)}
                    className="text-xs font-semibold text-[#00F0FF] hover:underline"
                  >
                    {copiedId === 'cb-kn' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{activeTier.chainBreakerKn}</p>
              </div>

              <button
                type="button"
                onClick={() => setWizardStep(2)}
                className="w-full rounded-xl border border-white/15 bg-white/5 px-4 py-2.5 text-xs font-semibold text-white hover:border-[#00F0FF]/50 hover:text-[#00F0FF]"
              >
                {t('matrix.nextStep2')}
              </button>
            </aside>
          </div>
        </div>
      )}

      {/* STEP 2: OCR Payment Screenshot Extractor + Bank Freeze / Chargeback */}
      {wizardStep === 2 && (
        <section className="hud-card rounded-2xl p-5 sm:p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-4">
            <div>
              <h2 className="text-base sm:text-lg font-bold text-white">
                {t('matrix.ocrTitle')}
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">{t('matrix.ocrSubtitle')}</p>
            </div>
            <label className="inline-flex items-center gap-2 rounded-xl bg-[#00F0FF] px-4 py-2.5 text-xs font-bold text-[#060B19] hover:bg-[#47f4ff] cursor-pointer whitespace-nowrap">
              <Upload className="w-4 h-4" aria-hidden="true" />
              <span>{ocrLoading ? t('matrix.ocrReading') : t('matrix.ocrUpload')}</span>
              <input type="file" accept="image/*" onChange={handleOcrUpload} className="sr-only" />
            </label>
          </div>

          {ocrStatus && (
            <div className="flex items-center gap-2 rounded-xl border border-[#00F0FF]/30 bg-[#00F0FF]/10 px-4 py-2.5 text-xs text-[#00F0FF]">
              <ScanText className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{ocrStatus}</span>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-5 grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="sm:col-span-2 block text-xs text-slate-300">
                <span className="font-medium">Your Bank</span>
                <select
                  value={selectedBankIdx}
                  onChange={(e) => setSelectedBankIdx(Number(e.target.value))}
                  className="mt-1 w-full rounded-xl hud-input px-3 py-2 text-xs"
                >
                  {BANK_NODAL_OFFICERS.map((b, i) => (
                    <option key={b.bank} value={i}>
                      {b.bank}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block text-xs text-slate-300">
                <span>12-Digit UTR</span>
                <input
                  type="text"
                  placeholder="632189440123"
                  value={utr}
                  onChange={(e) => setUtr(sanitizePlainInput(e.target.value, 60))}
                  className="mt-1 w-full rounded-xl hud-input px-3 py-2 font-mono text-xs"
                />
              </label>

              <label className="block text-xs text-slate-300">
                <span>Amount (INR)</span>
                <input
                  type="text"
                  placeholder="14500"
                  value={amountInr}
                  onChange={(e) => setAmountInr(sanitizePlainInput(e.target.value, 40))}
                  className="mt-1 w-full rounded-xl hud-input px-3 py-2 font-mono text-xs"
                />
              </label>

              <label className="block text-xs text-slate-300">
                <span>Transaction Date</span>
                <input
                  type="text"
                  placeholder="28 Nov 2026"
                  value={txnDate}
                  onChange={(e) => setTxnDate(sanitizePlainInput(e.target.value, 60))}
                  className="mt-1 w-full rounded-xl hud-input px-3 py-2 text-xs"
                />
              </label>

              <label className="block text-xs text-slate-300">
                <span>Card / Acct Last 4</span>
                <input
                  type="text"
                  placeholder="4821"
                  value={accountLast4}
                  onChange={(e) => setAccountLast4(sanitizePlainInput(e.target.value, 16))}
                  className="mt-1 w-full rounded-xl hud-input px-3 py-2 font-mono text-xs"
                />
              </label>

              <label className="sm:col-span-2 block text-xs text-slate-300">
                <span>Scammer UPI ID / Domain</span>
                <input
                  type="text"
                  placeholder="scammer@okicici or fake-store.xyz"
                  value={scammerUpiOrLink}
                  onChange={(e) => setScammerUpiOrLink(sanitizePlainInput(e.target.value, 300))}
                  className="mt-1 w-full rounded-xl hud-input px-3 py-2 font-mono text-xs"
                />
              </label>

              <label className="block text-xs text-slate-300">
                <span>Your Name</span>
                <input
                  type="text"
                  placeholder="Full Name"
                  value={victimName}
                  onChange={(e) => setVictimName(sanitizePlainInput(e.target.value, 120))}
                  className="mt-1 w-full rounded-xl hud-input px-3 py-2 text-xs"
                />
              </label>

              <label className="block text-xs text-slate-300">
                <span>Merchant (Optional)</span>
                <input
                  type="text"
                  placeholder="Store name"
                  value={merchantName}
                  onChange={(e) => setMerchantName(sanitizePlainInput(e.target.value, 120))}
                  className="mt-1 w-full rounded-xl hud-input px-3 py-2 text-xs"
                />
              </label>

              <div className="sm:col-span-2 rounded-xl border border-white/10 bg-[#060B19]/75 p-3 text-xs text-slate-300">
                <span className="font-semibold text-[#00F0FF]">Kill-Switch:</span>{' '}
                {selectedBank.ussdFreezeCode} · <span className="font-mono">{selectedBank.nodalEmail}</span>
              </div>
            </div>

            <div className="lg:col-span-7 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1 rounded-xl border border-white/10 bg-[#060B19] p-1">
                  <button
                    type="button"
                    onClick={() => setLetterMode('bank')}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold ${
                      letterMode === 'bank' ? 'bg-[#00F0FF] text-[#060B19]' : 'text-slate-300'
                    }`}
                  >
                    {t('matrix.bankEmailTab')}
                  </button>
                  <button
                    type="button"
                    onClick={() => setLetterMode('chargeback')}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold ${
                      letterMode === 'chargeback' ? 'bg-[#00F0FF] text-[#060B19]' : 'text-slate-300'
                    }`}
                  >
                    {t('matrix.chargebackTab')}
                  </button>
                </div>

                <div className="flex items-center gap-2">
                  {letterMode === 'bank' && (
                    <a
                      href={sanitizeSafeHref(bankEmail.mailtoHref)}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-[#FF2E63] px-3.5 py-2 text-xs font-bold text-white hover:bg-[#e11d52]"
                    >
                      <Mail className="w-3.5 h-3.5" aria-hidden="true" />
                      {t('matrix.openMailto')}
                    </a>
                  )}
                  <button
                    type="button"
                    onClick={() =>
                      copyText(
                        'dispute-draft',
                        letterMode === 'bank' ? `${bankEmail.subject}\n\n${bankEmail.body}` : chargebackLetter
                      )
                    }
                    className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3 py-2 text-xs font-medium text-white hover:border-[#00F0FF]/50"
                  >
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    {copiedId === 'dispute-draft' ? t('matrix.copied') : t('matrix.copyDraft')}
                  </button>
                </div>
              </div>

              <pre className="whitespace-pre-wrap rounded-xl border border-white/10 bg-[#040711] p-4 font-sans text-xs text-slate-200 max-h-72 overflow-y-auto leading-relaxed">
                {letterMode === 'bank'
                  ? `To: ${selectedBank.nodalEmail}\nSubject: ${bankEmail.subject}\n\n${bankEmail.body}`
                  : chargebackLetter}
              </pre>
            </div>
          </div>
        </section>
      )}

      {/* STEP 3: Scam-to-Solution Matrix (A–E) */}
      {wizardStep === 3 && (
        <section className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {MATRIX_CATEGORIES.map((catId) => {
              const bp = RESOLUTION_BLUEPRINTS[catId];
              return (
                <div
                  key={catId}
                  className="hud-card rounded-2xl p-5 flex flex-col justify-between gap-4"
                >
                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-slate-400">{bp.scam_id}</span>
                      <span className="inline-flex items-center gap-1 font-bold text-[#FF2E63]">
                        <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                        {bp.urgency_level}
                      </span>
                    </div>
                    <h3 className="text-sm font-bold text-white">{bp.title}</h3>
                    <ul className="space-y-1.5 text-xs text-slate-300">
                      {bp.self_solve_actions.map((act) => (
                        <li key={act.step}>
                          <strong className="text-[#00F0FF]">Step {act.step}:</strong> {act.action_name}
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="pt-3 border-t border-white/10 space-y-2 text-xs">
                    <div className="text-slate-400">
                      Helpline <strong className="text-white">{bp.govt_escalation.helpline}</strong> ·{' '}
                      {bp.govt_escalation.portal_name}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <a
                        href={sanitizeSafeHref(bp.govt_escalation.portal_url)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 rounded-lg bg-white/10 border border-white/15 px-2.5 py-1.5 font-medium text-white hover:border-[#00F0FF]/50 hover:text-[#00F0FF]"
                      >
                        <span>Primary Portal</span>
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                      </a>
                      {bp.govt_escalation.secondary_portals?.slice(0, 2).map((sp) => (
                        <a
                          key={sp.name}
                          href={sanitizeSafeHref(sp.url)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-[#060B19]/60 px-2.5 py-1.5 text-slate-300 hover:border-[#00F0FF]/40"
                        >
                          <span>{sp.name}</span>
                          <ExternalLink className="w-3 h-3" aria-hidden="true" />
                        </a>
                      ))}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
};
