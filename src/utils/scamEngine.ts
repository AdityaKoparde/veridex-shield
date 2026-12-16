import type { ApkInspectionResult, MediaMetadataSummary, ParsedUpiUri } from './binaryForensics.ts';
import { parseUpiPaymentUri } from './binaryForensics.ts';

export type AnalysisChannel =
  | 'Auto'
  | 'SMS'
  | 'Email'
  | 'URL'
  | 'Payment Request'
  | 'Media / APK';

export type ThreatVerdict = 'Safe' | 'Suspicious' | 'Potentially Fraudulent';

export type ScamTaxonomyId =
  | 'deepfake_sextortion'
  | 'voice_clone_digital_arrest'
  | 'upi_phishing_bank_fraud'
  | 'fake_loan_apk'
  | 'fake_ecommerce_crypto_task'
  | 'viral_whatsapp_referral'
  | 'social_impersonation_clone'
  | 'account_takeover_ghostpairing'
  | 'benign_communication';

export interface HighlightedPhrase {
  phrase: string;
  category: string;
  weight: number;
  start: number;
  end: number;
}

export interface ParsedUrlIndicator {
  url: string;
  domain: string;
  tld: string;
  registrableDomain: string;
  subdomain: string;
  publicSuffix: string;
  decodedDomain: string;
  isIpHost: boolean;
  isShortener: boolean;
  suspiciousTld: boolean;
  brandImpersonation: string | null;
  brandSimilarityMatch: string | null;
  isHyphenatedOfficialTldSpoof: boolean;
  isEmbeddedOfficialSubdomainSpoof: boolean;
  isCriticalSpoof: boolean;
  homographScriptsDetected: string[];
  hasSuspiciousParams: boolean;
  hasCredentialSpoofing: boolean;
  hasOpenRedirect: boolean;
  hasPunycodeOrHomoglyph: boolean;
  estimatedFreshDomain: boolean;
  redirectTargetHost?: string | null;
  credentialUserHint?: string | null;
  flags: string[];
}

export interface SelfSolveAction {
  step: number;
  action_name: string;
  description: string;
  tool_url: string;
  requires_forensic_pdf: boolean;
}

export interface GovtEscalationTarget {
  helpline: string;
  portal_name: string;
  portal_url: string;
  category_to_select: string;
  required_evidence: string[];
  secondary_portals?: { name: string; url: string }[];
}

export interface ResolutionBlueprint {
  scam_id: ScamTaxonomyId;
  title: string;
  trigger_condition: string;
  urgency_level: 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL';
  self_solve_actions: SelfSolveAction[];
  govt_escalation: GovtEscalationTarget;
}

export interface RiskBreakdown {
  textScore: number;
  urlScore: number;
  behaviorScore: number;
  totalScore: number;
}

export interface DeterministicAnalysisResult {
  channelDetected: AnalysisChannel;
  verdict: ThreatVerdict;
  breakdown: RiskBreakdown;
  scamId: ScamTaxonomyId;
  scamLabel: string;
  highlightedPhrases: HighlightedPhrase[];
  urlIndicators: ParsedUrlIndicator[];
  reasonsDetected: string[];
  resolutionBlueprint: ResolutionBlueprint;
  radarMatches: string[];
}

export interface EvaluatedRecord {
  id: string;
  predicted: ThreatVerdict;
  groundTruth?: ThreatVerdict | '';
  feedbackStatus: 'unreviewed' | 'correct' | 'incorrect';
}

export interface ClassMetrics {
  label: ThreatVerdict;
  precision: number;
  recall: number;
  f1Score: number;
  support: number;
}

export interface EvaluationSummary {
  totalLabeled: number;
  accuracy: number;
  macroPrecision: number;
  macroRecall: number;
  macroF1: number;
  perClass: ClassMetrics[];
  confusionMatrix: Record<ThreatVerdict, Record<ThreatVerdict, number>>;
  falsePositives: string[];
  falseNegatives: string[];
}

export interface ExtractedPaymentFields {
  utr: string | null;
  amountInr: string | null;
  date: string | null;
  upiId: string | null;
  rawText: string;
}

const SUSPICIOUS_TLDS = new Set([
  'buzz',
  'xyz',
  'top',
  'click',
  'loan',
  'win',
  'vip',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'icu',
  'shop',
  'club',
  'work',
  'cn',
  'ru',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'cutt.ly',
  'rb.gy',
  'is.gd',
  'shorturl.at',
  'ow.ly',
  'wa.me',
  'goo.gl',
  'lnkd.in',
  'tiny.cc',
  'rebrand.ly',
  't.ly',
  'buff.ly',
  's.id',
  'short.io',
]);

const BRAND_KEYWORDS = [
  'airtel',
  'jio',
  'sbi',
  'hdfc',
  'icici',
  'axis',
  'kotak',
  'pnb',
  'canara',
  'paytm',
  'phonepe',
  'gpay',
  'bhim',
  'rbi',
  'npci',
  'uidai',
  'aadhaar',
  'epfo',
  'incometax',
  'irctc',
  'parivahan',
  'digilocker',
  'mygov',
  'sancharsaathi',
  'pan',
  'amazon',
  'flipkart',
  'instagram',
  'whatsapp',
  'cbi',
  'customs',
];

const OFFICIAL_INDIAN_SUFFIXES = new Set([
  'gov.in',
  'nic.in',
  'ac.in',
  'edu.in',
  'org.in',
  'res.in',
]);

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  'gov.in',
  'nic.in',
  'ac.in',
  'edu.in',
  'org.in',
  'res.in',
  'co.in',
  'firm.in',
  'net.in',
  'gen.in',
  'ind.in',
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'org.au',
  'net.au',
  'co.jp',
  'co.nz',
  'com.sg',
  'com.br',
  'com.hk',
]);

const OFFICIAL_DOMAIN_ALLOWLIST = new Set([
  'uidai.gov.in',
  'cybercrime.gov.in',
  'sancharsaathi.gov.in',
  'gac.gov.in',
  'incometax.gov.in',
  'epfindia.gov.in',
  'parivahan.gov.in',
  'digilocker.gov.in',
  'parichay.nic.in',
  'mygov.in',
  'rbi.org.in',
  'npci.org.in',
  'bhimupi.org.in',
  'sbi.co.in',
  'onlinesbi.sbi',
  'hdfcbank.com',
  'icicibank.com',
  'axisbank.com',
  'kotak.com',
  'bankofbaroda.in',
  'canarabank.com',
  'pnbindia.in',
  'paytm.com',
  'phonepe.com',
  'verdixshield.in',
  'airtel.in',
  'jio.com',
  'irctc.co.in',
  'amazon.in',
  'flipkart.com',
  'instagram.com',
  'facebook.com',
  'whatsapp.com',
]);

const VISUAL_BRAND_CLONE_PATTERNS: Array<{ brand: string; pattern: RegExp }> = [
  { brand: 'SBI', pattern: /(?:sb1|sbl|onlinesb1|onlinesbi[-_.](?:login|kyc|verify|update)|sbi[-_.](?:kyc|verify|update|login|secure|support|bank|refund|reward))/i },
  { brand: 'HDFC', pattern: /(?:hdfc[-_.](?:kyc|verify|update|login|secure|support)|hdtc|hdff|hdfcbnk)/i },
  { brand: 'ICICI', pattern: /(?:icic1|1cici|icici[-_.](?:kyc|verify|update|login|secure|bank))/i },
  { brand: 'AXIS', pattern: /(?:ax1s|axis[-_.](?:kyc|verify|update|login|secure|bank))/i },
  { brand: 'KOTAK', pattern: /(?:k0tak|kotak[-_.](?:kyc|verify|update|login|secure|bank))/i },
  { brand: 'PNB', pattern: /(?:pnb[-_.](?:kyc|verify|update|login|secure|bank))/i },
  { brand: 'CANARA', pattern: /(?:canara[-_.](?:kyc|verify|update|login|secure|bank))/i },
  { brand: 'BOB', pattern: /(?:bankofbaroda[-_.](?:kyc|verify|update|login|secure))/i },
  { brand: 'UIDAI', pattern: /(?:uida1|aadhaar[-_.](?:kyc|verify|update|login|portal)|uidai[-_.](?:kyc|verify|update|login|portal))/i },
  { brand: 'RBI/NPCI', pattern: /(?:rbi[-_.](?:kyc|claim|verify|fund|refund)|npci[-_.](?:kyc|verify|refund|dispute))/i },
  { brand: 'PAYTM/UPI', pattern: /(?:paytm[-_.](?:kyc|cashback|verify|gift)|paytrn|phonepe[-_.](?:kyc|cashback|reward)|ph0nepe|gpay[-_.](?:kyc|cashback|reward)|bhim[-_.](?:kyc|verify|reward))/i },
  { brand: 'GOV/TAX/EPFO', pattern: /(?:irctc[-_.](?:refund|ticket|verify|kyc)|incometax[-_.](?:refund|verify|login|portal)|epfo[-_.](?:claim|kyc|passbook|login)|parivahan[-_.](?:challan|verify|pay)|digilocker[-_.](?:verify|login))/i },
];

const OPEN_REDIRECT_PARAM_KEYS = new Set([
  'url',
  'q',
  'next',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'return',
  'returnurl',
  'return_to',
  'target',
  'dest',
  'destination',
  'to',
  'continue',
  'goto',
  'out',
  'link',
]);

const PROTECTED_SHORT_BRANDS = ['sbi', 'rbi', 'pnb', 'bob', 'jio'] as const;
const PROTECTED_LONG_BRANDS = [
  'hdfc',
  'icici',
  'axis',
  'kotak',
  'canara',
  'paytm',
  'phonepe',
  'gpay',
  'bhim',
  'uidai',
  'irctc',
  'incometax',
  'epfo',
  'npci',
  'airtel',
  'aadhaar',
  'mygov',
  'digilocker',
  'parivahan',
  'sancharsaathi',
  'onlinesbi',
  'hdfcbank',
  'icicibank',
  'axisbank',
  'pnbindia',
] as const;

const CONFUSABLE_CHAR_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0410': 'a',
  '\u0435': 'e', '\u0415': 'e',
  '\u0451': 'e', '\u0401': 'e',
  '\u0456': 'i', '\u0406': 'i',
  '\u0457': 'i', '\u0407': 'i',
  '\u043E': 'o', '\u041E': 'o',
  '\u0440': 'p', '\u0420': 'p',
  '\u0441': 'c', '\u0421': 'c',
  '\u0443': 'y', '\u0423': 'y',
  '\u0445': 'x', '\u0425': 'x',
  '\u0455': 's', '\u0405': 's',
  '\u0458': 'j', '\u0408': 'j',
  '\u04BB': 'h', '\u04BA': 'h',
  '\u0501': 'd',
  '\u03B1': 'a', '\u0391': 'a',
  '\u03B5': 'e', '\u0395': 'e',
  '\u03B9': 'i', '\u0399': 'i',
  '\u03BF': 'o', '\u039F': 'o',
  '\u03C1': 'p', '\u03A1': 'p',
  '\u03C4': 't', '\u03A4': 't',
  '\u03C5': 'u', '\u03A5': 'u',
  '\u03C7': 'x', '\u03A7': 'x',
  '\u03BD': 'v',
};

function decodePunycodeLabel(label: string): string {
  const lower = label.toLowerCase();
  if (!lower.startsWith('xn--')) return lower;
  const encoded = lower.slice(4);
  if (!encoded) return lower;
  try {
    const base = 36;
    const tMin = 1;
    const tMax = 26;
    const skew = 38;
    const damp = 700;
    const initialBias = 72;
    const initialN = 128;

    const output: number[] = [];
    const delim = encoded.lastIndexOf('-');
    let idx = 0;
    if (delim > 0) {
      for (let j = 0; j < delim; j += 1) {
        const cp = encoded.charCodeAt(j);
        if (cp >= 0x80) return lower;
        output.push(cp);
      }
      idx = delim + 1;
    }

    let n = initialN;
    let i = 0;
    let bias = initialBias;

    const adapt = (delta: number, numPoints: number, firstTime: boolean): number => {
      let d = firstTime ? Math.floor(delta / damp) : delta >> 1;
      d += Math.floor(d / numPoints);
      let k = 0;
      while (d > ((base - tMin) * tMax) >> 1) {
        d = Math.floor(d / (base - tMin));
        k += base;
      }
      return Math.floor(k + ((base - tMin + 1) * d) / (d + skew));
    };

    while (idx < encoded.length) {
      const oldi = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (idx >= encoded.length) return lower;
        const cp = encoded.charCodeAt(idx++);
        let digit = 36;
        if (cp >= 48 && cp <= 57) digit = cp - 22;
        else if (cp >= 97 && cp <= 122) digit = cp - 97;
        else return lower;

        if (digit > Math.floor((0x7fffffff - i) / w)) return lower;
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        if (w > Math.floor(0x7fffffff / (base - t))) return lower;
        w *= base - t;
      }

      const outLen = output.length + 1;
      bias = adapt(i - oldi, outLen, oldi === 0);
      n += Math.floor(i / outLen);
      i %= outLen;
      if (n > 0x10ffff) return lower;
      output.splice(i, 0, n);
      i += 1;
    }

    return String.fromCodePoint(...output);
  } catch {
    return lower;
  }
}

export function decodePunycodeDomain(domain: string): string {
  return domain
    .split('.')
    .map((lbl) => (lbl.toLowerCase().startsWith('xn--') ? decodePunycodeLabel(lbl) : lbl))
    .join('.');
}

function normalizeConfusableString(raw: string, mapLToI = false): string {
  let out = '';
  for (const ch of raw.normalize('NFKC')) {
    out += CONFUSABLE_CHAR_MAP[ch] ?? ch.toLowerCase();
  }
  out = out
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/\$/g, 's')
    .replace(/@/g, 'a')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
  if (mapLToI) {
    out = out.replace(/l/g, 'i');
  }
  return out;
}

function levenshteinDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const dp: number[] = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    let prev = i - 1;
    dp[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[b.length];
}

function isDomainIpLiteral(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return false;
  if (clean.includes(':')) return true; // IPv6 host
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) return true; // Dotted IPv4
  if (/^0x[0-9a-f]{1,8}$/i.test(clean)) return true; // Hex integer IPv4
  if (/^\d{7,10}$/.test(clean)) return true; // Decimal DWORD IPv4
  return false;
}

export interface DomainParts {
  normalizedHost: string;
  publicSuffix: string;
  registrableDomain: string;
  subdomain: string;
  isIpHost: boolean;
}

export function parseDomainParts(hostname: string): DomainParts {
  const clean = hostname
    .trim()
    .toLowerCase()
    .replace(/^www\./, '')
    .replace(/:\d+$/, '')
    .replace(/\.$/, '');

  if (!clean) {
    return { normalizedHost: '', publicSuffix: '', registrableDomain: '', subdomain: '', isIpHost: false };
  }

  if (isDomainIpLiteral(clean)) {
    return {
      normalizedHost: clean,
      publicSuffix: '',
      registrableDomain: clean,
      subdomain: '',
      isIpHost: true,
    };
  }

  const labels = clean.split('.').filter(Boolean);
  if (labels.length < 2) {
    return {
      normalizedHost: clean,
      publicSuffix: '',
      registrableDomain: clean,
      subdomain: '',
      isIpHost: false,
    };
  }

  const lastTwo = labels.slice(-2).join('.');
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
    if (labels.length === 2) {
      return {
        normalizedHost: clean,
        publicSuffix: lastTwo,
        registrableDomain: clean,
        subdomain: '',
        isIpHost: false,
      };
    }
    return {
      normalizedHost: clean,
      publicSuffix: lastTwo,
      registrableDomain: labels.slice(-3).join('.'),
      subdomain: labels.slice(0, -3).join('.'),
      isIpHost: false,
    };
  }

  return {
    normalizedHost: clean,
    publicSuffix: labels[labels.length - 1],
    registrableDomain: labels.slice(-2).join('.'),
    subdomain: labels.slice(0, -2).join('.'),
    isIpHost: false,
  };
}

export function isAllowlistedHost(hostname: string): boolean {
  const parts = parseDomainParts(hostname);
  if (!parts.normalizedHost || parts.isIpHost) return false;
  if (/(?:^|\.)xn--/i.test(parts.normalizedHost) || /[^\x00-\x7F]/.test(parts.normalizedHost)) {
    return false;
  }
  if (
    OFFICIAL_INDIAN_SUFFIXES.has(parts.publicSuffix) &&
    parts.registrableDomain.endsWith(`.${parts.publicSuffix}`)
  ) {
    return true;
  }
  if (OFFICIAL_DOMAIN_ALLOWLIST.has(parts.registrableDomain)) {
    return true;
  }
  return false;
}

export interface TextSignalRule {
  pattern: RegExp;
  category: string;
  weight: number;
  reason: string;
  taxonomyHint?: ScamTaxonomyId;
}

const TEXT_SIGNAL_RULES: TextSignalRule[] = [
  {
    pattern: /(?:digital arrest|parcel with illegal items|illegal items|narcotics parcel|arrest warrant|legal arrest warrant|stay on video call|do not disconnect|don't disconnect|skype interrogation|video call warrant|aadhaar linked to crime|money laundering warrant|ಗೃಹಬಂಧನ|ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್|ಅರೆಸ್ಟ್ ವಾರಂಟ್|ಕರೆ ಕಟ್ ಮಾಡಬೇಡಿ|arrest maadtivi|video call cut madbedi|cut madbedi|parcel seize|डिजिटल अरेस्ट|गिरफ्तारी वारंट|वारंट|वीडियो कॉल|कॉल मत काटना|फोन मत काटो|डिस्कनेक्ट मत करो|call mat kaatna|giraftar|டிஜிட்டல் கைது|கைது வாரண்ட்|வீடியோ கால்|அழைப்பைத் துண்டிக்க வேண்டாம்|డిజిటల్ అరెస్ట్|అరెస్ట్ వారెంట్|వీడియో కాల్|डिजिटल अटक|अटक वॉरंट|व्हिडिओ कॉल|ডিজিটাল অ্যারেস্ট|গ্রেপ্তার|ওয়ারেন্ট|ভিডিও কল)/gi,
    category: 'Digital Arrest / Law Enforcement Coercion',
    weight: 42,
    reason: 'Exhibits law enforcement / Customs / CBI / ED / TRAI impersonation or coercive video-call ("do not disconnect") threat.',
    taxonomyHint: 'voice_clone_digital_arrest',
  },
  {
    pattern: /(?:forward to \d+\+?\s*groups|share with \d+ friends|claim cashback|\bpm kisan\b.*(?:click|link|claim)|free recharge.*(?:claim|click|forward)|diwali gift.*(?:claim|forward)|lucky draw winner|lottery winner|forward maadi|nijavaglu|fake ankonde|claim ₹?\s?\d+|claim rs\.?\s?\d+|reward claim|ನಿಜವಾಗ್ಲೂ|ನಿಜವಾಗಲು|ಫಾರ್ವರ್ಡ್|ಉಚಿತ ರೀಚಾರ್ಜ್|ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್|ಗುಂಪುಗಳಿಗೆ|मुफ्त रिचार्ज|फ्री रिचार्ज|फॉरवर्ड करें|பரிசு.*கிளிக்|இலவச ரீசார்ஜ்|ఉచిత రీఛార్జ్|मोफत रिचार्ज|ফ্রি রিচার্জ)/gi,
    category: 'Viral Referral / Cashback Bait',
    weight: 36,
    reason: 'Exhibits viral WhatsApp referral, PM Kisan / cashback lure, or regional Kanglish/Hinglish forwarding bait.',
    taxonomyHint: 'viral_whatsapp_referral',
  },
  {
    pattern: /(?:kyc suspended|kyc expired|kyc blocked|kyc pending|update your kyc|complete your kyc|verify your kyc|re-?kyc immediately|account will be blocked|account suspended|account will be closed|blocked today|suspended today|khata band|account block agutte|turant update kare|aadhaar suspended|aadhaar blocked|pan suspended|pan blocked|enter upi pin|upi pin to receive|pin to receive|collect request|approve autopay|approve mandate|share your otp|send your otp|tell your otp|forward otp|ಕೆವೈಸಿ.*(?:ಅಪ್ಡೇಟ್|ಬ್ಲಾಕ್)|ಖಾತೆ ಬ್ಲಾಕ್|ಖಾತೆ ಸ್ಥಗಿತ|केवाईसी.*(?:अपडेट|बंद|ब्लॉक)|खाता बंद|खाता ब्लॉक|खाता निलंबित|यूपीआई पिन|पिन डालें|கேஒய்சி.*(?:புதுப்பிக்க|முடக்கப்படும்)|கணக்கு முடக்கப்படும்|யுபிஐ பின்|కెవైసి.*(?:అప్‌డేట్|బ్లాక్)|ఖాతా బ్లాక్|యూపీఐ పిన్|केवायसी.*(?:अपडेट|बंद)|खाते बंद|यूपीआय पिन|কেওয়াইসি.*(?:আপডেট|বন্ধ)|অ্যাকাউন্ট বন্ধ|ইউপিআই পিন)/gi,
    category: 'Banking / KYC / UPI Phishing',
    weight: 40,
    reason: 'Pressures victim around KYC expiry, account suspension, UPI PIN entry, or AutoPay mandate approval.',
    taxonomyHint: 'upi_phishing_bank_fraud',
  },
  {
    pattern: /(?:install apk|download apk|install app|\.apk\b|allow unknown sources|accessibility permission|instant loan approved|zero cibil loan|7-day loan|ಸಾಲ ಆ್ಯಪ್|ತಕ್ಷಣ ಸಾಲ.*ಆ್ಯಪ್|तुरंत लोन.*ऐप|बिना सिबिल|உடனடி கடன்.*செயலி|తక్షణ లోన్.*యాప్)/gi,
    category: 'Malicious APK / Predatory Loan',
    weight: 48,
    reason: 'References sideloaded .APK installation, Accessibility permissions, or predatory zero-CIBIL instant loan lures.',
    taxonomyHint: 'fake_loan_apk',
  },
  {
    pattern: /(?:morphed photo|explicit video|recorded video call|leak to your contacts|pay or leak|sextortion|deepfake video|ಬ್ಲ್ಯಾಕ್‌ಮೇಲ್|ವಿಡಿಯೋ ಲೀಕ್|ब्लैकमेल|वीडियो लीक|அசிங்க வீடியோ|బ్లాక్‌మెయిల్|ब्लॅकमेल|ব্ল্যাকমেইল)/gi,
    category: 'Deepfake / Sextortion Coercion',
    weight: 48,
    reason: 'Detects deepfake or video-call extortion language threatening contact-list leaks.',
    taxonomyHint: 'deepfake_sextortion',
  },
  {
    pattern: /(?:\burgent action\b|within \d+ hours|immediately or|last warning|final notice|act now|suspended today|blocked today|blocked tonight|account frozen|ತಕ್ಷಣ.*ಇಲ್ಲದಿದ್ದರೆ|तुरंत करें|अभी.*नहीं तो|उसी वक्त|உடனடியாக|వెంటనే|ताबडतोब|অবিলম্বে)/gi,
    category: 'Coercive Urgency',
    weight: 22,
    reason: 'Uses high-pressure deadline or coercive urgency language to suppress verification.',
  },
  {
    pattern: /(?:part-time task|telegram task|prepaid task|guaranteed daily profit|double your crypto|usdt investment|vip trading group)/gi,
    category: 'Task / Crypto Investment Bait',
    weight: 38,
    reason: 'Matches prepaid Telegram task or guaranteed-return crypto/trading scheme patterns.',
    taxonomyHint: 'fake_ecommerce_crypto_task',
  },
  {
    pattern: /(?:send.*6-digit code|share.*6-digit code|link device.*code|linked devices.*qr|old number got blocked|cloned account|fake id.*money|sent money to my friend|ghostpairing|qr scan to verify|ಲಿಂಕ್ ಡಿವೈಸ್|लिंक डिवाइस|अकाउंट हैक)/gi,
    category: 'Account Takeover / GhostPairing',
    weight: 40,
    reason: 'Indicates 6-digit verification code harvesting, Linked Devices GhostPairing, or account cloning.',
    taxonomyHint: 'account_takeover_ghostpairing',
  },
];

export const RESOLUTION_BLUEPRINTS: Record<ScamTaxonomyId, ResolutionBlueprint> = {
  deepfake_sextortion: {
    scam_id: 'deepfake_sextortion',
    title: 'AI Deepfake Sextortion & Morphed Media',
    trigger_condition: 'hive_deepfake_score > 0.75 || reality_defender_fake == true',
    urgency_level: 'CRITICAL',
    self_solve_actions: [
      {
        step: 1,
        action_name: 'Block Media Hash Globally',
        description: 'Generate a local cryptographic hash on StopNCII.org (or NCMEC Take It Down for minors) so major platforms block uploads automatically.',
        tool_url: 'https://stopncii.org/',
        requires_forensic_pdf: false,
      },
      {
        step: 2,
        action_name: 'Submit Platform Takedown',
        description: 'Report the impersonating account with your Veridex Forensic Report attached.',
        tool_url: 'https://help.instagram.com/contact/636276399721841',
        requires_forensic_pdf: true,
      },
      {
        step: 3,
        action_name: 'Lock Social Privacy & Warn Contacts',
        description: 'Set friend lists to private and send a one-click WhatsApp status alert warning contacts not to engage with morphed media.',
        tool_url: 'https://takeitdown.ncmec.org/',
        requires_forensic_pdf: false,
      },
    ],
    govt_escalation: {
      helpline: '1930',
      portal_name: 'National Cyber Crime Reporting Portal',
      portal_url: 'https://cybercrime.gov.in/',
      category_to_select: 'Women/Child Related Crime or Cyber Bullying/Sexting',
      required_evidence: ['Veridex Forensic PDF', 'Profile URL', 'Chat Screenshots'],
      secondary_portals: [
        { name: 'Tele-MANAS Mental Health Helpline (14416)', url: 'https://telemanas.mohfw.gov.in/' },
      ],
    },
  },
  voice_clone_digital_arrest: {
    scam_id: 'voice_clone_digital_arrest',
    title: 'Voice-Clone & "Digital Arrest" Impersonation Call',
    trigger_condition: 'synthetic_voice_score > 0.70 || digital_arrest_keywords == true',
    urgency_level: 'CRITICAL',
    self_solve_actions: [
      {
        step: 1,
        action_name: 'Disconnect Call Immediately',
        description: 'Indian Police, CBI, NCB, and Customs never conduct arrests, bail, or verification over WhatsApp or Skype video calls.',
        tool_url: 'https://cybercrime.gov.in/',
        requires_forensic_pdf: false,
      },
      {
        step: 2,
        action_name: 'Report Caller & IMEI on Chakshu',
        description: 'Deep-link to Sanchar Saathi Chakshu to report the fraudulent caller number and spoofed official ID.',
        tool_url: 'https://sancharsaathi.gov.in/sfc/',
        requires_forensic_pdf: false,
      },
    ],
    govt_escalation: {
      helpline: '1930',
      portal_name: 'National Cyber Crime Reporting Portal',
      portal_url: 'https://cybercrime.gov.in/',
      category_to_select: 'Online Financial Fraud / Impersonation',
      required_evidence: ['Caller Screenshots', 'Phone Numbers', 'Veridex Forensic PDF'],
      secondary_portals: [
        { name: 'Sanchar Saathi Chakshu', url: 'https://sancharsaathi.gov.in/sfc/' },
        { name: 'Tele-MANAS Support (14416)', url: 'https://telemanas.mohfw.gov.in/' },
      ],
    },
  },
  upi_phishing_bank_fraud: {
    scam_id: 'upi_phishing_bank_fraud',
    title: 'UPI, Phishing & Unauthorized Bank Fraud',
    trigger_condition: 'safe_browsing_flag == true || upi_collect_phish == true',
    urgency_level: 'CRITICAL',
    self_solve_actions: [
      {
        step: 1,
        action_name: 'Call 1930 & Trigger Bank Nodal Officer Freeze Email',
        description: 'Use the in-app Bank Nodal Officer Dispute Generator with your 12-digit UTR within 3 days under RBI Zero-Liability guidelines.',
        tool_url: 'https://cms.rbi.org.in/',
        requires_forensic_pdf: true,
      },
      {
        step: 2,
        action_name: 'Cancel UPI AutoPay Mandates & Freeze Cards',
        description: 'Open GPay/PhonePe/Paytm -> Autopay / Mandates to revoke hidden recurring debits and block debit/credit cards via banking app.',
        tool_url: 'https://www.npci.org.in/what-we-do/upi/dispute-redressal-mechanism',
        requires_forensic_pdf: false,
      },
    ],
    govt_escalation: {
      helpline: '1930',
      portal_name: 'National Cyber Crime Reporting Portal',
      portal_url: 'https://cybercrime.gov.in/',
      category_to_select: 'Online Financial Fraud -> UPI / Internet Banking',
      required_evidence: ['12-Digit UTR Number', 'Payment Screenshot', 'Bank Nodal Officer Email Receipt', 'Veridex Forensic PDF'],
      secondary_portals: [
        { name: 'RBI Ombudsman (CMS)', url: 'https://cms.rbi.org.in/' },
      ],
    },
  },
  fake_loan_apk: {
    scam_id: 'fake_loan_apk',
    title: 'Fake Instant Loan Apps & Malicious APKs',
    trigger_condition: 'apk_detected == true || virustotal_malicious > 0',
    urgency_level: 'CRITICAL',
    self_solve_actions: [
      {
        step: 1,
        action_name: 'Enable Airplane Mode & Revoke Permissions',
        description: 'Turn on Airplane Mode immediately, revoke Contacts, SMS, Camera, Storage, and Accessibility permissions, clear cache/data, and uninstall.',
        tool_url: 'https://sachet.rbi.org.in/',
        requires_forensic_pdf: false,
      },
      {
        step: 2,
        action_name: 'Reset Credentials from a Clean Device',
        description: 'Change Gmail and banking passwords from a separate trusted device and verify lender registration on RBI Sachet.',
        tool_url: 'https://sachet.rbi.org.in/',
        requires_forensic_pdf: false,
      },
    ],
    govt_escalation: {
      helpline: '1930',
      portal_name: 'National Cyber Crime Reporting Portal',
      portal_url: 'https://cybercrime.gov.in/',
      category_to_select: 'Cyber Crime -> Extortion / Malicious App',
      required_evidence: ['APK SHA-256 Hash', 'Harassment Screenshots', 'Veridex Forensic PDF'],
      secondary_portals: [
        { name: 'RBI Sachet Portal', url: 'https://sachet.rbi.org.in/' },
        { name: 'Report App on Google Play Protect', url: 'https://support.google.com/googleplay/answer/2812853' },
      ],
    },
  },
  fake_ecommerce_crypto_task: {
    scam_id: 'fake_ecommerce_crypto_task',
    title: 'Fake E-Commerce, Crypto & Part-Time "Task" Scams',
    trigger_condition: 'domain_age_days < 30 || task_crypto_bait == true',
    urgency_level: 'HIGH',
    self_solve_actions: [
      {
        step: 1,
        action_name: 'Generate Card Chargeback Letter',
        description: 'Use the in-app Chargeback Generator ("Goods Not Received / Counterfeit") for debit/credit card payments.',
        tool_url: 'https://consumerhelpline.gov.in/',
        requires_forensic_pdf: true,
      },
      {
        step: 2,
        action_name: 'Export Telegram/WhatsApp Logs Before Deletion',
        description: 'Export group chats, wallet addresses, and UTR receipts immediately before scammers delete channels.',
        tool_url: 'https://scores.sebi.gov.in/',
        requires_forensic_pdf: true,
      },
    ],
    govt_escalation: {
      helpline: '1930',
      portal_name: 'National Cyber Crime Reporting Portal',
      portal_url: 'https://cybercrime.gov.in/',
      category_to_select: 'Online Financial Fraud / Investment Fraud',
      required_evidence: ['Chat Export Logs', 'Domain WHOIS / Age Flag', 'Transaction Receipts', 'Veridex Forensic PDF'],
      secondary_portals: [
        { name: 'National Consumer Helpline', url: 'https://consumerhelpline.gov.in/' },
        { name: 'E-Daakhil', url: 'https://edaakhil.nic.in/' },
        { name: 'SEBI SCORES', url: 'https://scores.sebi.gov.in/' },
        { name: 'RBI Ombudsman (CMS)', url: 'https://cms.rbi.org.in/' },
      ],
    },
  },
  viral_whatsapp_referral: {
    scam_id: 'viral_whatsapp_referral',
    title: 'Viral WhatsApp Referral & Phishing Link',
    trigger_condition: 'viral_referral_bait == true && suspicious_tld == true',
    urgency_level: 'HIGH',
    self_solve_actions: [
      {
        step: 1,
        action_name: 'Post Chain-Breaker Warning in Group',
        description: 'Send a 1-tap English/Kannada Chain-Breaker reply in the group so contacts do not click or forward.',
        tool_url: 'https://safebrowsing.google.com/safebrowsing/report_phish/',
        requires_forensic_pdf: false,
      },
      {
        step: 2,
        action_name: 'Submit Registrar Abuse & Browser Blocklist',
        description: 'Auto-draft a registrar/hosting phishing takedown email and submit the URL to Web & Sandbox Telemetry blocklists.',
        tool_url: 'https://safebrowsing.google.com/safebrowsing/report_phish/',
        requires_forensic_pdf: false,
      },
    ],
    govt_escalation: {
      helpline: '1930',
      portal_name: 'Sanchar Saathi Chakshu & Cybercrime Portal',
      portal_url: 'https://sancharsaathi.gov.in/sfc/',
      category_to_select: 'Suspected Fraud Communication / Phishing Link',
      required_evidence: ['Full Phishing URL', 'Sender Phone Number', 'Group Forward Screenshot'],
      secondary_portals: [
        { name: 'National Cyber Crime Portal', url: 'https://cybercrime.gov.in/' },
      ],
    },
  },
  social_impersonation_clone: {
    scam_id: 'social_impersonation_clone',
    title: 'Fake / Cloned Social Media Profile (Impersonation)',
    trigger_condition: 'impersonation_clone == true',
    urgency_level: 'HIGH',
    self_solve_actions: [
      {
        step: 1,
        action_name: 'Publish Viral Network Alert',
        description: 'Generate and post an Instagram Story card and WhatsApp broadcast warning friends not to send money.',
        tool_url: 'https://help.instagram.com/contact/636276399721841',
        requires_forensic_pdf: false,
      },
      {
        step: 2,
        action_name: 'Submit Direct Web Impersonation Form',
        description: 'Use official web takedown links (work even if the scammer blocked you) with your Forensic PDF attached.',
        tool_url: 'https://help.instagram.com/contact/636276399721841',
        requires_forensic_pdf: true,
      },
    ],
    govt_escalation: {
      helpline: '1930',
      portal_name: 'Grievance Appellate Committee (IT Rules 24-72h)',
      portal_url: 'https://gac.gov.in/',
      category_to_select: 'Impersonation / Unresolved Platform Grievance',
      required_evidence: ['Cloned Profile URL', 'Platform Ticket Reference', 'Veridex Forensic PDF'],
      secondary_portals: [
        { name: 'National Cyber Crime Portal', url: 'https://cybercrime.gov.in/' },
      ],
    },
  },
  account_takeover_ghostpairing: {
    scam_id: 'account_takeover_ghostpairing',
    title: 'Hacked Account Takeover & WhatsApp GhostPairing',
    trigger_condition: 'account_takeover == true || ghostpairing == true',
    urgency_level: 'CRITICAL',
    self_solve_actions: [
      {
        step: 1,
        action_name: 'Kick Out Unauthorized WhatsApp Linked Devices',
        description: 'Open WhatsApp -> Settings -> Linked Devices and log out all unrecognized Web/Desktop sessions or re-verify SMS OTP.',
        tool_url: 'https://www.instagram.com/hacked/',
        requires_forensic_pdf: false,
      },
      {
        step: 2,
        action_name: 'Use Verified Official Recovery Endpoints',
        description: 'Use instagram.com/hacked (Video Selfie Verification), facebook.com/hacked, or Google Account Recovery directly—never Google search "recovery agents".',
        tool_url: 'https://www.facebook.com/hacked',
        requires_forensic_pdf: false,
      },
    ],
    govt_escalation: {
      helpline: '1930',
      portal_name: 'National Cyber Crime Reporting Portal',
      portal_url: 'https://cybercrime.gov.in/',
      category_to_select: 'Hacking / Unauthorized Account Access',
      required_evidence: ['Account Handle/Number', 'Friend Payment UTRs (if scammed)', 'Veridex Forensic PDF'],
    },
  },
  benign_communication: {
    scam_id: 'benign_communication',
    title: 'Low-Risk / Benign Communication',
    trigger_condition: 'total_score < 28',
    urgency_level: 'LOW',
    self_solve_actions: [
      {
        step: 1,
        action_name: 'Standard Verification Hygiene',
        description: 'No high-risk scam indicators were detected. Continue verifying unexpected requests via official apps rather than links.',
        tool_url: 'https://cybercrime.gov.in/',
        requires_forensic_pdf: false,
      },
    ],
    govt_escalation: {
      helpline: '1930',
      portal_name: 'National Cyber Crime Reporting Portal (Reference Only)',
      portal_url: 'https://cybercrime.gov.in/',
      category_to_select: 'General Advisory',
      required_evidence: ['No incident escalation required unless unexpected debit occurred'],
    },
  },
};

export function extractUrlsFromText(text: string): string[] {
  const regex =
    /(?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+(?:\.[a-z0-9-]+)+@)(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"']*)|(?:[a-z0-9-]+\.)+(?:buzz|xyz|top|click|loan|win|vip|tk|ml|ga|cf|gq|icu|shop|club|work|cn|ru|com|in|org|net|co\.in|gov\.in|nic\.in|ac\.in|edu\.in|org\.in|res\.in|sbi|ly|gy|gd|at|cc|gl|info|site|online|link)(?:\/[^\s<>"']*)?|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/[^\s<>"']*)?/gi;
  const matches = text.match(regex) || [];
  const unique = new Set<string>();
  for (const m of matches) {
    const trimmed = m.replace(/[),.;!?]+$/, '');
    if (!trimmed) continue;
    unique.add(trimmed);
  }
  return Array.from(unique);
}

function extractRedirectTargetHost(rawParamVal: string): string | null {
  let candidate = rawParamVal.trim();
  for (let i = 0; i < 2; i++) {
    try {
      const dec = decodeURIComponent(candidate);
      if (dec === candidate) break;
      candidate = dec;
    } catch {
      break;
    }
  }
  if (!/^(?:https?:\/\/|\/\/|www\.)/i.test(candidate)) return null;
  const normalized = candidate.startsWith('//')
    ? `https:${candidate}`
    : candidate.startsWith('www.')
      ? `https://${candidate}`
      : candidate;
  try {
    return new URL(normalized).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return null;
  }
}

function detectBrandSimilarity(
  domainParts: DomainParts,
  decodedDomain: string
): { brandSimilarityMatch: string | null; isKeywordStuffed: boolean } {
  const prefixSlice = decodedDomain
    .slice(0, Math.max(0, decodedDomain.length - (domainParts.publicSuffix ? domainParts.publicSuffix.length + 1 : 0)))
    .replace(/\.+$/, '');
  const labels = prefixSlice.split('.').filter(Boolean);
  const sld = labels[labels.length - 1] || '';
  const allTokens = labels.flatMap((l) => l.split(/[-_]+/).filter(Boolean));
  const squashedSld = normalizeConfusableString(sld.replace(/[-_]/g, ''), false);

  // 1. Exact hyphenated/token brand hit or high-risk keyword stuffing inside SLD/subdomain
  for (const shortBrand of PROTECTED_SHORT_BRANDS) {
    if (allTokens.some((tok) => normalizeConfusableString(tok, false) === shortBrand)) {
      return { brandSimilarityMatch: `${shortBrand.toUpperCase()} (Token Spoof)`, isKeywordStuffed: true };
    }
    if (
      squashedSld.includes(shortBrand) &&
      /(?:kyc|verify|update|login|secure|support|care|bank|online|refund|reward|claim|portal|official|gift|free)/i.test(
        squashedSld
      )
    ) {
      return { brandSimilarityMatch: `${shortBrand.toUpperCase()} (Keyword Stuffing)`, isKeywordStuffed: true };
    }
  }

  for (const brand of PROTECTED_LONG_BRANDS) {
    for (const tok of allTokens) {
      const norm = normalizeConfusableString(tok, false);
      const normWithL = normalizeConfusableString(tok, true);
      if (norm === brand || normWithL === brand) {
        return { brandSimilarityMatch: `${brand.toUpperCase()} (Domain Spoof)`, isKeywordStuffed: true };
      }
      if (brand === 'axis') {
        if (norm.includes('axis') && /(?:bank|kyc|login|verify|update|secure|pay)/i.test(squashedSld)) {
          return { brandSimilarityMatch: 'AXIS (Keyword Stuffing)', isKeywordStuffed: true };
        }
        continue;
      }
      if (norm.includes(brand) || normWithL.includes(brand)) {
        return { brandSimilarityMatch: `${brand.toUpperCase()} (Keyword Stuffing)`, isKeywordStuffed: true };
      }
    }
    if (brand !== 'axis' && squashedSld.includes(brand)) {
      return { brandSimilarityMatch: `${brand.toUpperCase()} (Keyword Stuffing)`, isKeywordStuffed: true };
    }
  }

  // 2. Levenshtein typosquatting & character-doubling checks
  const candidates = Array.from(new Set([sld, ...allTokens])).filter((c) => c.length >= 3);
  for (const cand of candidates) {
    const norm = normalizeConfusableString(cand, false);
    const normL = normalizeConfusableString(cand, true);

    for (const shortBrand of PROTECTED_SHORT_BRANDS) {
      if (norm === shortBrand || (shortBrand !== 'rbi' && normL === shortBrand)) {
        return { brandSimilarityMatch: `${shortBrand.toUpperCase()} (Homoglyph)`, isKeywordStuffed: false };
      }
      // Match doubled-letter typosquats (sbii, ssbi, pnbb, jioo) or transposed sbi
      if (
        norm.length >= 3 &&
        norm.length <= 4 &&
        levenshteinDistance(norm, shortBrand) === 1 &&
        (norm.startsWith(shortBrand) || norm.endsWith(shortBrand))
      ) {
        return { brandSimilarityMatch: `${shortBrand.toUpperCase()} (Typosquat ~${cand})`, isKeywordStuffed: false };
      }
    }

    for (const brand of PROTECTED_LONG_BRANDS) {
      if (Math.abs(norm.length - brand.length) > 2) continue;
      const maxDist = brand.length >= 8 ? 2 : 1;
      const dist = Math.min(levenshteinDistance(norm, brand), levenshteinDistance(normL, brand));
      if (dist > 0 && dist <= maxDist) {
        return { brandSimilarityMatch: `${brand.toUpperCase()} (Typosquat ~${cand})`, isKeywordStuffed: false };
      }
    }
  }

  return { brandSimilarityMatch: null, isKeywordStuffed: false };
}

export function parseUrlIndicator(rawUrl: string): {
  indicator: ParsedUrlIndicator;
  score: number;
  reasons: string[];
  isAllowlisted: boolean;
  isHighRiskSpoof: boolean;
} {
  const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
  let domain = rawUrl.toLowerCase();
  let search = '';
  let pathname = '';
  let hasCredentialSpoofing = false;
  let credentialUserHint: string | null = null;
  let searchParams: URLSearchParams | null = null;

  try {
    const parsed = new URL(normalized);
    domain = parsed.hostname.toLowerCase().replace(/^www\./, '').replace(/^\[|\]$/g, '');
    search = parsed.search;
    pathname = parsed.pathname;
    searchParams = parsed.searchParams;
    if (parsed.username || parsed.password || /^https?:\/\/[^/?#]+@/i.test(normalized)) {
      hasCredentialSpoofing = true;
      credentialUserHint = parsed.username
        ? decodeURIComponent(parsed.username)
        : normalized.replace(/^https?:\/\//i, '').split('@')[0] || null;
    }
  } catch {
    const authority = normalized.replace(/^https?:\/\//i, '').split(/[/?#]/)[0] || '';
    if (authority.includes('@')) {
      hasCredentialSpoofing = true;
      credentialUserHint = authority.split('@')[0] || null;
      domain =
        authority.split('@').pop()?.toLowerCase().replace(/^www\./, '').replace(/^\[|\]$/g, '') || domain;
    } else {
      domain = authority.toLowerCase().replace(/^www\./, '').replace(/^\[|\]$/g, '');
    }
  }

  const domainParts = parseDomainParts(domain);
  const decodedDomain = domainParts.isIpHost ? domain : decodePunycodeDomain(domain);
  const tld = domainParts.publicSuffix || '';
  const topLabelTld = tld.includes('.') ? tld.split('.').pop() || tld : tld;
  const isIpHost = domainParts.isIpHost;
  const isShortener = URL_SHORTENERS.has(domainParts.registrableDomain) || URL_SHORTENERS.has(domain);
  const suspiciousTld = SUSPICIOUS_TLDS.has(tld) || SUSPICIOUS_TLDS.has(topLabelTld);
  const isRootAllowlisted = isAllowlistedHost(domain);

  let hasOpenRedirect = false;
  let redirectTargetHost: string | null = null;
  if (searchParams) {
    for (const [k, v] of searchParams.entries()) {
      if (OPEN_REDIRECT_PARAM_KEYS.has(k.toLowerCase())) {
        const targetHost = extractRedirectTargetHost(v);
        if (targetHost && targetHost !== domain && !isAllowlistedHost(targetHost)) {
          hasOpenRedirect = true;
          redirectTargetHost = targetHost;
          break;
        }
      }
    }
  }

  const homographScriptsDetected: string[] = [];
  if (/(?:^|\.)xn--/i.test(domain)) {
    homographScriptsDetected.push('Punycode (xn--)');
  }
  if (/[\u0400-\u04FF\u0500-\u052F]/.test(decodedDomain)) {
    homographScriptsDetected.push('Cyrillic');
  }
  if (/[\u0370-\u03FF]/.test(decodedDomain)) {
    homographScriptsDetected.push('Greek');
  }
  if (/[^\x00-\x7F]/.test(decodedDomain) && homographScriptsDetected.every((s) => s.startsWith('Punycode'))) {
    homographScriptsDetected.push('Non-ASCII Confusable');
  }
  if (/[a-z]/i.test(decodedDomain) && /[^\x00-\x7F]/.test(decodedDomain)) {
    homographScriptsDetected.push('Mixed-Script');
  }

  const hasPunycodeOrHomoglyph =
    /(?:^|\.)xn--/i.test(domain) || /[^\x00-\x7F]/.test(domain) || /[^\x00-\x7F]/.test(decodedDomain);

  // Strict hyphenated official-TLD spoof check (e.g., uidai-gov.in, sbi-nic.in, iit-ac.in, rbi-org.in, sbi-sbi.in)
  const decodedParts = isIpHost ? domainParts : parseDomainParts(decodedDomain);
  const hostPrefixLabels = (decodedParts.subdomain ? `${decodedParts.subdomain}.` : '') + decodedParts.registrableDomain;
  const isHyphenatedOfficialTldSpoof =
    !isRootAllowlisted &&
    !isIpHost &&
    ((decodedParts.publicSuffix === 'in' &&
      decodedParts.registrableDomain
        .split('.')
        .slice(0, -1)
        .some((lbl) => /-(?:gov|nic|ac|edu|org|res|sbi)$/i.test(lbl))) ||
      /(?:^|[.-])(?:uidai|sbi|rbi|npci|irctc|epfo|incometax|aadhaar|mygov|parichay|digilocker|onlinesbi)[-_](?:gov|nic|ac|edu|org|res|sbi)(?:[-.]|$)/i.test(
        hostPrefixLabels
      ) ||
      /(?:^|\.)[a-z0-9-]+-(?:gov|nic|ac|edu|res|sbi)-in(?:\.|$)/i.test(decodedDomain));

  // Strict embedded official subdomain spoof check (e.g., uidai.gov.in.evil.com, onlinesbi.sbi.login.top)
  const isEmbeddedOfficialSubdomainSpoof =
    !isRootAllowlisted &&
    !isIpHost &&
    Boolean(decodedParts.subdomain) &&
    (/(?:^|\.)(?:gov|nic|ac|edu|org|res)\.in(?:\.|$)/i.test(decodedParts.subdomain) ||
      Array.from(OFFICIAL_DOMAIN_ALLOWLIST).some((officialRoot) => {
        const lowerSub = decodedParts.subdomain.toLowerCase();
        return lowerSub === officialRoot || lowerSub.endsWith(`.${officialRoot}`);
      }));

  let brandImpersonation: string | null = null;
  let brandSimilarityMatch: string | null = null;

  if (!isRootAllowlisted && !isIpHost) {
    const simResult = detectBrandSimilarity(decodedParts, decodedDomain);
    if (simResult.brandSimilarityMatch) {
      brandSimilarityMatch = simResult.brandSimilarityMatch;
      brandImpersonation = simResult.brandSimilarityMatch;
    }

    if (!brandImpersonation) {
      for (const clone of VISUAL_BRAND_CLONE_PATTERNS) {
        if (clone.pattern.test(decodedDomain)) {
          brandImpersonation = `${clone.brand} Visual Clone`;
          brandSimilarityMatch = brandImpersonation;
          break;
        }
      }
    }

    if (!brandImpersonation) {
      for (const brand of BRAND_KEYWORDS) {
        if (brand.length <= 3) {
          if (pathname.toLowerCase().includes(`/${brand}`) && suspiciousTld) {
            brandImpersonation = brand.toUpperCase();
            break;
          }
          continue;
        }
        if (decodedDomain.includes(brand) || pathname.toLowerCase().includes(brand)) {
          if (brand === 'axis' && !decodedDomain.includes('axis')) continue;
          brandImpersonation = brand.toUpperCase();
          break;
        }
      }
    }
  }

  const hasSuspiciousParams = /(&s=wa|\?\d{5,}|token=|claim=|gift=|kyc|verify)/i.test(`${pathname}${search}`);
  const hasExecutablePayload = /\.(apk|exe|zip)(\?|$)/i.test(rawUrl);
  const estimatedFreshDomain = suspiciousTld || hasPunycodeOrHomoglyph;

  const flags: string[] = [];
  let score = 0;
  const reasons: string[] = [];
  let isHighRiskSpoof = false;
  let isCriticalSpoof = false;

  if (hasCredentialSpoofing) {
    flags.push('Credential / Userinfo Spoofing (@)');
    score += 35;
    isHighRiskSpoof = true;
    isCriticalSpoof = true;
    reasons.push(
      `URL uses "@" credential spoofing to mask the real destination host (${domain}).`
    );
  }

  if (hasOpenRedirect) {
    flags.push(`Open Redirect (-> ${redirectTargetHost})`);
    score += 35;
    isHighRiskSpoof = true;
    isCriticalSpoof = true;
    reasons.push(
      `URL contains an open-redirect parameter pointing outside official domains to "${redirectTargetHost}".`
    );
  }

  if (!isRootAllowlisted) {
    if (isHyphenatedOfficialTldSpoof) {
      flags.push('CRITICAL BRAND SPOOF (Hyphenated Official TLD)');
      score += 35;
      isHighRiskSpoof = true;
      isCriticalSpoof = true;
      reasons.push(
        `CRITICAL BRAND SPOOF: Domain "${decodedDomain}" uses a hyphenated official-TLD impersonation (actual registrable domain: "${domainParts.registrableDomain}").`
      );
    }
    if (isEmbeddedOfficialSubdomainSpoof) {
      flags.push('CRITICAL BRAND SPOOF (Embedded Official Subdomain)');
      score += 35;
      isHighRiskSpoof = true;
      isCriticalSpoof = true;
      reasons.push(
        `CRITICAL BRAND SPOOF: Subdomain "${decodedParts.subdomain}" mimics an official site while routing to unrelated root domain "${domainParts.registrableDomain}".`
      );
    }
    if (hasPunycodeOrHomoglyph) {
      const scriptTag = homographScriptsDetected.length > 0 ? homographScriptsDetected.join('/') : 'IDN';
      flags.push(`IDN Punycode / Homoglyph Spoof (${scriptTag})`);
      score += 35;
      isHighRiskSpoof = true;
      isCriticalSpoof = true;
      reasons.push(
        `Domain "${domain}" (decoded: "${decodedDomain}") uses ${scriptTag} homoglyphs to impersonate a trusted destination.`
      );
    }
    if (isIpHost) {
      flags.push('Raw IP Host Literal');
      score += 35;
      isHighRiskSpoof = true;
      isCriticalSpoof = true;
      reasons.push(`URL uses raw IP address (${domain}) instead of a verifiable registered domain.`);
    }
    if (brandSimilarityMatch) {
      flags.push(`Brand Similarity / Spoof (${brandSimilarityMatch})`);
      score += 35;
      isHighRiskSpoof = true;
      isCriticalSpoof = true;
      reasons.push(
        `Domain "${decodedDomain}" exhibits high brand similarity or keyword-stuffing targeting ${brandSimilarityMatch} outside official domains.`
      );
    } else if (brandImpersonation) {
      flags.push(`Brand lookalike (${brandImpersonation})`);
      score += 30;
      if (brandImpersonation.includes('Visual Clone') || suspiciousTld) {
        isHighRiskSpoof = true;
        isCriticalSpoof = true;
      }
      reasons.push(`Domain or path impersonates ${brandImpersonation} outside official domains.`);
    }
    if (suspiciousTld) {
      flags.push(`High-risk TLD (.${tld})`);
      score += 20;
      reasons.push(`Domain "${domain}" uses high-abuse TLD (.${tld}).`);
    }
    if (isShortener) {
      flags.push('Unverified URL Shortener');
      score += 30;
      reasons.push(`Obfuscated shortener (${domain}) hides the real destination host.`);
    }
    if (hasSuspiciousParams) {
      flags.push('Tracking / Referral Query');
      score += 12;
      reasons.push(`URL contains viral referral or credential-harvesting query parameters.`);
    }
    if (hasExecutablePayload) {
      flags.push('Direct executable/.APK payload');
      score += 35;
      isHighRiskSpoof = true;
      isCriticalSpoof = true;
      reasons.push(`Link points directly to an Android .APK or executable payload.`);
    }
  } else if (!hasCredentialSpoofing && !hasOpenRedirect) {
    flags.push('Verified Official Domain Allowlist');
  }

  const effectiveAllowlisted =
    isRootAllowlisted &&
    !hasCredentialSpoofing &&
    !hasOpenRedirect &&
    !hasPunycodeOrHomoglyph &&
    !isHyphenatedOfficialTldSpoof &&
    !isEmbeddedOfficialSubdomainSpoof;

  return {
    indicator: {
      url: rawUrl,
      domain,
      tld,
      registrableDomain: domainParts.registrableDomain || domain,
      subdomain: domainParts.subdomain,
      publicSuffix: domainParts.publicSuffix || tld,
      decodedDomain,
      isIpHost,
      isShortener,
      suspiciousTld,
      brandImpersonation,
      brandSimilarityMatch,
      isHyphenatedOfficialTldSpoof,
      isEmbeddedOfficialSubdomainSpoof,
      isCriticalSpoof,
      homographScriptsDetected,
      hasSuspiciousParams,
      hasCredentialSpoofing,
      hasOpenRedirect,
      hasPunycodeOrHomoglyph,
      estimatedFreshDomain,
      redirectTargetHost,
      credentialUserHint,
      flags,
    },
    score: Math.min(35, score),
    reasons,
    isAllowlisted: effectiveAllowlisted,
    isHighRiskSpoof,
  };
}

export function analyzeThreatDeterministic(
  input: string,
  channel: AnalysisChannel = 'Auto',
  options?: {
    fileName?: string;
    radarIndicators?: string[];
    apkInspection?: ApkInspectionResult | null;
    mediaMetadata?: MediaMetadataSummary | null;
    liveIntel?: {
      domainAgeDays?: number | null;
      safeBrowsingFlagged?: boolean;
      virusTotalMalicious?: number;
    };
  }
): DeterministicAnalysisResult {
  const trimmed = input.trim();
  const lower = trimmed.toLowerCase();
  const fileName = (options?.fileName || '').toLowerCase();
  const upiParsed: ParsedUpiUri | null = parseUpiPaymentUri(trimmed);

  let channelDetected: AnalysisChannel = channel;
  if (channel === 'Auto') {
    if (fileName.endsWith('.apk') || /\.apk\b/i.test(trimmed)) {
      channelDetected = 'Media / APK';
    } else if (/^https?:\/\//i.test(trimmed) && !trimmed.includes(' ')) {
      channelDetected = 'URL';
    } else if (upiParsed || /(?:\butr\b|\bupi\b|\bcollect\b|\bautopay\b|\bmandate\b|\bgpay\b|\bphonepe\b|\bpaytm\b|₹|ಯುಪಿಐ|यूपीआई)/i.test(trimmed)) {
      channelDetected = 'Payment Request';
    } else if (/\b(subject:|dear customer|from:|unsubscribe)\b/i.test(trimmed)) {
      channelDetected = 'Email';
    } else {
      channelDetected = 'SMS';
    }
  }

  const highlightedPhrases: HighlightedPhrase[] = [];
  const reasonsDetected: string[] = [];
  let textScore = 0;
  let inferredTaxonomy: ScamTaxonomyId = 'benign_communication';
  let bestHintWeight = 0;

  // Guard against legitimate bank safety disclaimers / educational security messages
  const isOfficialStatementDisclaimer =
    /official netbanking|monthly (?:e-)?statement|never call asking for|never share (?:your )?(?:otp|pin|upi pin|aadhaar|password)|do not share (?:your )?(?:otp|pin)/i.test(trimmed) &&
    !/http:\/\/[^\s]+\.(?:xyz|buzz|top|click)|enter upi pin|video call|arrest warrant|do not disconnect|@/i.test(trimmed);

  const pushHighlight = (phrase: string, category: string, weight: number, start: number, end: number) => {
    const overlaps = highlightedPhrases.some(
      (existing) => !(end <= existing.start || start >= existing.end)
    );
    if (!overlaps && phrase.trim().length > 0) {
      highlightedPhrases.push({ phrase, category, weight, start, end });
    }
  };

  if (!isOfficialStatementDisclaimer) {
    for (const rule of TEXT_SIGNAL_RULES) {
      rule.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      let matchCount = 0;
      while ((match = rule.pattern.exec(trimmed)) !== null) {
        if (match[0].length === 0) {
          rule.pattern.lastIndex += 1;
          continue;
        }
        matchCount += 1;
        pushHighlight(match[0], rule.category, rule.weight, match.index, match.index + match[0].length);
      }
      if (matchCount > 0) {
        const multiHitBonus = Math.min(18, (matchCount - 1) * 6);
        textScore += rule.weight + multiHitBonus;
        reasonsDetected.push(rule.reason);
        if (rule.taxonomyHint && rule.weight + multiHitBonus >= bestHintWeight) {
          bestHintWeight = rule.weight + multiHitBonus;
          inferredTaxonomy = rule.taxonomyHint;
        }
      }
    }
  }

  const urls = extractUrlsFromText(trimmed);
  const urlIndicators: ParsedUrlIndicator[] = [];
  let urlScore = 0;
  let hasAllowlistedUrlOnly = urls.length > 0;
  let hasHighRiskSpoofUrl = false;
  let hasShortenerUrl = false;

  for (const u of urls) {
    const parsed = parseUrlIndicator(u);
    urlIndicators.push(parsed.indicator);
    urlScore = Math.max(urlScore, parsed.score);
    if (parsed.isHighRiskSpoof || parsed.indicator.isCriticalSpoof) {
      hasHighRiskSpoofUrl = true;
    }
    if (parsed.indicator.isShortener) {
      hasShortenerUrl = true;
    }
    if (!parsed.isAllowlisted) {
      hasAllowlistedUrlOnly = false;
      if (parsed.score > 0) {
        const idx = trimmed.indexOf(u);
        if (idx >= 0) {
          pushHighlight(u, 'Suspicious / Spoofed URL', parsed.score, idx, idx + u.length);
        }
      }
    }
    for (const r of parsed.reasons) {
      if (!reasonsDetected.includes(r)) reasonsDetected.push(r);
    }
  }

  let behaviorScore = 0;

  if (fileName.endsWith('.apk') || /\.apk\b/i.test(trimmed)) {
    behaviorScore += 25;
    reasonsDetected.push('Android .APK package detected outside Google Play Store.');
    inferredTaxonomy = 'fake_loan_apk';
  }

  if (options?.apkInspection && options.apkInspection.dangerousPermissions.length > 0) {
    behaviorScore += options.apkInspection.riskBoost;
    reasonsDetected.push(options.apkInspection.summary);
    inferredTaxonomy = 'fake_loan_apk';
  }

  if (upiParsed && upiParsed.riskBoost > 0) {
    behaviorScore += upiParsed.riskBoost;
    for (const flag of upiParsed.suspiciousFlags) {
      if (!reasonsDetected.includes(flag)) reasonsDetected.push(flag);
    }
    if (inferredTaxonomy === 'benign_communication') {
      inferredTaxonomy = 'upi_phishing_bank_fraud';
    }
  } else if (/(upi:\/\/pay|collect request)/i.test(trimmed) && /(urgent|kyc|reward|refund|prize|cashback|ತಕ್ಷಣ|तुरंत)/i.test(trimmed)) {
    behaviorScore += 18;
    reasonsDetected.push('Combines UPI payment handle with reward/KYC lure.');
    if (inferredTaxonomy === 'benign_communication') inferredTaxonomy = 'upi_phishing_bank_fraud';
  }

  if (options?.mediaMetadata && options.mediaMetadata.aiToolMarkers.length > 0) {
    behaviorScore += 12;
    reasonsDetected.push(
      `Media EXIF/chunk inspection detected editing/generative software tag(s): ${options.mediaMetadata.aiToolMarkers.join(', ')}.`
    );
  }

  // Language-agnostic structural signals ONLY when paired with suspicious URL or scam keywords (prevents false positives on clean text/domains)
  if (!isOfficialStatementDisclaimer && !hasAllowlistedUrlOnly) {
    const hasRiskContext = textScore >= 18 || urlScore >= 12 || hasHighRiskSpoofUrl;
    const currencyRegex = /(?:₹|\$|€|£|Rs\.?|INR|USDT)\s*[0-9][0-9,]*(?:\.[0-9]+)?|\b(?:100%|0%)\b/gi;
    let cMatch: RegExpExecArray | null;
    let hasCurrencyLure = false;
    while ((cMatch = currencyRegex.exec(trimmed)) !== null) {
      if (hasRiskContext || /claim|gift|loan|cashback|banthu|sigutte|इनाम|ಸಾಲ|लोन|कॅशबॅक|ಬಂತು/i.test(trimmed)) {
        hasCurrencyLure = true;
        pushHighlight(cMatch[0], 'Financial / Reward Amount Lure', 12, cMatch.index, cMatch.index + cMatch[0].length);
      }
    }
    if (hasCurrencyLure && (urlScore >= 12 || /!|claim|gift|loan|cashback|banthu|sigutte|इनाम|ಸಾಲ|लोन|कॅशबॅक|ಬಂತು/i.test(trimmed))) {
      behaviorScore += 12;
      reasonsDetected.push('Combines monetary/percentage lure with suspicious link, loan, or urgency formatting.');
    }

    const phoneOrOtpRegex = /(?:\+91[-\s]?[6-9]\d{9}\b|\b1800[-\s]?\d{3,}\b|\b[6-9]\d{9}\b|\b\d{6}\b(?=\s*(?:code|otp|pin|verification|ಕೋಡ್|कोड)))/gi;
    let pMatch: RegExpExecArray | null;
    let hasPhoneOrOtp = false;
    while ((pMatch = phoneOrOtpRegex.exec(trimmed)) !== null) {
      if (hasRiskContext) {
        hasPhoneOrOtp = true;
        pushHighlight(pMatch[0], 'Contact / Verification Code Signal', 10, pMatch.index, pMatch.index + pMatch[0].length);
      }
    }
    if (hasPhoneOrOtp && hasRiskContext) {
      behaviorScore += 10;
      reasonsDetected.push('Includes unverified phone number or 6-digit code alongside coercive urgency or suspicious link.');
    }

    const urgentPunctMatch = trimmed.match(/!{2,}|\b(?:URGENT|FINAL NOTICE|ARREST WARRANT|ACCOUNT BLOCKED|ACCOUNT SUSPENDED)\b/g);
    if (urgentPunctMatch && urgentPunctMatch.length > 0 && (urlScore >= 12 || textScore > 0)) {
      behaviorScore += 10;
      const token = urgentPunctMatch[0];
      const idx = trimmed.indexOf(token);
      if (idx >= 0) pushHighlight(token, 'Urgency Formatting Signal', 10, idx, idx + token.length);
      reasonsDetected.push('Uses high-urgency formatting (ALL-CAPS alerts or repeated exclamation marks).');
    }
  }

  if (urlIndicators.some((u) => u.suspiciousTld || u.hasSuspiciousParams) && inferredTaxonomy === 'viral_whatsapp_referral') {
    behaviorScore += 12;
  }
  if (/whatsapp|instagram|facebook|telegram/i.test(lower) && /(impersonat|cloned|fake account|hacked|ghostpairing|linked device)/i.test(lower)) {
    behaviorScore += 14;
    if (/ghostpairing|linked device|linked devices|hacked|video selfie|6-digit code/i.test(lower)) {
      inferredTaxonomy = 'account_takeover_ghostpairing';
    } else if (inferredTaxonomy === 'benign_communication') {
      inferredTaxonomy = 'social_impersonation_clone';
    }
  }
  if (inferredTaxonomy === 'voice_clone_digital_arrest') {
    behaviorScore += 18;
  }

  const radarMatches: string[] = [];
  if (options?.radarIndicators?.length) {
    for (const ind of options.radarIndicators) {
      if (ind && lower.includes(ind.toLowerCase())) {
        radarMatches.push(ind);
      }
    }
  }
  if (radarMatches.length > 0) {
    behaviorScore += 20;
    reasonsDetected.unshift(`Matched crowdsourced Scam Radar indicator: ${radarMatches.join(', ')}`);
  }

  const liveDomainAgeDays = options?.liveIntel?.domainAgeDays;
  const hasLiveFreshDomain =
    !hasAllowlistedUrlOnly &&
    urlIndicators.length > 0 &&
    typeof liveDomainAgeDays === 'number' &&
    liveDomainAgeDays < 30;
  const hasLiveThreatIntelHit =
    Boolean(options?.liveIntel?.safeBrowsingFlagged) ||
    Number(options?.liveIntel?.virusTotalMalicious || 0) > 0;

  if (hasLiveFreshDomain) {
    reasonsDetected.push(
      `Newly registered domain alert (${liveDomainAgeDays} days old via live RDAP/WHOIS lookup on non-allowlisted domain).`
    );
  }
  if (hasLiveThreatIntelHit) {
    reasonsDetected.push('Live Web & Sandbox Telemetry threat feed flagged this target.');
  }

  // Normalize bounded sub-scores
  textScore = Math.min(60, textScore);
  urlScore = Math.min(35, urlScore);
  behaviorScore = Math.min(25, behaviorScore);
  let totalScore = Math.min(100, textScore + urlScore + behaviorScore);

  // Taxonomy & Hard Veto floor calibration (cannot be diluted by polite/benign text)
  if (hasHighRiskSpoofUrl || hasLiveThreatIntelHit) {
    totalScore = Math.max(totalScore, 85);
    urlScore = 35;
    behaviorScore = Math.max(behaviorScore, 20);
    if (inferredTaxonomy === 'benign_communication') {
      inferredTaxonomy = 'upi_phishing_bank_fraud';
    }
  } else if (hasLiveFreshDomain || (hasShortenerUrl && !hasAllowlistedUrlOnly)) {
    totalScore = Math.max(totalScore, 65);
    urlScore = Math.max(urlScore, 30);
    behaviorScore = Math.max(behaviorScore, 15);
    if (inferredTaxonomy === 'benign_communication') {
      inferredTaxonomy = 'upi_phishing_bank_fraud';
    }
  } else if (inferredTaxonomy === 'voice_clone_digital_arrest' && highlightedPhrases.length >= 2) {
    totalScore = Math.max(totalScore, 88);
    textScore = Math.max(textScore, 55);
    behaviorScore = Math.max(behaviorScore, 22);
  } else if (
    inferredTaxonomy === 'fake_loan_apk' &&
    (fileName.endsWith('.apk') ||
      /\.apk\b/i.test(trimmed) ||
      (options?.apkInspection && options.apkInspection.dangerousPermissions.length >= 2) ||
      highlightedPhrases.length >= 2)
  ) {
    totalScore = Math.max(totalScore, 92);
    textScore = Math.max(textScore, 55);
    behaviorScore = Math.max(behaviorScore, 25);
  } else if (inferredTaxonomy === 'deepfake_sextortion' && textScore >= 40) {
    totalScore = Math.max(totalScore, 88);
  } else if (inferredTaxonomy === 'upi_phishing_bank_fraud' && (highlightedPhrases.length >= 2 || urlScore >= 16 || (upiParsed && upiParsed.riskBoost >= 18))) {
    totalScore = Math.max(totalScore, 82);
  } else if (inferredTaxonomy === 'account_takeover_ghostpairing' && (highlightedPhrases.length >= 2 || textScore >= 40)) {
    totalScore = Math.max(totalScore, 80);
  } else if (inferredTaxonomy === 'viral_whatsapp_referral' && (highlightedPhrases.length >= 2 || urlScore >= 16)) {
    totalScore = Math.max(totalScore, 78);
  }

  // Zero-false-positives ceiling for verified official root domains without spoofing or coercion
  if (hasAllowlistedUrlOnly && !hasHighRiskSpoofUrl && !hasLiveThreatIntelHit && textScore === 0 && behaviorScore <= 4) {
    totalScore = Math.min(8, totalScore);
  }

  totalScore = Math.min(100, totalScore);

  let verdict: ThreatVerdict = 'Safe';
  if (totalScore >= 75) {
    verdict = 'Potentially Fraudulent';
  } else if (totalScore >= 28) {
    verdict = 'Suspicious';
  }

  if (verdict !== 'Safe' && inferredTaxonomy === 'benign_communication') {
    if (urlIndicators.some((u) => u.hasSuspiciousParams || u.suspiciousTld) && /airtel|diwali|gift|jio|free|pm kisan|cashback/i.test(lower)) {
      inferredTaxonomy = 'viral_whatsapp_referral';
    } else {
      inferredTaxonomy = 'upi_phishing_bank_fraud';
    }
  }
  if (verdict === 'Safe') {
    inferredTaxonomy = 'benign_communication';
    if (reasonsDetected.length === 0) {
      reasonsDetected.push('No coercive urgency, suspicious TLDs, credential harvesting, or malicious APK signals detected.');
    }
  }

  const baseBlueprint = RESOLUTION_BLUEPRINTS[inferredTaxonomy];
  const hasCriticalCoercion =
    /(?:do not disconnect|don't disconnect|immediately|arrest warrant|seized|digital arrest|ಬಂಧನ|ಕರೆ ಕಟ್ ಮಾಡಬೇಡಿ|गिरफ्तार|कॉल मत काटना)/i.test(
      trimmed
    );
  const elevatedUrgency =
    baseBlueprint.urgency_level === 'CRITICAL' || hasCriticalCoercion || totalScore >= 85
      ? 'CRITICAL'
      : totalScore >= 65
        ? 'HIGH'
        : baseBlueprint.urgency_level;

  const resolutionBlueprint: ResolutionBlueprint = {
    ...baseBlueprint,
    urgency_level: verdict === 'Safe' ? 'LOW' : elevatedUrgency,
  };

  return {
    channelDetected,
    verdict,
    breakdown: {
      textScore,
      urlScore,
      behaviorScore,
      totalScore,
    },
    scamId: inferredTaxonomy,
    scamLabel: resolutionBlueprint.title,
    highlightedPhrases: highlightedPhrases.sort((a, b) => a.start - b.start),
    urlIndicators,
    reasonsDetected,
    resolutionBlueprint,
    radarMatches,
  };
}

export function parsePaymentScreenshotText(rawText: string): ExtractedPaymentFields {
  const normalized = rawText.replace(/\s+/g, ' ').trim();
  const utrMatch =
    normalized.match(/(?:UTR|Ref(?:erence)?(?:\s*No\.?)?|Txn\s*ID|Transaction\s*ID)\s*[:#-]?\s*([0-9]{12})/i) ||
    normalized.match(/\b([0-9]{12})\b/);
  const amountMatch = normalized.match(/(?:₹|Rs\.?|INR)\s*([0-9,]+(?:\.[0-9]{1,2})?)/i);
  const dateMatch = normalized.match(
    /\b(\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{2,4}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4})\b/i
  );
  const upiMatch = normalized.match(/\b([a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,})\b/);

  return {
    utr: utrMatch ? utrMatch[1] : null,
    amountInr: amountMatch ? amountMatch[1].replace(/,/g, '') : null,
    date: dateMatch ? dateMatch[1] : null,
    upiId: upiMatch ? upiMatch[1] : null,
    rawText: normalized,
  };
}

const CLASSES: ThreatVerdict[] = ['Safe', 'Suspicious', 'Potentially Fraudulent'];

export function computeEvaluationMetrics(records: EvaluatedRecord[]): EvaluationSummary {
  const confusionMatrix: Record<ThreatVerdict, Record<ThreatVerdict, number>> = {
    Safe: { Safe: 0, Suspicious: 0, 'Potentially Fraudulent': 0 },
    Suspicious: { Safe: 0, Suspicious: 0, 'Potentially Fraudulent': 0 },
    'Potentially Fraudulent': { Safe: 0, Suspicious: 0, 'Potentially Fraudulent': 0 },
  };

  const labeled = records.filter((r) => {
    if (r.groundTruth && CLASSES.includes(r.groundTruth)) return true;
    return r.feedbackStatus === 'correct';
  });

  const falsePositives: string[] = [];
  const falseNegatives: string[] = [];

  for (const rec of labeled) {
    const actual: ThreatVerdict =
      rec.groundTruth && CLASSES.includes(rec.groundTruth) ? rec.groundTruth : rec.predicted;
    confusionMatrix[actual][rec.predicted] += 1;

    if (actual === 'Safe' && rec.predicted !== 'Safe') {
      falsePositives.push(rec.id);
    }
    if (actual !== 'Safe' && rec.predicted === 'Safe') {
      falseNegatives.push(rec.id);
    }
  }

  let correctTotal = 0;
  const perClass: ClassMetrics[] = CLASSES.map((cls) => {
    const tp = confusionMatrix[cls][cls];
    correctTotal += tp;
    let fp = 0;
    let fn = 0;
    let support = 0;
    for (const other of CLASSES) {
      support += confusionMatrix[cls][other];
      if (other !== cls) {
        fp += confusionMatrix[other][cls];
        fn += confusionMatrix[cls][other];
      }
    }
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    return {
      label: cls,
      precision,
      recall,
      f1Score,
      support,
    };
  });

  const totalLabeled = labeled.length;
  const accuracy = totalLabeled > 0 ? correctTotal / totalLabeled : 0;
  const activeClasses = perClass.filter((c) => c.support > 0 || confusionMatrix[c.label][c.label] > 0);
  const denom = activeClasses.length || 1;
  const macroPrecision = activeClasses.reduce((sum, c) => sum + c.precision, 0) / denom;
  const macroRecall = activeClasses.reduce((sum, c) => sum + c.recall, 0) / denom;
  const macroF1 = activeClasses.reduce((sum, c) => sum + c.f1Score, 0) / denom;

  return {
    totalLabeled,
    accuracy,
    macroPrecision,
    macroRecall,
    macroF1,
    perClass,
    confusionMatrix,
    falsePositives,
    falseNegatives,
  };
}
