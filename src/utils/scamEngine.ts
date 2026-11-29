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
  isIpHost: boolean;
  isShortener: boolean;
  suspiciousTld: boolean;
  brandImpersonation: string | null;
  hasSuspiciousParams: boolean;
  estimatedFreshDomain: boolean;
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
]);

const BRAND_KEYWORDS = [
  'airtel',
  'jio',
  'sbi',
  'hdfc',
  'icici',
  'axis',
  'paytm',
  'phonepe',
  'gpay',
  'rbi',
  'npci',
  'aadhaar',
  'pan',
  'irctc',
  'amazon',
  'flipkart',
  'instagram',
  'whatsapp',
  'cbi',
  'customs',
];

const OFFICIAL_DOMAIN_ALLOWLIST = new Set([
  'sbi.co.in',
  'onlinesbi.sbi',
  'hdfcbank.com',
  'icicibank.com',
  'axisbank.com',
  'airtel.in',
  'jio.com',
  'npci.org.in',
  'rbi.org.in',
  'cybercrime.gov.in',
  'sancharsaathi.gov.in',
  'gac.gov.in',
  'irctc.co.in',
  'amazon.in',
  'flipkart.com',
  'instagram.com',
  'facebook.com',
  'whatsapp.com',
]);

export interface TextSignalRule {
  pattern: RegExp;
  category: string;
  weight: number;
  reason: string;
  taxonomyHint?: ScamTaxonomyId;
}

const TEXT_SIGNAL_RULES: TextSignalRule[] = [
  {
    pattern: /(?:digital arrest|cyber\s*crime|parcel desk|parcel with illegal items|illegal items|narcotics parcel|arrest warrant|legal arrest warrant|legal notice|stay on video call|do not disconnect|don't disconnect|skype interrogation|video call warrant|aadhaar linked to crime|money laundering warrant|police verification|ಗೃಹಬಂಧನ|ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್|ಅರೆಸ್ಟ್ ವಾರಂಟ್|ಬಂಧನ|ಪೊಲೀಸ್|ಕಸ್ಟಮ್ಸ್|ಸಿಬಿಐ|ಸೈಬರ್ ಕ್ರೈಮ್|ಪಾರ್ಸೆಲ್|ಪಾರ್ಸಲ್|ಜಪ್ತಿ|ವೀಡಿಯೊ ಕರೆ|ವೀಡಿಯೊ ಕಾಲ್|ಕರೆ ಕಟ್ ಮಾಡಬೇಡಿ|arrest maadtivi|video call cut madbedi|cut madbedi|parcel seize|डिजिटल अरेस्ट|गिरफ्तार|गिरफ्तारी|वारंट|कस्टम्स|सीबीआई|फेडएक्स|पार्सल|जब्त|अवैध सामान|वीडियो कॉल|कॉल मत काटना|फोन मत काटो|डिस्कनेक्ट मत करो|call mat kaatna|giraftar|டிஜிட்டல் கைது|கைது வாரண்ட்|கைது|சுங்கத்துறை|சிபிஐ|வீடியோ கால்|பார்சல்|பறிமுதல்|அழைப்பைத் துண்டிக்க வேண்டாம்|డిజిటల్ అరెస్ట్|అరెస్ట్ వారెంట్|అరెస్ట్|కస్టమ్స్|సీబీఐ|వీడియో కాల్|పార్శిల్|సీజ్|डिजिटल अटक|अटक वॉरंट|अटक|कस्टम्स|सीबीआय|व्हिडिओ कॉल|पार्सल|जप्त|ডিজিটাল অ্যারেস্ট|গ্রেপ্তার|ওয়ারেন্ট|কাস্টমস|সিবিআই|ভিডিও কল|পার্সেল|জব্দ|\b(?:CBI|ED|NCB|TRAI|customs|seized|video call)\b)/gi,
    category: 'Digital Arrest / Law Enforcement Coercion',
    weight: 42,
    reason: 'Exhibits law enforcement / Customs / CBI / ED / TRAI impersonation or coercive video-call ("do not disconnect") threat.',
    taxonomyHint: 'voice_clone_digital_arrest',
  },
  {
    pattern: /(?:forward to \d+\+?\s*groups|\bforward to\b|\bgroups\b|share with \d+ friends|claim cashback|\bpm kisan\b|free recharge|diwali gift|lucky draw|lottery winner|forward maadi|nijavaglu|fake ankonde|sigutte|banthu|\bjaldi\b|\bturant\b|claim ₹?\s?\d+|claim rs\.?\s?\d+|reward claim|ನಿಜವಾಗ್ಲೂ|ನಿಜವಾಗಲು|ಸಿಗುತ್ತೆ|ಫಾರ್ವರ್ಡ್|ಮುಫ್ಟ್|ಉಚಿತ ರೀಚಾರ್ಜ್|ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್|ಬಂತು|ಗುಂಪುಗಳಿಗೆ|इनाम|कैशबैक|शेयर करें|फॉरवर्ड करें|मुफ्त रिचार्ज|फ्री रिचार्ज|पीएम किसान|लॉटरी|பரிசு|கேஷ்பேக்|பகிரவும்|இலவச ரீசார்ஜ்|బహుమతి|క్యాష్‌బ్యాక్|షేర్ చేయండి|ఉచిత రీఛార్జ్|बक्षीस|कॅशबॅक|फॉरवर्ड करा|मोफत रिचार्ज|পুরস্কার|ক্যাশব্যাক|শেয়ার করুন|ফ্রি রিচার্জ)/gi,
    category: 'Viral Referral / Cashback Bait',
    weight: 36,
    reason: 'Exhibits viral WhatsApp referral, PM Kisan / cashback lure, or regional Kanglish/Hinglish forwarding bait.',
    taxonomyHint: 'viral_whatsapp_referral',
  },
  {
    pattern: /(?:kyc suspended|kyc expired|\bkyc\b|upi autopay|\bautopay\b|account suspended|account will be blocked|blocked today|khata band|account block agutte|turant update kare|pan update|aadhaar update|\baadhaar\b|verify otp|upi pin|enter upi pin|pin to receive|collect request|mandate approve|ಕೆವೈಸಿ|ಖಾತೆ ಬ್ಲಾಕ್|ಖಾತೆ ಸ್ಥಗಿತ|ಆಧಾರ್|ಪ್ಯಾನ್|ಯುಪಿಐ|ಪಿನ್|केवाईसी|खाता बंद|खाता ब्लॉक|खाता निलंबित|आधार|पैन कार्ड|पैन अपडेट|यूपीआई पिन|पिन डालें|கேஒய்சி|கணக்கு முடக்கப்படும்|ஆதார்|பான்|யுபிஐ பின்|కెవైసి|ఖాతా బ్లాక్|ఆధార్|పాన్|యూపీఐ పిన్|केवायसी|खाते बंद|आधार|पॅन|यूपीआय पिन|কেওয়াইসি|অ্যাকাউন্ট বন্ধ|আধার|প্যান|ইউপিআই পিন)/gi,
    category: 'Banking / KYC / UPI Phishing',
    weight: 40,
    reason: 'Pressures victim around KYC expiry, account suspension, Aadhaar/PAN update, UPI PIN, or AutoPay mandate.',
    taxonomyHint: 'upi_phishing_bank_fraud',
  },
  {
    pattern: /(?:install apk|download apk|install app|\.apk\b|allow unknown sources|accessibility permission|instant loan approved|instant loan|zero cibil|7-day loan|ಸಾಲ|ಲೋನ್|ತಕ್ಷಣ ಸಾಲ|लोन|क्रेडिट|तुरंत लोन|बिना सिबिल|கடன்|உடனடி கடன்|రుణం|తక్షణ లోన్|कर्ज|লোন|তাৎক্ষণিক লোন)/gi,
    category: 'Malicious APK / Predatory Loan',
    weight: 48,
    reason: 'References sideloaded .APK installation, Accessibility permissions, or predatory zero-CIBIL instant loan lures.',
    taxonomyHint: 'fake_loan_apk',
  },
  {
    pattern: /(?:morphed photo|\bmorphed\b|explicit video|recorded video call|leak to your contacts|pay or leak|sextortion|deepfake video|\bdeepfake\b|ಬ್ಲ್ಯಾಕ್‌ಮೇಲ್|ವಿಡಿಯೋ ಲೀಕ್|ब्लैकमेल|वीडियो लीक|அசிங்க வீடியோ|బ్లాక్‌మెయిల్|ब्लॅकमेल|ব্ল্যাকমেইল)/gi,
    category: 'Deepfake / Sextortion Coercion',
    weight: 48,
    reason: 'Detects deepfake or video-call extortion language threatening contact-list leaks.',
    taxonomyHint: 'deepfake_sextortion',
  },
  {
    pattern: /(?:\burgent\b|within \d+ hours|immediately|last warning|act now|suspended today|blocked today|blocked tonight|frozen|\btoday\b|ತಕ್ಷಣ|ಈಗಲೇ|तुरंत|अभी|फौरन|उसी वक्त|உடனடியாக|వెంటనే|ताबडतोब|অবিলম্বে)/gi,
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
    pattern: /(?:6-digit code|six digit code|verification code|link device|linked devices|old number got blocked|cloned account|fake id|new account follow|sent money to my friend|ghostpairing|qr scan to verify|ಕೋಡ್|ಓಟಿಪಿ|ಲಿಂಕ್ ಡಿವೈಸ್|ಹ್ಯಾಕ್|कोड|ओटीपी|लिंक डिवाइस|अकाउंट हैक|கோட்|ஓடிபி|కోడ్|ఓటీపీ|कोड|ओटीपी|কোড|ওটিপি)/gi,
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
        description: 'Auto-draft a registrar/Cloudflare phishing takedown email and submit the URL to Google Safe Browsing & SmartScreen.',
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
  const regex = /(?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:buzz|xyz|top|click|loan|win|vip|tk|ml|ga|cf|gq|icu|shop|club|work|cn|ru|com|in|org|net|co\.in)(?:\/[^\s<>"']*)?/gi;
  const matches = text.match(regex) || [];
  const unique = new Set<string>();
  for (const m of matches) {
    unique.add(m.replace(/[),.;!?]+$/, ''));
  }
  return Array.from(unique);
}

export function parseUrlIndicator(rawUrl: string): { indicator: ParsedUrlIndicator; score: number; reasons: string[]; isAllowlisted: boolean } {
  const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
  let domain = rawUrl.toLowerCase();
  let search = '';
  let pathname = '';
  try {
    const parsed = new URL(normalized);
    domain = parsed.hostname.toLowerCase().replace(/^www\./, '');
    search = parsed.search;
    pathname = parsed.pathname;
  } catch {
    domain = rawUrl.toLowerCase().split('/')[0].replace(/^www\./, '');
  }

  const parts = domain.split('.');
  const tld = parts.length > 1 ? parts[parts.length - 1] : '';
  const isIpHost = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(domain);
  const isShortener = URL_SHORTENERS.has(domain);
  const suspiciousTld = SUSPICIOUS_TLDS.has(tld);
  const isAllowlisted = OFFICIAL_DOMAIN_ALLOWLIST.has(domain) || Array.from(OFFICIAL_DOMAIN_ALLOWLIST).some((d) => domain.endsWith(`.${d}`));

  let brandImpersonation: string | null = null;
  if (!isAllowlisted) {
    for (const brand of BRAND_KEYWORDS) {
      if (domain.includes(brand) || pathname.toLowerCase().includes(brand)) {
        brandImpersonation = brand.toUpperCase();
        break;
      }
    }
  }

  const hasSuspiciousParams = /(&s=wa|\?\d{5,}|token=|claim=|gift=|kyc|verify)/i.test(`${pathname}${search}`);
  const estimatedFreshDomain = suspiciousTld || /\d{3,}/.test(domain) || domain.split('-').length >= 3;

  const flags: string[] = [];
  let score = 0;
  const reasons: string[] = [];

  if (!isAllowlisted) {
    flags.push('Unverified external domain');
    score += 8;
    if (isIpHost) {
      flags.push('Raw IP host');
      score += 22;
      reasons.push(`URL uses raw IP address (${domain}) instead of a verified domain.`);
    }
    if (suspiciousTld) {
      flags.push(`High-risk TLD (.${tld})`);
      score += 18;
      reasons.push(`Domain "${domain}" uses high-abuse TLD (.${tld}).`);
    }
    if (isShortener) {
      flags.push('URL Shortener');
      score += 14;
      reasons.push(`Obfuscated shortener (${domain}) hides true destination.`);
    }
    if (brandImpersonation) {
      flags.push(`Brand lookalike (${brandImpersonation})`);
      score += 16;
      reasons.push(`Domain or path impersonates ${brandImpersonation} outside official domains.`);
    }
    if (hasSuspiciousParams) {
      flags.push('Tracking / Referral Query');
      score += 10;
      reasons.push(`URL contains viral referral or credential-harvesting query parameters.`);
    }
    if (/\.(apk|exe|zip)(\?|$)/i.test(rawUrl)) {
      flags.push('Direct executable/.APK payload');
      score += 25;
      reasons.push(`Link points directly to an Android .APK or executable payload.`);
    }
  }

  return {
    indicator: {
      url: rawUrl,
      domain,
      tld,
      isIpHost,
      isShortener,
      suspiciousTld,
      brandImpersonation,
      hasSuspiciousParams,
      estimatedFreshDomain,
      flags,
    },
    score: Math.min(35, score),
    reasons,
    isAllowlisted,
  };
}

export function analyzeThreatDeterministic(
  input: string,
  channel: AnalysisChannel = 'Auto',
  options?: { fileName?: string; radarIndicators?: string[] }
): DeterministicAnalysisResult {
  const trimmed = input.trim();
  const lower = trimmed.toLowerCase();
  const fileName = (options?.fileName || '').toLowerCase();

  let channelDetected: AnalysisChannel = channel;
  if (channel === 'Auto') {
    if (fileName.endsWith('.apk') || /\.apk\b/i.test(trimmed)) {
      channelDetected = 'Media / APK';
    } else if (/^https?:\/\//i.test(trimmed) && !trimmed.includes(' ')) {
      channelDetected = 'URL';
    } else if (/(?:\butr\b|\bupi\b|\bcollect\b|\bautopay\b|\bmandate\b|\bgpay\b|\bphonepe\b|\bpaytm\b|₹|ಯುಪಿಐ|यूपीआई)/i.test(trimmed)) {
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

  // Guard against legitimate bank safety disclaimers like "Bank officials never call asking for PIN or CVV"
  const isOfficialStatementDisclaimer =
    /official netbanking|monthly (?:e-)?statement|never call asking for/i.test(trimmed) &&
    !/http:\/\/[^\s]+\.(?:xyz|buzz|top|click)|enter upi pin|video call|arrest warrant|do not disconnect/i.test(trimmed);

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
        // Multi-signal density boosts certainty cleanly when several phrases match inside the same scam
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

  for (const u of urls) {
    const parsed = parseUrlIndicator(u);
    urlIndicators.push(parsed.indicator);
    urlScore = Math.max(urlScore, parsed.score);
    if (!parsed.isAllowlisted) {
      hasAllowlistedUrlOnly = false;
      const idx = trimmed.indexOf(u);
      if (idx >= 0) {
        pushHighlight(u, 'Unverified / Suspicious URL', parsed.score, idx, idx + u.length);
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
  if (/(upi:\/\/pay|@[a-z]{3,}|collect request)/i.test(trimmed) && /(urgent|kyc|reward|refund|prize|cashback|ತಕ್ಷಣ|तुरंत)/i.test(trimmed)) {
    behaviorScore += 18;
    reasonsDetected.push('Combines UPI payment handle with reward/KYC lure.');
    if (inferredTaxonomy === 'benign_communication') inferredTaxonomy = 'upi_phishing_bank_fraud';
  }

  // Language-agnostic structural signals (currency lures, phone numbers, multi-exclamation, ALL-CAPS coercion)
  if (!isOfficialStatementDisclaimer && !hasAllowlistedUrlOnly) {
    const currencyRegex = /(?:₹|\$|€|£|Rs\.?|INR|USDT)\s*[0-9][0-9,]*(?:\.[0-9]+)?|\b(?:100%|0%)\b/gi;
    let cMatch: RegExpExecArray | null;
    let hasCurrencyLure = false;
    while ((cMatch = currencyRegex.exec(trimmed)) !== null) {
      hasCurrencyLure = true;
      pushHighlight(cMatch[0], 'Financial / Reward Amount Lure', 12, cMatch.index, cMatch.index + cMatch[0].length);
    }
    if (hasCurrencyLure && (urls.length > 0 || /!|claim|gift|loan|cashback|banthu|sigutte|इनाम|ಸಾಲ|लोन|कॅशबॅक|ಬಂತು/i.test(trimmed))) {
      behaviorScore += 12;
      reasonsDetected.push('Combines monetary/percentage lure with external link, loan, or urgency formatting.');
    }

    const phoneOrOtpRegex = /(?:\+91[-\s]?[6-9]\d{9}\b|\b1800[-\s]?\d{3,}\b|\b[6-9]\d{9}\b|\b\d{6}\b(?=\s*(?:code|otp|pin|verification|ಕೋಡ್|कोड)))/gi;
    let pMatch: RegExpExecArray | null;
    let hasPhoneOrOtp = false;
    while ((pMatch = phoneOrOtpRegex.exec(trimmed)) !== null) {
      hasPhoneOrOtp = true;
      pushHighlight(pMatch[0], 'Contact / Verification Code Signal', 10, pMatch.index, pMatch.index + pMatch[0].length);
    }
    if (hasPhoneOrOtp && (urls.length > 0 || /!|urgent|call|otp|code|block|arrest|ಕೋಡ್|कोड/i.test(trimmed))) {
      behaviorScore += 10;
      reasonsDetected.push('Includes unverified phone number or 6-digit code alongside urgency or action link.');
    }

    const urgentPunctMatch = trimmed.match(/!{2,}|\b(?:URGENT|WARNING|ALERT|BLOCKED|SUSPENDED|ARREST|WARRANT|FINAL NOTICE)\b/g);
    if (urgentPunctMatch && urgentPunctMatch.length > 0) {
      behaviorScore += 10;
      const token = urgentPunctMatch[0];
      const idx = trimmed.indexOf(token);
      if (idx >= 0) pushHighlight(token, 'Urgency Formatting Signal', 10, idx, idx + token.length);
      reasonsDetected.push('Uses high-urgency formatting (ALL-CAPS alerts or repeated exclamation marks).');
    }

    if (urls.length > 0 && urlScore >= 8 && textScore === 0) {
      // Language-agnostic URL + unknown language lure fallback
      behaviorScore += 22;
      reasonsDetected.push('Contains an unverified external domain paired with unsolicited messaging.');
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

  // Normalize bounded sub-scores
  textScore = Math.min(60, textScore);
  urlScore = Math.min(35, urlScore);
  behaviorScore = Math.min(25, behaviorScore);
  let totalScore = Math.min(100, textScore + urlScore + behaviorScore);

  // Taxonomy floor calibration for high-confidence offline detection (even with zero URLs)
  if (inferredTaxonomy === 'voice_clone_digital_arrest' && highlightedPhrases.length >= 2) {
    totalScore = Math.max(totalScore, 88);
    textScore = Math.max(textScore, 55);
    behaviorScore = Math.max(behaviorScore, 22);
  } else if (inferredTaxonomy === 'fake_loan_apk' && (fileName.endsWith('.apk') || /\.apk\b/i.test(trimmed) || highlightedPhrases.length >= 2)) {
    totalScore = Math.max(totalScore, 92);
    textScore = Math.max(textScore, 55);
    behaviorScore = Math.max(behaviorScore, 25);
  } else if (inferredTaxonomy === 'deepfake_sextortion' && textScore >= 40) {
    totalScore = Math.max(totalScore, 88);
  } else if (inferredTaxonomy === 'upi_phishing_bank_fraud' && (highlightedPhrases.length >= 2 || urlScore >= 16)) {
    totalScore = Math.max(totalScore, 82);
  } else if (inferredTaxonomy === 'account_takeover_ghostpairing' && (highlightedPhrases.length >= 2 || textScore >= 40)) {
    totalScore = Math.max(totalScore, 80);
  } else if (inferredTaxonomy === 'viral_whatsapp_referral' && (highlightedPhrases.length >= 2 || urlScore >= 16)) {
    totalScore = Math.max(totalScore, 78);
  }

  totalScore = Math.min(100, totalScore);

  let verdict: ThreatVerdict = 'Safe';
  if (totalScore >= 58) {
    verdict = 'Potentially Fraudulent';
  } else if (totalScore >= 28) {
    verdict = 'Suspicious';
  }

  if (verdict !== 'Safe' && inferredTaxonomy === 'benign_communication') {
    if (urlIndicators.some((u) => u.hasSuspiciousParams || u.suspiciousTld) && /airtel|diwali|gift|jio|free|pm kisan|cashback/i.test(lower)) {
      inferredTaxonomy = 'viral_whatsapp_referral';
    } else if (urlIndicators.length > 0) {
      inferredTaxonomy = 'upi_phishing_bank_fraud';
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
      : totalScore >= 58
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
