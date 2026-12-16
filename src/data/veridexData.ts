import type { AnalysisChannel, ThreatVerdict } from '../utils/scamEngine.ts';

export interface SamplePreset {
  id: string;
  label: string;
  channel: AnalysisChannel;
  expectedVerdict: ThreatVerdict;
  content: string;
}

export const SAMPLE_PRESETS: SamplePreset[] = [
  {
    id: 'digital-arrest',
    label: 'Digital Arrest (Cyber Crime / Customs)',
    channel: 'SMS',
    expectedVerdict: 'Potentially Fraudulent',
    content:
      'This is a legal notice from Cyber Crime / Customs parcel desk. A parcel with illegal items in your name was seized. Stay on video call and do not disconnect or legal arrest warrant will be issued.',
  },
  {
    id: 'digital-arrest-kn',
    label: 'Kannada (ಕನ್ನಡ) Digital Arrest',
    channel: 'SMS',
    expectedVerdict: 'Potentially Fraudulent',
    content:
      'ನಮಸ್ಕಾರ, ಇದು ಮುಂಬೈ ಕಸ್ಟಮ್ಸ್ ಮತ್ತು ಸೈಬರ್ ಕ್ರೈಮ್ ಇಲಾಖೆಯಿಂದ ಕಾನೂನು ನೋಟಿಸ್. ನಿಮ್ಮ ಆಧಾರ್ ಹೆಸರಿನಲ್ಲಿ ಅಕ್ರಮ ಪಾರ್ಸೆಲ್ ಜಪ್ತಿಯಾಗಿದೆ. ತಕ್ಷಣ ವೀಡಿಯೊ ಕರೆ ಮಾಡಿ, ಕರೆ ಕಟ್ ಮಾಡಬೇಡಿ ಇಲ್ಲದಿದ್ದರೆ ಅರೆಸ್ಟ್ ವಾರಂಟ್ ಜಾರಿ ಮಾಡಲಾಗುತ್ತದೆ.',
  },
  {
    id: 'digital-arrest-hi',
    label: 'Hindi (हिन्दी) Digital Arrest',
    channel: 'SMS',
    expectedVerdict: 'Potentially Fraudulent',
    content:
      'यह साइबर क्राइम / कस्टम्स विभाग से कानूनी नोटिस है। आपके नाम से अवैध सामान वाला पार्सल जब्त किया गया है। तुरंत वीडियो कॉल पर बने रहें और कॉल मत काटना वरना डिजिटल अरेस्ट वारंट जारी होगा।',
  },
  {
    id: 'kanglish-airtel',
    label: 'Kanglish Referral Bait (bviac.buzz)',
    channel: 'SMS',
    expectedVerdict: 'Potentially Fraudulent',
    content:
      'Naanu fake ankonde bro, nijavaglu ₹2,000 banthu! Airtel Diwali gift claim maadi, forward to 10+ groups: https://bviac.buzz/LCZvU/in-en?11122797&s=wa',
  },
  {
    id: 'upi-kyc-phish',
    label: 'Hinglish SBI KYC / UPI Phish',
    channel: 'Payment Request',
    expectedVerdict: 'Potentially Fraudulent',
    content:
      'आपका SBI खाता बंद होने वाला है! Turant KYC और PAN update kare वरना account blocked today at http://sbi-kyc-verify-now.xyz/login और UPI PIN डालकर ₹1 verify करें.',
  },
  {
    id: 'loan-apk',
    label: 'Malicious Loan .APK',
    channel: 'Media / APK',
    expectedVerdict: 'Potentially Fraudulent',
    content:
      'Instant loan ₹50,000 zero CIBIL in 5 minutes! Download Airtel_Gift.apk and allow unknown sources + accessibility permission for fast disbursal.',
  },
  {
    id: 'safe-bank',
    label: 'Legitimate HDFC Statement Notice',
    channel: 'Email',
    expectedVerdict: 'Safe',
    content:
      'Subject: Your HDFC Bank Monthly e-Statement. Your monthly statement for account ending 4821 is available on the official netbanking portal https://hdfcbank.com. Bank officials never call asking for PIN or CVV.',
  },
];

export interface BankNodalOfficer {
  bank: string;
  nodalEmail: string;
  helpline: string;
  ussdFreezeCode: string;
}

export const BANK_NODAL_OFFICERS: BankNodalOfficer[] = [
  { bank: 'State Bank of India (SBI)', nodalEmail: 'nodalofficer.complaints@sbi.co.in', helpline: '1800 1234 / 1930', ussdFreezeCode: '*99*41#' },
  { bank: 'HDFC Bank', nodalEmail: 'grievance.redressal@hdfcbank.com', helpline: '1800 1600 / 1930', ussdFreezeCode: 'SMS BLOCKUPI to 5676712' },
  { bank: 'ICICI Bank', nodalEmail: 'headservicequality@icicibank.com', helpline: '1800 1080 / 1930', ussdFreezeCode: 'SMS BLOCK to 9215676766' },
  { bank: 'Axis Bank', nodalEmail: 'nodal.officer@axisbank.com', helpline: '1860 419 5555 / 1930', ussdFreezeCode: 'SMS BLOCKCARD to 5676782' },
  { bank: 'Kotak Mahindra Bank', nodalEmail: 'nodalofficer@kotak.com', helpline: '1860 266 2666 / 1930', ussdFreezeCode: 'Kotak Mobile App -> Card Controls' },
  { bank: 'Punjab National Bank (PNB)', nodalEmail: 'care@pnb.co.in', helpline: '1800 180 2222 / 1930', ussdFreezeCode: 'SMS HOT to 5607040' },
  { bank: 'Canara Bank', nodalEmail: 'hodcomplaints@canarabank.com', helpline: '1800 1030 / 1930', ussdFreezeCode: 'Canara ai1 -> Freeze UPI' },
];

export interface ViralReferralTier {
  id: 'before_caught' | 'level_a' | 'level_b' | 'level_c';
  stage: string;
  riskLabel: string;
  summary: string;
  steps: string[];
  chainBreakerEn: string;
  chainBreakerKn: string;
  primaryActionLabel: string;
  primaryActionUrl: string;
}

export const VIRAL_REFERRAL_TIERS: ViralReferralTier[] = [
  {
    id: 'before_caught',
    stage: 'Before Caught — Stop Circulation',
    riskLabel: 'Preventive Containment',
    summary: 'You spotted a fake viral gift/referral link (e.g., Airtel ₹2,000 Diwali gift on bviac.buzz) and want to neutralize it before friends click.',
    steps: [
      'Generate a WHOIS / Cloudflare Registrar Abuse takedown email directly from Veridex.',
      'Submit the phishing URL via Web & Sandbox Telemetry & Browser Blocklists so modern browsers display an immediate warning shield.',
      'Post the 1-tap English/Kannada Chain-Breaker card in the WhatsApp group immediately.',
      'Report the sender number on Sanchar Saathi Chakshu (sancharsaathi.gov.in).',
    ],
    chainBreakerEn:
      'WARNING: Do NOT click or forward this link. It is a viral phishing scam harvesting phone numbers and installing spyware APKs. Official telecom/bank offers never require forwarding to 10 groups.',
    chainBreakerKn:
      'ಎಚ್ಚರಿಕೆ: ಈ ಲಿಂಕ್ ಅನ್ನು ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ ಅಥವಾ ಫಾರ್ವರ್ಡ್ ಮಾಡಬೇಡಿ. ಇದು ನಕಲಿ ಫಿಶಿಂಗ್ ಲಿಂಕ್ ಆಗಿದ್ದು ಫೋನ್ ನಂಬರ್ ಮತ್ತು ಬ್ಯಾಂಕ್ ವಿವರಗಳನ್ನು ಕದಿಯುತ್ತದೆ.',
    primaryActionLabel: 'Submit to Browser Phish Blocklist',
    primaryActionUrl: 'https://safebrowsing.google.com/safebrowsing/report_phish/',
  },
  {
    id: 'level_a',
    stage: 'After Caught: Level A — Clicked & Shared',
    riskLabel: 'Low-Moderate Risk',
    summary: 'Scammer captured IP/phone number for spam; friends received the forwarded link.',
    steps: [
      'Clear browser site data and cookies for the suspicious domain immediately.',
      'Send an instant "Ignore my last message — my account forwarded a scam link" broadcast to recipients.',
      'Send SMS "START 0" to 1909 for full DND spam protection.',
    ],
    chainBreakerEn:
      'Please ignore my previous forwarded gift/offer message — it was a phishing link. Do NOT click it or enter any details.',
    chainBreakerKn:
      'ದಯವಿಟ್ಟು ನನ್ನ ಹಿಂದಿನ ಮೆಸೇಜ್ ಅನ್ನು ನಿರ್ಲಕ್ಷಿಸಿ — ಅದು ನಕಲಿ ಲಿಂಕ್ ಆಗಿತ್ತು. ಅದನ್ನು ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ.',
    primaryActionLabel: 'Report Sender on Chakshu',
    primaryActionUrl: 'https://sancharsaathi.gov.in/sfc/',
  },
  {
    id: 'level_b',
    stage: 'After Caught: Level B — Installed .APK',
    riskLabel: 'Critical Device Risk',
    summary: 'Malicious APK (e.g., Airtel_Gift.apk) silently reads SMS OTPs, contacts, and banking notifications.',
    steps: [
      'Turn on Airplane Mode immediately to sever command-and-control data exfiltration.',
      'Go to Settings -> Apps & Accessibility -> Revoke SMS, Contacts, Storage, and Accessibility permissions, then uninstall.',
      'Reset Gmail, UPI, and netbanking passwords from a separate clean phone.',
    ],
    chainBreakerEn:
      'CRITICAL: My phone had a malicious APK installed. Ignore any OTP requests or loan messages sent from my number.',
    chainBreakerKn:
      'ಅತ್ಯಂತ ತುರ್ತು: ನನ್ನ ಫೋನ್‌ನಲ್ಲಿ ನಕಲಿ APK ಇನ್‌ಸ್ಟಾಲ್ ಆಗಿದೆ. ನನ್ನ ನಂಬರ್‌ನಿಂದ ಬರುವ ಯಾವುದೇ OTP ಅಥವಾ ಹಣದ ಮೆಸೇಜ್‌ಗಳಿಗೆ ಪ್ರತಿಕ್ರಿಯಿಸಬೇಡಿ.',
    primaryActionLabel: 'Verify Lenders on RBI Sachet',
    primaryActionUrl: 'https://sachet.rbi.org.in/',
  },
  {
    id: 'level_c',
    stage: 'After Caught: Level C — Entered UPI / Bank',
    riskLabel: 'Severe Financial Risk',
    summary: 'Money deducted or a hidden recurring UPI AutoPay Mandate was approved.',
    steps: [
      'Call 1930 within the Golden Hour (first 1-2 hours) to freeze recipient mule accounts.',
      'Send the auto-generated Bank Nodal Officer Freeze Email with your 12-digit UTR.',
      'Open GPay / PhonePe / Paytm -> Autopay / Mandates and cancel any unfamiliar recurring mandates.',
    ],
    chainBreakerEn:
      'Urgent financial alert: Unauthorized UPI mandate/transfer occurred. Freezing accounts via 1930 and Bank Nodal Officer.',
    chainBreakerKn:
      'ತುರ್ತು ಹಣಕಾಸು ಎಚ್ಚರಿಕೆ: ಅನಧಿಕೃತ UPI ವಹಿವಾಟು ನಡೆದಿದೆ. ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ.',
    primaryActionLabel: 'File Complaint on cybercrime.gov.in',
    primaryActionUrl: 'https://cybercrime.gov.in/',
  },
];

export interface QAKnowledgeItem {
  id: string;
  category: string;
  title: string;
  whatHappened: string;
  immediateSolution: string;
  portals: { label: string; url: string }[];
}

export const QA_DIRECTORY: QAKnowledgeItem[] = [
  {
    id: 'qa-upi',
    category: 'Financial Fraud',
    title: '1. UPI, Bank & Phishing Fraud',
    whatHappened:
      'A scammer tricked you into clicking a fake link, sharing an OTP, scanning a QR code to "receive" funds, or entering your UPI PIN, draining money from your account.',
    immediateSolution:
      'Call 1930 immediately to freeze the beneficiary account. Block cards/UPI via your banking app, notify your bank within 3 days under RBI Zero Liability guidelines, and file a formal report at cybercrime.gov.in. Escalate unresolved claims after 30 days to RBI Ombudsman (cms.rbi.org.in).',
    portals: [
      { label: 'Cybercrime Portal (1930)', url: 'https://cybercrime.gov.in/' },
      { label: 'RBI Ombudsman (CMS)', url: 'https://cms.rbi.org.in/' },
    ],
  },
  {
    id: 'qa-digital-arrest',
    category: 'Impersonation',
    title: '2. "Digital Arrest" & Police/Customs Impersonation',
    whatHappened:
      'Fraudsters posing as CBI, Police, or Customs officers video-call you over WhatsApp or Skype, claiming a parcel or Aadhaar ID is linked to crime and demanding money.',
    immediateSolution:
      'Disconnect immediately — law enforcement never conducts arrests or bail via video call. Capture screenshots of the caller ID and fake uniform, report the number on Sanchar Saathi Chakshu (sancharsaathi.gov.in), and file a complaint at cybercrime.gov.in.',
    portals: [
      { label: 'Sanchar Saathi Chakshu', url: 'https://sancharsaathi.gov.in/sfc/' },
      { label: 'Cybercrime Portal', url: 'https://cybercrime.gov.in/' },
    ],
  },
  {
    id: 'qa-social-hack',
    category: 'Account Security',
    title: '3. Social Media Hacking & Account Impersonation',
    whatHappened:
      'Hackers hijacked your Instagram, Facebook, or WhatsApp account to request urgent money from contacts, or created a clone profile using your photos.',
    immediateSolution:
      'Use official recovery portals (instagram.com/hacked or facebook.com/hacked), check WhatsApp Linked Devices to kick out GhostPairing sessions, enable 2FA, report on cybercrime.gov.in, and escalate unresolved platform tickets after 24-72h to the Grievance Appellate Committee (gac.gov.in).',
    portals: [
      { label: 'Instagram Hacked', url: 'https://www.instagram.com/hacked/' },
      { label: 'Facebook Hacked', url: 'https://www.facebook.com/hacked' },
      { label: 'Grievance Appellate Committee', url: 'https://gac.gov.in/' },
    ],
  },
  {
    id: 'qa-sextortion',
    category: 'Deepfake & Extortion',
    title: '4. Sextortion & Deepfake Blackmail',
    whatHappened:
      'Someone recorded a video call or used AI to generate explicit images of you and threatens to share them unless you pay.',
    immediateSolution:
      'Never pay. Lock down social media friend lists, generate a preventive hash at StopNCII.org (or NCMEC Take It Down for minors), attach your Veridex Forensic PDF to platform takedown forms, and file a report at cybercrime.gov.in. For calm confidential emotional support, call Tele-MANAS at 14416.',
    portals: [
      { label: 'StopNCII.org', url: 'https://stopncii.org/' },
      { label: 'Take It Down (Minors)', url: 'https://takeitdown.ncmec.org/' },
      { label: 'Tele-MANAS (14416)', url: 'https://telemanas.mohfw.gov.in/' },
    ],
  },
  {
    id: 'qa-identity-cibil',
    category: 'Identity Theft',
    title: '5. PAN / Aadhaar Leak & Credit Freeze Protection',
    whatHappened:
      'You shared PAN, Aadhaar, or selfie KYC on a suspicious portal or fake loan app and fear unauthorized loans may be opened in your name.',
    immediateSolution:
      'Lock Aadhaar biometrics via mAadhaar / myAadhaar portal, place a CIBIL & Experian credit alert/dispute, check active SIMs issued in your name via Sanchar Saathi TAFCOP, and verify any lender on RBI Sachet (sachet.rbi.org.in).',
    portals: [
      { label: 'myAadhaar Biometric Lock', url: 'https://myaadhaar.uidai.gov.in/' },
      { label: 'Sanchar Saathi TAFCOP', url: 'https://tafcop.sancharsaathi.gov.in/' },
      { label: 'TransUnion CIBIL Dispute', url: 'https://www.cibil.com/dispute' },
    ],
  },
];

export interface ResearchDatasetItem {
  id: string;
  name: string;
  category: 'Phishing URLs' | 'SMS Spam' | 'Labeled Examples';
  source: string;
  recordsCount: string;
  focus: string;
  samplePattern: string;
}

export const RESEARCH_DATASETS: ResearchDatasetItem[] = [
  {
    id: 'ds-phishtank',
    name: 'PhishTank & OpenPhish Live Feeds',
    category: 'Phishing URLs',
    source: 'Open Threat Intelligence',
    recordsCount: '42,800+ active URLs',
    focus: 'Suspicious TLDs (.buzz, .xyz, .top), brand typosquatting, and newly registered credential pages.',
    samplePattern: 'http://sbi-kyc-update-alert.xyz/verify?token=8821',
  },
  {
    id: 'ds-urlhaus',
    name: 'abuse.ch URLhaus APK & Malware Corpus',
    category: 'Phishing URLs',
    source: 'abuse.ch Threat Feed',
    recordsCount: '18,400+ payload URLs',
    focus: 'Direct Android .apk download links, spyware droppers, and raw IP-hosted C2 URLs.',
    samplePattern: 'http://103.42.91.18/Airtel_Gift_v2.apk',
  },
  {
    id: 'ds-sms-uci',
    name: 'UCI SMS Spam + Indian Regional / Kanglish Corpus',
    category: 'SMS Spam',
    source: 'UCI ML Repository + Veridex Phase 2',
    recordsCount: '5,574 base + 640 regional forwards',
    focus: 'English SMS spam combined with Kannada/Hindi/Tamil/Marathi viral WhatsApp referral baits.',
    samplePattern: 'Naanu fake ankonde bro, nijavaglu ₹2,000 banthu! Forward to 10+ groups...',
  },
  {
    id: 'ds-labeled-bench',
    name: 'Veridex Golden Benchmark Set (Safe vs Scam)',
    category: 'Labeled Examples',
    source: 'Veridex Evaluation Suite',
    recordsCount: '120 curated ground-truth cases',
    focus: 'Balanced Safe bank alerts, Suspicious social clones, and Potentially Fraudulent UPI/Digital Arrest cases.',
    samplePattern: 'Used to calibrate Precision, Recall, F1-score, and False Positive/Negative review.',
  },
];

export type SupportedLanguage = 'en' | 'kn' | 'hi' | 'ta' | 'te' | 'mr' | 'bn';

export const LANGUAGE_LABELS: Record<SupportedLanguage, { name: string; speechLang: string }> = {
  en: { name: 'English', speechLang: 'en-IN' },
  kn: { name: 'ಕನ್ನಡ (Kannada)', speechLang: 'kn-IN' },
  hi: { name: 'हिन्दी (Hindi)', speechLang: 'hi-IN' },
  ta: { name: 'தமிழ் (Tamil)', speechLang: 'ta-IN' },
  te: { name: 'తెలుగు (Telugu)', speechLang: 'te-IN' },
  mr: { name: 'मराठी (Marathi)', speechLang: 'mr-IN' },
  bn: { name: 'বাংলা (Bengali)', speechLang: 'bn-IN' },
};

export const PANIC_MODE_SCRIPTS: Record<
  SupportedLanguage,
  {
    headline: string;
    calmNote: string;
    checklist: string[];
    readAloudText: string;
  }
> = {
  en: {
    headline: 'Stay Calm. You Are Not Under Arrest and You Have Options.',
    calmNote:
      'Indian Police, CBI, NCB, and Customs NEVER conduct arrests, interrogation, or bail via WhatsApp or Skype video calls.',
    checklist: [
      'Disconnect the call or close the screen-sharing app (AnyDesk / TeamViewer) immediately.',
      'Do NOT transfer any money, share OTPs, or enter your UPI PIN.',
      'If you already paid, dial 1930 right now (Golden Hour) and notify your bank Nodal Officer.',
      'If you installed an unknown .APK, turn on Airplane Mode immediately and uninstall it.',
      'Preserve screenshots, caller numbers, and original files without editing them for Section 65B / BSA proof.',
    ],
    readAloudText:
      'Stay calm. Disconnect the suspicious call immediately. Indian police and government agencies never conduct digital arrests over video calls. Do not send money or share any OTP. If money was deducted, dial 1930 immediately.',
  },
  kn: {
    headline: 'ಶಾಂತವಾಗಿರಿ. ಯಾರೂ ನಿಮ್ಮನ್ನು ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ಮಾಡಲು ಸಾಧ್ಯವಿಲ್ಲ.',
    calmNote: 'ಪೊಲೀಸ್, ಸಿಬಿಐ ಅಥವಾ ಕಸ್ಟಮ್ಸ್ ಅಧಿಕಾರಿಗಳು ವಾಟ್ಸಾಪ್ ಅಥವಾ ಸ್ಕೈಪ್ ವೀಡಿಯೊ ಕರೆ ಮೂಲಕ ಬಂಧಿಸುವುದಿಲ್ಲ.',
    checklist: [
      'ತಕ್ಷಣ ಕರೆಯನ್ನು ಕಡಿತಗೊಳಿಸಿ ಮತ್ತು ಸ್ಕ್ರೀನ್ ಶೇರಿಂಗ್ ಆ್ಯಪ್‌ಗಳನ್ನು ಮುಚ್ಚಿ.',
      'ಯಾವುದೇ ಹಣ ವರ್ಗಾವಣೆ ಮಾಡಬೇಡಿ, OTP ಅಥವಾ UPI ಪಿನ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.',
      'ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ ಮತ್ತು ನಿಮ್ಮ ಬ್ಯಾಂಕ್‌ಗೆ ತಿಳಿಸಿ.',
      'ನಕಲಿ APK ಇನ್‌ಸ್ಟಾಲ್ ಆಗಿದ್ದರೆ ತಕ್ಷಣ ಏರ್‌ಪ್ಲೇನ್ ಮೋಡ್ ಆನ್ ಮಾಡಿ ಅನ್‌ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಿ.',
    ],
    readAloudText:
      'ಶಾಂತವಾಗಿರಿ. ತಕ್ಷಣ ಅನುಮಾನಾಸ್ಪದ ಕರೆಯನ್ನು ಕಡಿತಗೊಳಿಸಿ. ಪೊಲೀಸರು ವೀಡಿಯೊ ಕರೆ ಮೂಲಕ ಬಂಧಿಸುವುದಿಲ್ಲ. ಹಣ ಅಥವಾ ಓಟಿಪಿ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ.',
  },
  hi: {
    headline: 'शांत रहें। कोई भी आपको वीडियो कॉल पर गिरफ्तार नहीं कर सकता।',
    calmNote: 'भारतीय पुलिस, सीबीआई या कस्टम्स कभी भी WhatsApp या Skype कॉल पर गिरफ्तारी या जमानत नहीं करते।',
    checklist: [
      'तुरंत कॉल काटें और AnyDesk या TeamViewer जैसे स्क्रीन-शेयरिंग ऐप बंद करें।',
      'कोई पैसा न भेजें, OTP या UPI पिन बिल्कुल साझा न करें।',
      'यदि पैसे कट गए हैं, तो तुरंत 1930 पर कॉल करें और बैंक के नोडल अधिकारी को ईमेल करें।',
      'यदि कोई अज्ञात APK इंस्टॉल हुआ है, तो तुरंत Airplane Mode चालू करें और ऐप हटाएं।',
    ],
    readAloudText:
      'शांत रहें। तुरंत संदिग्ध कॉल काट दें। पुलिस कभी वीडियो कॉल पर डिजिटल अरेस्ट नहीं करती। पैसे या ओटीपी साझा न करें। यदि पैसे कट गए हैं तो तुरंत 1930 पर कॉल करें।',
  },
  ta: {
    headline: 'அமைதியாக இருங்கள். வீடியோ காலில் யாரும் உங்களை கைது செய்ய முடியாது.',
    calmNote: 'காவல்துறை அல்லது சிபிஐ ஒருபோதும் வாட்ஸ்அப் அல்லது ஸ்கைப் மூலம் டிஜிட்டல் கைது செய்யாது.',
    checklist: [
      'உடனடியாக அழைப்பைத் துண்டிக்கவும் மற்றும் திரைப் பகிர்வு செயலிகளை மூடவும்.',
      'பணம் அனுப்ப வேண்டாம், OTP அல்லது UPI PIN பகிர வேண்டாம்.',
      'பணம் இழந்தால் உடனே 1930 என்ற எண்ணிற்கு அழைத்து வங்கிக்குத் தெரிவிக்கவும்.',
      'தெரியாத APK நிறுவப்பட்டிருந்தால் உடனே Airplane Mode இயக்கி அதை நீக்கவும்.',
    ],
    readAloudText:
      'அமைதியாக இருங்கள். சந்தேகத்திற்குரிய அழைப்பை உடனே துண்டிக்கவும். பணம் அல்லது ஓடிபி பகிர வேண்டாம். பணம் கழிக்கப்பட்டிருந்தால் உடனே 1930க்கு அழைக்கவும்.',
  },
  te: {
    headline: 'శాంతంగా ఉండండి. వీడియో కాల్‌లో ఎవరూ మిమ్మల్ని అరెస్ట్ చేయలేరు.',
    calmNote: 'పోలీసులు, సీబీఐ లేదా కస్టమ్స్ వాట్సాప్ లేదా స్కైప్ ద్వారా డిజిటల్ అరెస్ట్ చేయరు.',
    checklist: [
      'వెంటనే కాల్ కట్ చేసి స్క్రీన్ షేరింగ్ యాప్‌లను మూసివేయండి.',
      'డబ్బు పంపవద్దు, OTP లేదా UPI PIN ఎవరికీ చెప్పవద్దు.',
      'డబ్బు పోయినట్లయితే వెంటనే 1930 కి కాల్ చేసి బ్యాంక్‌కు తెలియజేయండి.',
      'తెలియని APK ఇన్‌స్టాల్ అయి ఉంటే వెంటనే Airplane Mode ఆన్ చేసి అన్‌ఇన్‌స్టాల్ చేయండి.',
    ],
    readAloudText:
      'శాంతంగా ఉండండి. అనుమానాస్పద కాల్‌ను వెంటనే కట్ చేయండి. డబ్బు లేదా ఓటీపీ పంచుకోవద్దు. డబ్బు పోతే వెంటనే 1930 కి కాల్ చేయండి.',
  },
  mr: {
    headline: 'शांत राहा. व्हिडिओ कॉलवर कोणीही तुम्हाला अटक करू शकत नाही.',
    calmNote: 'पोलीस, सीबीआय किंवा कस्टम्स कधीही WhatsApp किंवा Skype कॉलवर अटक करत नाहीत.',
    checklist: [
      'ताबडतोब कॉल बंद करा आणि स्क्रीन शेअरिंग अ‍ॅप्स बंद करा.',
      'कोणतेही पैसे पाठवू नका, OTP किंवा UPI पिन शेअर करू नका.',
      'पैसे गेले असल्यास ताबडतोब 1930 वर कॉल करा आणि बँकेच्या नोडल अधिकाऱ्यांना कळवा.',
      'अनोळखी APK इन्स्टॉल झाले असल्यास ताबडतोब Airplane Mode सुरू करा आणि अ‍ॅप काढून टाका.',
    ],
    readAloudText:
      'शांत राहा. संशयास्पद कॉल ताबडतोब बंद करा. पैसे किंवा ओटीपी देऊ नका. पैसे गेले असल्यास ताबडतोब 1930 वर कॉल करा.',
  },
  bn: {
    headline: 'শান্ত থাকুন। ভিডিও কলে কেউ আপনাকে ডিজিটাল অ্যারেস্ট করতে পারে না।',
    calmNote: 'পুলিশ, সিবিআই বা কাস্টমস কখনোই হোয়াটসঅ্যাপ বা স্কাইপ কলে গ্রেপ্তার করে না।',
    checklist: [
      'অবিলম্বে কলটি কেটে দিন এবং স্ক্রিন-শেয়ারিং অ্যাপ বন্ধ করুন।',
      'কোনো টাকা পাঠাবেন না, OTP বা UPI পিন শেয়ার করবেন না।',
      'টাকা কেটে গেলে এখনই 1930 নম্বরে কল করুন এবং আপনার ব্যাংককে জানান।',
      'অজানা APK ইনস্টল হয়ে থাকলে অবিলম্বে Airplane Mode চালু করে অ্যাপটি আনইনস্টল করুন।',
    ],
    readAloudText:
      'শান্ত থাকুন। অবিলম্বে সন্দেহজনক কলটি কেটে দিন। টাকা বা ওটিপি শেয়ার করবেন না। টাকা কেটে গেলে এখনই ১৯৩০ নম্বরে কল করুন।',
  },
};
