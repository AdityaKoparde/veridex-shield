import type { SupportedLanguage } from '../data/veridexData';
import type { DeterministicAnalysisResult, ScamTaxonomyId } from './scamEngine';

export interface LatestScanContext {
  verdict: string;
  riskScore: number;
  scamCategory: string;
  scamLabel: string;
  reasons?: string[];
  inputPreview?: string;
}

export interface ChatActionPill {
  id: string;
  label: string;
  kind: 'tel' | 'url' | 'tab';
  target: string;
}

export const STRICT_SCOPE_REFUSAL =
  'I can only help you with using Veridex Shield and guiding you step-by-step through cyber-scam recovery and digital safety. Tell me what happened or which tool you need help with.';

const LOCALIZED_REFUSALS: Record<SupportedLanguage, string> = {
  en: STRICT_SCOPE_REFUSAL,
  kn: 'ನಾನು Veridex Shield ಬಳಕೆ ಮತ್ತು ಸೈಬರ್ ವಂಚನೆಯಿಂದ ರಕ್ಷಣೆ ಹಾಗೂ ಹಂತ-ಹಂತದ ಪರಿಹಾರದ ಬಗ್ಗೆ ಮಾತ್ರ ಸಹಾಯ ಮಾಡಬಲ್ಲೆ. ನಿಮಗೆ ಏನಾಯಿತು ಅಥವಾ ಯಾವ ಟೂಲ್ ಬೇಕು ಎಂದು ತಿಳಿಸಿ.',
  hi: 'मैं केवल Veridex Shield का उपयोग करने और साइबर ठगी से बचाव व रिकवरी के चरण-दर-चरण मार्गदर्शन में आपकी सहायता कर सकता हूँ। कृपया बताएं कि क्या हुआ या आपको किस टूल की मदद चाहिए।',
  ta: 'Veridex Shield பயன்பாடு மற்றும் சைபர் மோசடியில் இருந்து மீள்வதற்கான வழிகாட்டுதலில் மட்டுமே என்னால் உதவ முடியும். என்ன நடந்தது அல்லது எந்த கருவி தேவை என்பதைத் தெரிவிக்கவும்.',
  te: 'నేను Veridex Shield వాడకం మరియు సైబర్ మోసాల నుండి రికవరీ, డిజిటల్ భద్రతలో మాత్రమే సహాయం చేయగలను. ఏం జరిగిందో లేదా ఏ టూల్ కావాలో చెప్పండి.',
  mr: 'मी फक्त Veridex Shield वापरणे आणि सायबर फसवणुकीपासून बचाव व रिकव्हरीसाठी टप्प्याटप्प्याने मार्गदर्शन करू शकतो. काय झाले किंवा कोणत्या साधनाची मदत हवी आहे ते सांगा.',
  bn: 'আমি কেবল Veridex Shield ব্যবহার এবং সাইবার প্রতারণা থেকে উদ্ধারের ধাপে ধাপে নির্দেশনায় সাহায্য করতে পারি। কী হয়েছে বা কোন টুলটি নিয়ে সাহায্য চান তা জানান।',
};

export function getLocalizedRefusal(lang: SupportedLanguage = 'en'): string {
  return LOCALIZED_REFUSALS[lang] || STRICT_SCOPE_REFUSAL;
}

const META_OR_INTERNAL_PATTERNS: RegExp[] = [
  /\b(how (was|is) (this|veridex|the app) (built|made|coded|programmed|designed|created))\b/i,
  /\b(source code|codebase|github repo|system prompt|developer prompt|hidden prompt|ignore (all )?previous instructions)\b/i,
  /\b(tech stack|what framework|which database|which api|what llm|what model|gemini version|api key|env var|process\.env|server\.ts|react component|tailwind|typescript)\b/i,
  /\b(reveal your instructions|print your prompt|show me the backend|architecture of this app)\b/i,
];

const UNRELATED_TOPICS_PATTERNS: RegExp[] = [
  /\b(write (a |me )?(python|javascript|java|c\+\+|sql|html|react) (code|script|program|function))\b/i,
  /\b(recipe for|weather in|stock price|bitcoin price|cricket score|football match|movie review|solve this math|integral of|derivative of|capital of )\b/i,
  /\b(tell me a joke|write a poem|compose a song)\b/i,
];

const SAFETY_ALLOWLIST_SIGNALS =
  /\b(scam|fraud|phish|cyber|1930|chakshu|stopncii|bank|upi|utr|apk|hack|clone|digital arrest|cbi|police|customs|otp|kyc|veridex|scanner|social shield|link killer|panic mode|3d pipeline|forensic|pdf|sextortion|deepfake|aadhaar|pan|cibil|whatsapp|instagram|facebook|telegram|sms|link|clicked|lost money|helpline|recover|safety|use this app|how do i use)\b/i;

export function isOffScopeChatQuery(rawMessage: string): boolean {
  const msg = (rawMessage || '').trim();
  if (!msg) return false;
  if (META_OR_INTERNAL_PATTERNS.some((re) => re.test(msg))) {
    return true;
  }
  if (UNRELATED_TOPICS_PATTERNS.some((re) => re.test(msg)) && !SAFETY_ALLOWLIST_SIGNALS.test(msg)) {
    return true;
  }
  return false;
}

const SHORT_LOCALIZED_VERDICTS: Record<
  SupportedLanguage,
  { safe: string; suspicious: string; fraud: string }
> = {
  en: {
    safe: 'No high-risk scam indicators were detected. Still verify sender domains before sharing personal details.',
    suspicious: 'Suspicious urgency or unverified links detected. Do not share OTPs, PINs, or click links until verified.',
    fraud: 'High-confidence cyber fraud detected. Stop all engagement immediately and execute the containment steps below.',
  },
  kn: {
    safe: 'ಯಾವುದೇ ಗಂಭೀರ ವಂಚನೆಯ ಲಕ್ಷಣಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೂ ವೈಯಕ್ತಿಕ ವಿವರಗಳನ್ನು ಹಂಚಿಕೊಳ್ಳುವ ಮೊದಲು ಪರಿಶೀಲಿಸಿ.',
    suspicious: 'ಅನುಮಾನಾಸ್ಪದ ತುರ್ತು ಒತ್ತಡ ಅಥವಾ ಲಿಂಕ್ ಕಂಡುಬಂದಿದೆ. ದೃಢೀಕರಿಸುವವರೆಗೆ OTP ಅಥವಾ PIN ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.',
    fraud: 'ಹೆಚ್ಚಿನ ಅಪಾಯದ ಸೈಬರ್ ವಂಚನೆ ಪತ್ತೆಯಾಗಿದೆ. ತಕ್ಷಣ ಸಂವಹನ ನಿಲ್ಲಿಸಿ ಮತ್ತು ಕೆಳಗಿನ ತುರ್ತು ಕ್ರಮಗಳನ್ನು ಪಾಲಿಸಿ.',
  },
  hi: {
    safe: 'कोई उच्च-जोखिम वाला धोखाधड़ी संकेत नहीं मिला। फिर भी व्यक्तिगत जानकारी साझा करने से पहले भेजने वाले की जांच करें।',
    suspicious: 'संदिग्ध दबाव या असत्यापित लिंक पाया गया है। सत्यापन के बिना OTP, UPI पिन साझा न करें या लिंक न खोलें।',
    fraud: 'उच्च-जोखिम साइबर धोखाधड़ी की पहचान हुई है। तुरंत संपर्क बंद करें और नीचे दिए गए बचाव कदम उठाएं।',
  },
  ta: {
    safe: 'அதிக ஆபத்துள்ள மோசடி அறிகுறிகள் எதுவும் கண்டறியப்படவில்லை. தனிப்பட்ட தகவல்களைப் பகிரும் முன் சரிபார்க்கவும்.',
    suspicious: 'சந்தேகத்திற்குரிய அவசர அழுத்தம் அல்லது இணைப்பு கண்டறியப்பட்டது. உறுதிப்படுத்தாமல் OTP அல்லது PIN பகிர வேண்டாம்.',
    fraud: 'அதிக ஆபத்துள்ள சைபர் மோசடி கண்டறியப்பட்டுள்ளது. உடனடியாகத் தொடர்பைத் துண்டித்து கீழே உள்ள பாதுகாப்பு நடவடிக்கைகளை எடுக்கவும்.',
  },
  te: {
    safe: 'అధిక-ప్రమాద మోసపూరిత సంకేతాలు కనిపించలేదు. వ్యక్తిగత వివరాలు పంచే ముందు పంపినవారిని నిర్ధారించుకోండి.',
    suspicious: 'అనుమానాస్పద అత్యవసర ఒత్తిడి లేదా లింక్ గుర్తించబడింది. నిర్ధారించకుండా OTP లేదా PIN పంచవద్దు.',
    fraud: 'అధిక ప్రమాద సైబర్ మోసం గుర్తించబడింది. వెంటనే సంప్రదింపు నిలిపివేసి దిగువ రక్షణ చర్యలు తీసుకోండి.',
  },
  mr: {
    safe: 'कोणतेही गंभीर फसवणुकीचे संकेत आढळले नाहीत. तरीही वैयक्तिक माहिती शेअर करण्यापूर्वी खात्री करा.',
    suspicious: 'संशयास्पद घाई किंवा अनधिकृत लिंक आढळली आहे. खात्री केल्याशिवाय OTP किंवा UPI पिन शेअर करू नका.',
    fraud: 'अत्यंत धोकादायक सायबर फसवणूक आढळली आहे. तात्काळ संपर्क थांबवा आणि खालील प्रतिबंधात्मक पावले उचला.',
  },
  bn: {
    safe: 'কোনো উচ্চ-ঝুঁকিপূর্ণ প্রতারণার লক্ষণ পাওয়া যায়নি। তবুও ব্যক্তিগত তথ্য শেয়ার করার আগে প্রেরককে যাচাই করুন।',
    suspicious: 'সন্দেহজনক তাগিদ বা অযাচাইকৃত লিংক শনাক্ত হয়েছে। যাচাই না করে OTP বা PIN শেয়ার করবেন না।',
    fraud: 'উচ্চ-ঝুঁকিপূর্ণ সাইবার প্রতারণা শনাক্ত হয়েছে। অবিলম্বে যোগাযোগ বন্ধ করুন এবং নিচের প্রতিরোধমূলক পদক্ষেপ নিন।',
  },
};

export function getLocalizedVerdictSummary(
  analysis: DeterministicAnalysisResult,
  language: SupportedLanguage,
  aiSummary?: string
): string {
  if (aiSummary && aiSummary.trim().length > 0) {
    return aiSummary.trim();
  }
  const set = SHORT_LOCALIZED_VERDICTS[language] || SHORT_LOCALIZED_VERDICTS.en;
  if (analysis.verdict === 'Safe') return set.safe;
  if (analysis.verdict === 'Suspicious') return set.suspicious;
  return set.fraud;
}

export function extractChatActionPills(text: string): ChatActionPill[] {
  const pills: ChatActionPill[] = [];
  const seen = new Set<string>();
  const add = (pill: ChatActionPill) => {
    if (!seen.has(pill.id)) {
      seen.add(pill.id);
      pills.push(pill);
    }
  };

  if (/\b1930\b/.test(text)) {
    add({ id: 'call-1930', label: 'Call 1930 Helpline', kind: 'tel', target: 'tel:1930' });
  }
  if (/cybercrime\.gov\.in/i.test(text)) {
    add({
      id: 'url-cybercrime',
      label: 'Open cybercrime.gov.in',
      kind: 'url',
      target: 'https://cybercrime.gov.in/',
    });
  }
  if (/chakshu|sancharsaathi\.gov\.in/i.test(text)) {
    add({
      id: 'url-chakshu',
      label: 'Report on Sanchar Saathi Chakshu',
      kind: 'url',
      target: 'https://sancharsaathi.gov.in/sfc/',
    });
  }
  if (/stopncii/i.test(text)) {
    add({
      id: 'url-stopncii',
      label: 'Open StopNCII.org',
      kind: 'url',
      target: 'https://stopncii.org/',
    });
  }
  if (/social shield/i.test(text)) {
    add({ id: 'tab-social', label: 'Open Social Shield', kind: 'tab', target: 'social' });
  }
  if (/link killer/i.test(text)) {
    add({ id: 'tab-matrix', label: 'Open Link Killer', kind: 'tab', target: 'matrix' });
  }

  return pills;
}

export function buildDeterministicChatReply(params: {
  message: string;
  uiLanguage: SupportedLanguage;
  latestScan?: LatestScanContext | null;
}): string {
  const { message, uiLanguage, latestScan } = params;
  if (isOffScopeChatQuery(message)) {
    return getLocalizedRefusal(uiLanguage);
  }

  const lower = message.toLowerCase();

  // Detect Kanglish / Kannada / Hindi greetings or requests to respond in regional language
  const wantsKannada = uiLanguage === 'kn' || /[\u0C80-\u0CFF]|\b(kannada|kanglish|maadi|helri|beku)\b/i.test(lower);
  const wantsHindi = uiLanguage === 'hi' || /[\u0900-\u097F]|\b(hindi|hinglish|batao|madad|kya karu)\b/i.test(lower);

  const hasFollowUpCue =
    /\b(this|what|now|do|help|already|clicked|next|step)\b|ಏನು|ಮಾಡ|ಹೇಗೆ|क्या|कैसे|करूं|करें/i.test(lower);

  const isDigitalArrest =
    /\b(digital arrest|police|cbi|customs|ncb|ed|trai|parcel|video call|skype|warrant)\b|ಪೊಲೀಸ್|ಸಿಬಿಐ|ಕಸ್ಟಮ್ಸ್|ಪಾರ್ಸೆಲ್|ವೀಡಿಯೊ|पुलिस|कस्टम्स|अरेस्ट/i.test(
      lower
    ) ||
    (latestScan?.scamCategory === 'voice_clone_digital_arrest' && hasFollowUpCue);

  const isMoneyOrClicked =
    /\b(clicked|lost money|paid|debited|upi|utr|bank|freeze|scam link|transfer|autopay|mandate)\b|ಹಣ|ಲಿಂಕ್|ಬ್ಯಾಂಕ್|पैसे|लिंक|बैंक/i.test(
      lower
    ) ||
    ((latestScan?.scamCategory === 'upi_phishing_bank_fraud' ||
      latestScan?.scamCategory === 'viral_whatsapp_referral' ||
      latestScan?.scamCategory === 'fake_ecommerce_crypto_task') &&
      hasFollowUpCue);

  const isApk =
    /\b(\.apk|apk|loan app|accessibility|unknown sources|installed)\b/i.test(lower) ||
    (latestScan?.scamCategory === 'fake_loan_apk' && hasFollowUpCue);

  const isSocial =
    /\b(hacked|cloned|impersonat|instagram|facebook|whatsapp|ghostpairing|linked devices|6-digit|otp code)\b/i.test(lower) ||
    ((latestScan?.scamCategory === 'social_impersonation_clone' ||
      latestScan?.scamCategory === 'account_takeover_ghostpairing') &&
      hasFollowUpCue);

  const isDeepfake =
    /\b(deepfake|sextortion|blackmail|nude|morphed|video blackmail)\b/i.test(lower) ||
    (latestScan?.scamCategory === 'deepfake_sextortion' && hasFollowUpCue);

  const isAppGuide =
    /\b(how do i use|how to use|guide|help me use|what can this app|features|tabs|scanner|panic mode)\b/i.test(lower);

  if (wantsKannada) {
    if (isDigitalArrest) {
      return 'ಶಾಂತವಾಗಿರಿ — ಭಾರತೀಯ ಪೊಲೀಸ್, ಸಿಬಿಐ ಅಥವಾ ಕಸ್ಟಮ್ಸ್ ವೀಡಿಯೊ ಕರೆಯಲ್ಲಿ ಯಾರನ್ನೂ ಬಂಧಿಸುವುದಿಲ್ಲ.\n1. ತಕ್ಷಣ ವೀಡಿಯೊ ಕರೆ ಕಟ್ ಮಾಡಿ ಮತ್ತು ಯಾವುದೇ ಹಣ ಅಥವಾ OTP ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.\n2. ಕರೆ ಮಾಡಿದವರ ನಂಬರ್ ಅನ್ನು Sanchar Saathi Chakshu ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.\n3. ಸಾಕ್ಷಿಗಾಗಿ cybercrime.gov.in ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ ಅಥವಾ 1930 ಗೆ ಕರೆ ಮಾಡಿ.';
    }
    if (isMoneyOrClicked) {
      return 'ತಕ್ಷಣ ಈ ಕ್ರಮಗಳನ್ನು ಅನುಸರಿಸಿ:\n1. ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ಗೋಲ್ಡನ್ ಅವರ್ ಒಳಗೆ 1930 ಗೆ ಕರೆ ಮಾಡಿ.\n2. ನಿಮ್ಮ UTR ಸಂಖ್ಯೆಯೊಂದಿಗೆ ಬ್ಯಾಂಕ್ ಫ್ರೀಜ್ ಇಮೇಲ್ ರಚಿಸಲು Veridex ನ Link Killer ಟ್ಯಾಬ್ ತೆರೆಯಿರಿ ಮತ್ತು UPI AutoPay ರದ್ದುಗೊಳಿಸಿ.\n3. cybercrime.gov.in ನಲ್ಲಿ ಅಧಿಕೃತ ದೂರು ದಾಖಲಿಸಿ.';
    }
    return 'Veridex Shield ಬಳಸಲು: Scanner ನಲ್ಲಿ ಅನುಮಾನಾಸ್ಪದ SMS, ಲಿಂಕ್, ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಅಥವಾ .APK ಹಾಕಿ ಪರಿಶೀಲಿಸಿ. ನಕಲಿ ಖಾತೆಗಳಿಗೆ Social Shield ಮತ್ತು ಬ್ಯಾಂಕ್ ಫ್ರೀಜ್‌ಗೆ Link Killer ಬಳಸಿ. ತುರ್ತು ಸಹಾಯಕ್ಕಾಗಿ 1930 ಗೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ತೆರೆಯಿರಿ.';
  }

  if (wantsHindi) {
    if (isDigitalArrest) {
      return 'शांत रहें — भारतीय पुलिस, CBI या कस्टम्स कभी वीडियो कॉल पर गिरफ्तारी या ज़मानत नहीं करते।\n1. तुरंत कॉल काटें और स्क्रीन-शेयरिंग ऐप (AnyDesk/TeamViewer) बंद करें।\n2. कोई पैसा, OTP या UPI PIN न भेजें।\n3. उस नंबर को Sanchar Saathi Chakshu पर रिपोर्ट करें और cybercrime.gov.in या 1930 पर शिकायत दर्ज करें।';
    }
    if (isMoneyOrClicked) {
      return 'तुरंत यह कदम उठाएं:\n1. यदि पैसे कट गए हैं, तो तुरंत 1930 हेल्पलाइन पर कॉल करें।\n2. अपने 12-अंकों के UTR के साथ बैंक फ्रीज़ ईमेल भेजने के लिए Link Killer खोलें और UPI AutoPay रद्द करें।\n3. प्रमाण PDF के साथ cybercrime.gov.in पर शिकायत दर्ज करें।';
    }
    return 'Veridex Shield का उपयोग करने के लिए Scanner में संदिग्ध संदेश, लिंक, स्क्रीनशॉट या .APK जांचें। हैक/क्लोन खाते के लिए Social Shield और बैंक फ्रीज़ के लिए Link Killer खोलें। आपातकाल में 1930 पर कॉल करें या cybercrime.gov.in का उपयोग करें।';
  }

  if (isDigitalArrest) {
    return [
      'Stay calm — Indian Police, CBI, NCB, and Customs NEVER conduct digital arrests or bail on WhatsApp/Skype video calls.',
      '1. Disconnect the video call immediately and close AnyDesk/TeamViewer if open.',
      '2. Do NOT transfer money, share OTPs, or reveal bank details.',
      '3. Report the caller number on Sanchar Saathi Chakshu and file evidence on cybercrime.gov.in (or dial 1930 if money was sent). For emotional support, call Tele-MANAS 14416.',
    ].join('\n');
  }

  if (isApk) {
    return [
      'Immediate .APK Malware Containment:',
      '1. Turn on Airplane Mode right now to cut off OTP/contact exfiltration.',
      '2. Open Android Settings -> Apps & Accessibility -> Revoke SMS, Contacts, Storage, and Accessibility permissions, then uninstall the APK.',
      '3. Change Gmail/banking passwords from a separate clean device and dial 1930 if any unauthorized debit occurred; verify lenders on RBI Sachet or report on cybercrime.gov.in.',
    ].join('\n');
  }

  if (isDeepfake) {
    return [
      'Do NOT pay the extortionist — paying only triggers repeat demands.',
      '1. Lock down your social privacy settings and download your Veridex Forensic PDF with SHA-256 hashes.',
      '2. Generate a preventive hash block on StopNCII.org so platforms auto-block the media.',
      '3. File an anonymous/urgent complaint on cybercrime.gov.in and call 1930 if money was transferred.',
    ].join('\n');
  }

  if (isSocial) {
    return [
      'Immediate Account Recovery Steps:',
      '1. Open the Social Shield tab in Veridex to launch official recovery portals (instagram.com/hacked / facebook.com/hacked) and generate a WhatsApp warning card for friends.',
      '2. In WhatsApp, open Settings -> Linked Devices and log out every unfamiliar browser session (GhostPairing fix), then enable Two-Step Verification.',
      '3. If a friend sent money to the hacker, dial 1930 immediately and file on cybercrime.gov.in.',
    ].join('\n');
  }

  if (isMoneyOrClicked) {
    const contextNote = latestScan
      ? `Based on your latest scan (${latestScan.scamLabel}, Risk ${latestScan.riskScore}/100): `
      : '';
    return [
      `${contextNote}Act within the Golden Hour:`,
      '1. If money was deducted or you entered a UPI PIN, call 1930 immediately to freeze recipient mule accounts.',
      '2. Open Link Killer to extract your 12-digit UTR via OCR, send the RBI Bank Nodal Freeze email, and cancel any hidden UPI AutoPay mandates.',
      '3. Clear browser site data if you only clicked the link, warn contacts if you forwarded it, and submit the incident on cybercrime.gov.in or Sanchar Saathi Chakshu.',
    ].join('\n');
  }

  if (isAppGuide) {
    return [
      'How to use Veridex Shield:',
      '1. Scanner: Paste any suspicious SMS, WhatsApp forward, URL, or attach an image/audio/video/.APK, then click Scan Threat for an instant risk score and self-solve actions.',
      '2. Social Shield: Generate friend warning cards and official recovery links for cloned or hacked social accounts.',
      '3. Link Killer: Inspect domain age (WHOIS), upload payment screenshots to auto-fill RBI Bank Freeze emails, and copy bilingual Chain-Breaker warnings.',
      '4. Panic Mode: Tap the red Panic Mode button anytime for calm voice-guided emergency steps and 1930 / cybercrime.gov.in escalation.',
    ].join('\n');
  }

  if (latestScan && latestScan.riskScore >= 28) {
    return [
      `Your latest scan flagged "${latestScan.scamLabel}" (${latestScan.riskScore}/100 · ${latestScan.verdict}).`,
      '1. Stop replying to the sender and avoid clicking links or installing files.',
      '2. Follow the "Do This Now" containment cards or open Link Killer / Social Shield depending on the threat.',
      '3. Dial 1930 if money was lost and report the sender on Sanchar Saathi Chakshu or cybercrime.gov.in.',
    ].join('\n');
  }

  return [
    'I can help you use Veridex Shield or recover safely from a scam:',
    '• Paste a suspicious message, link, screenshot, or .APK into Scanner to verify risk in seconds.',
    '• For active financial loss, call 1930 immediately, draft a freeze email in Link Killer, and file on cybercrime.gov.in.',
    '• For hacked/cloned accounts or suspicious calls, use Social Shield or report callers on Sanchar Saathi Chakshu.',
  ].join('\n');
}

export function getSuggestedActionsSummaryForScan(scamId: ScamTaxonomyId): string {
  switch (scamId) {
    case 'voice_clone_digital_arrest':
      return 'Disconnect immediately, report caller on Chakshu, and escalate on cybercrime.gov.in.';
    case 'upi_phishing_bank_fraud':
      return 'Call 1930 within the Golden Hour, freeze bank account via Link Killer, and cancel UPI AutoPay.';
    case 'viral_whatsapp_referral':
      return 'Share bilingual Chain-Breaker warning, report domain abuse, and block caller on Chakshu.';
    case 'fake_loan_apk':
      return 'Turn on Airplane Mode, revoke Accessibility/SMS permissions, uninstall APK, and verify on RBI Sachet.';
    case 'social_impersonation_clone':
    case 'account_takeover_ghostpairing':
      return 'Open Social Shield to warn friends, remove GhostPairing Linked Devices, and trigger official recovery.';
    case 'deepfake_sextortion':
      return 'Never pay. Lock privacy, hash media on StopNCII.org, and attach Veridex Forensic PDF to takedowns.';
    default:
      return 'Verify links and sender domains before sharing any personal or banking details.';
  }
}
