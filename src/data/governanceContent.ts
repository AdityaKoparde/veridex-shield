import type { SupportedLanguage } from './veridexData';

export type GovernanceTopicId =
  | 'methodology'
  | 'limitations'
  | 'zeroRetention'
  | 'about'
  | 'fieldGuide'
  | 'helpline1930'
  | 'terms';

export interface GovernanceTopicContent {
  badge: string;
  title: string;
  subtitle: string;
  sections: Array<{ heading: string; bullets: string[] }>;
}

const EN_GOVERNANCE: Record<GovernanceTopicId, GovernanceTopicContent> = {
  methodology: {
    badge: 'VERIFICATION ARCHITECTURE',
    title: 'Multi-Layer Verification Methodology',
    subtitle: 'How Veridex Shield combines client-side cryptography with 4 proprietary defense subsystems.',
    sections: [
      {
        heading: 'Stage 1 — Local Cryptographic Digest',
        bullets: [
          'Every message, screenshot, audio clip, video, or .APK file is hashed locally in your browser using WebCrypto SHA-256 before telemetry leaves your device.',
          'The immutable SHA-256 fingerprint stamps your VRX Case Ledger ID for chain-of-custody filings.',
        ],
      },
      {
        heading: 'Stage 2 & 3 — Proprietary Multi-Modal Subsystems',
        bullets: [
          'Visual Artifact Core: inspects screenshots and video frames for generative diffusion seams, face-swap artifacts, and manipulated receipts.',
          'Acoustic Frequency Guard: evaluates uploaded voice notes and call clips for synthetic cloning harmonics and Digital Arrest intimidation scripts.',
          'Neural Semantic Triage: detects coercion, OTP/KYC traps, and urgent social-engineering patterns across all 7 Indian languages and transliterated scripts.',
          'Web & Sandbox Telemetry: cross-checks URLs, registrar creation age, redirect chains, and sideloaded .APK packages against verified Scam Radar signatures.',
        ],
      },
    ],
  },
  limitations: {
    badge: 'ACCURACY & SCOPE',
    title: 'System Limitations & Responsible Accuracy',
    subtitle: 'Transparent forensic posture: confidence telemetry assists human judgment and never replaces official verification.',
    sections: [
      {
        heading: 'What Automated Forensics Can & Cannot Guarantee',
        bullets: [
          'Heavily re-compressed WhatsApp media (stripped EXIF/metadata or low bitrate video) reduces pixel/spectral signal fidelity; confidence percentages reflect signal strength.',
          'Novel zero-day phishing domains registered within minutes may initially score as Suspicious until registrar telemetry or community Scam Radar signatures confirm malicious intent.',
          'High-risk verdicts indicate strong scam/deepfake probability—always confirm urgent bank, police, or family money requests through an independent official phone number.',
        ],
      },
    ],
  },
  zeroRetention: {
    badge: 'DATA SECURITY POSTURE',
    title: 'Zero-Retention Ephemeral Memory Pipeline',
    subtitle: 'Built for sensitive extortion screenshots, bank receipts, and private voice notes.',
    sections: [
      {
        heading: 'Volatile RAM Processing Only',
        bullets: [
          'Uploaded screenshots, voice notes, video clips, and .APK binaries are inspected purely in volatile memory and discarded immediately once the verdict and SHA-256 hash finish computing.',
          'Guest scans leave zero server payload trace. Signed-in accounts store only compact text scan summaries and timestamps required for cross-device History sync.',
          'Full self-service account & history deletion is available anytime in Profile and History.',
        ],
      },
    ],
  },
  about: {
    badge: 'MISSION & BUILDER',
    title: 'About Veridex Shield (Verdix Shield)',
    subtitle: 'Created by Preetam Babaleshwar to give everyday citizens calm, verifiable cyber defense.',
    sections: [
      {
        heading: 'Why Veridex Shield Exists',
        bullets: [
          'Digital Arrest threats, cloned social accounts, fake KYC SMS messages, and AI-morphed extortion thrive on panic and language barriers.',
          'Veridex Shield pairs instant 7-language explanations with court-ready Case Ledger PDFs, Bank Principal Nodal Officer freeze letters, and 1930 escalation workflows—free for families, journalists, and compliance defenders.',
        ],
      },
    ],
  },
  fieldGuide: {
    badge: 'THREAT INTELLIGENCE HANDBOOK',
    title: 'Deepfake & Cyber Scam Field Guide',
    subtitle: 'Rapid recognition checklist for India’s 5 fastest-growing digital fraud vectors.',
    sections: [
      {
        heading: 'Core Threat Patterns',
        bullets: [
          'Digital Arrest / Fake Police Video Calls: Real Indian Police, CBI, ED, or Customs NEVER conduct interrogations, demand Skype/WhatsApp stays, or collect RBI "verification transfers" over video call.',
          'KYC Freeze & .APK Sideloads: Banks never send .apk attachments or threaten midnight account suspension via random .xyz/.buzz links.',
          'Viral Referral Cashback Bait: Any link requiring you to forward to 10 WhatsApp groups before claiming a reward is a harvesting funnel.',
          'Social Cloning & WhatsApp GhostPairing: Inspect Settings -> Linked Devices weekly and enable Two-Step Verification PIN.',
        ],
      },
    ],
  },
  helpline1930: {
    badge: 'NATIONAL RESPONSE PROTOCOL',
    title: 'India Cyber Helpline (1930) & Golden Hour Playbook',
    subtitle: 'Immediate sequence for preserving evidence and freezing fraudulent fund transfers.',
    sections: [
      {
        heading: 'First 60 Minutes Action Checklist',
        bullets: [
          '1. Call National Cyber Crime Helpline 1930 immediately or file at cybercrime.gov.in with your 12-digit UTR number.',
          '2. Do NOT crop, compress, edit, or rename the original screenshot, call recording, or .APK file—preserve raw files matching your Veridex SHA-256 digest under Section 63 BSA / Section 65B.',
          '3. Send the Veridex RBI Zero-Liability freeze notice to your Bank Principal Nodal Officer within 3 days and disable unfamiliar UPI AutoPay mandates.',
          '4. If distressed or intimidated during extortion calls, speak calmly with Tele-MANAS (14416) 24x7.',
        ],
      },
    ],
  },
  terms: {
    badge: 'PLATFORM TERMS',
    title: 'Terms of Service',
    subtitle: 'Responsible usage, informational triage boundaries, and citizen protection commitments.',
    sections: [
      {
        heading: 'Usage & Liability Notice',
        bullets: [
          'Veridex Shield provides automated digital forensics, threat-triage scoring, and official escalation drafting tools on an as-is basis.',
          'Veridex outputs do not constitute formal legal representation or certified judicial forensics; present original unedited source media alongside Case Ledger IDs when filing law-enforcement or banking complaints.',
          'Automated scraping, abusive fuzzing, or submitting unlawful non-consensual content targeting others is strictly prohibited.',
        ],
      },
    ],
  },
};

const LOCALIZED_TITLES: Record<
  SupportedLanguage,
  Partial<Record<GovernanceTopicId, { title: string; subtitle: string; badge?: string }>>
> = {
  en: {},
  hi: {
    methodology: {
      badge: 'सत्यापन प्रणाली',
      title: 'मल्टी-लेयर फोरेंसिक सत्यापन पद्धति',
      subtitle: 'वेरिडेक्स शील्ड स्थानीय SHA-256 क्रिप्टोग्राफी और 4 आंतरिक रक्षा सबसिस्टम को कैसे जोड़ता है।',
    },
    limitations: {
      badge: 'सटीकता और सीमाएं',
      title: 'सिस्टम की सीमाएं और सटीकता',
      subtitle: 'फ़ोरेंसिक स्कोर निर्णय सहायता के लिए हैं—बैंक/पुलिस मामलों की पुष्टि हमेशा आधिकारिक नंबरों से करें।',
    },
    zeroRetention: {
      badge: 'शून्य-भंडारण सुरक्षा',
      title: 'जीरो-रिटेंशन अस्थायी मेमोरी पाइपलाइन',
      subtitle: 'संवेदनशील स्क्रीनशॉट और वॉयस क्लिप केवल अस्थायी RAM में जांच कर तुरंत हटा दिए जाते हैं।',
    },
    about: {
      badge: 'मिशन',
      title: 'वेरिडेक्स शील्ड के बारे में',
      subtitle: 'प्रीतम बाबलेश्वर द्वारा परिवारों और नागरिकों की साइबर सुरक्षा के लिए निर्मित।',
    },
    fieldGuide: {
      badge: 'गाइड',
      title: 'डीपफेक और साइबर ठगी पहचान गाइड',
      subtitle: 'डिजिटल अरेस्ट, नकली KYC और .APK ठगी पहचानने की त्वरित चेकलिस्ट।',
    },
    helpline1930: {
      badge: 'आपातकालीन प्रोटोकॉल',
      title: 'भारत साइबर हेल्पलाइन (1930) प्रोटोकॉल',
      subtitle: 'गोल्डन आवर (पहले 1–2 घंटे) में पैसा फ्रीज़ करने और साक्ष्य सुरक्षित रखने की प्रक्रिया।',
    },
    terms: {
      badge: 'नियम और शर्तें',
      title: 'सेवा की शर्तें',
      subtitle: 'जिम्मेदार उपयोग, साक्ष्य संरक्षण और नागरिक सुरक्षा प्रतिबद्धता।',
    },
  },
  kn: {
    methodology: {
      badge: 'ಪರಿಶೀಲನಾ ವಿಧಾನ',
      title: 'ಬಹು-ಹಂತದ ಫೊರೆನ್ಸಿಕ್ ಪರಿಶೀಲನಾ ವಿಧಾನ',
      subtitle: 'ಸ್ಥಳೀಯ SHA-256 ಹ್ಯಾಶ್ ಮತ್ತು 4 ವೆರಿಡೆಕ್ಸ್ ರಕ್ಷಣಾ ಸಬ್‌ಸಿಸ್ಟಮ್‌ಗಳು ಹೇಗೆ ಕೆಲಸ ಮಾಡುತ್ತವೆ.',
    },
    limitations: {
      badge: 'ನಿಖರತೆ ಮತ್ತು ಮಿತಿಗಳು',
      title: 'ಸಿಸ್ಟಮ್ ಮಿತಿಗಳು ಮತ್ತು ನಿಖರತೆ',
      subtitle: 'ಸ್ವಯಂಚಾಲಿತ ಫೊರೆನ್ಸಿಕ್ ಫಲಿತಾಂಶಗಳು ಎಚ್ಚರಿಕೆಗೆ ನೆರವಾಗುತ್ತವೆ—ದೃಢೀಕರಣಕ್ಕೆ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್/ಪೊಲೀಸ್ ಸಂಖ್ಯೆ ಬಳಸಿ.',
    },
    zeroRetention: {
      badge: 'ಡೇಟಾ ಸುರಕ್ಷತೆ',
      title: 'ಶೂನ್ಯ-ಸಂಗ್ರಹಣೆ (Zero-Retention) ಭದ್ರತೆ',
      subtitle: 'ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಮತ್ತು ಧ್ವನಿ ಕ್ಲಿಪ್‌ಗಳನ್ನು ತಾತ್ಕಾಲಿಕ RAM ನಲ್ಲಿ ಮಾತ್ರ ಪರಿಶೀಲಿಸಿ ತಕ್ಷಣ ಅಳಿಸಲಾಗುತ್ತದೆ.',
    },
    about: {
      badge: 'ಉದ್ದೇಶ',
      title: 'ವೆರಿಡೆಕ್ಸ್ ಶೀಲ್ಡ್ ಬಗ್ಗೆ',
      subtitle: 'ಸಾಮಾನ್ಯ ಕುಟುಂಬಗಳು ಮತ್ತು ನಾಗರಿಕರ ಸೈಬರ್ ಸುರಕ್ಷತೆಗಾಗಿ ಪ್ರೀತಮ್ ಬಬಲೇಶ್ವರ್ ಅವರಿಂದ ನಿರ್ಮಿತ.',
    },
    fieldGuide: {
      badge: 'ಮಾರ್ಗದರ್ಶಿ',
      title: 'ಡೀಪ್‌ಫೇಕ್ ಮತ್ತು ವಂಚನೆ ಗುರುತಿಸುವ ಮಾರ್ಗದರ್ಶಿ',
      subtitle: 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್, ನಕಲಿ KYC ಮತ್ತು .APK ವಂಚನೆಗಳನ್ನು ತಕ್ಷಣ ಗುರುತಿಸುವ ವಿಧಾನ.',
    },
    helpline1930: {
      badge: 'ತುರ್ತು ಕ್ರಮ',
      title: 'ಭಾರತ ಸೈಬರ್ ಸಹಾಯವಾಣಿ (1930) ನಿಯಮಾವಳಿ',
      subtitle: 'ಹಣ ಕಡಿತವಾದ ಮೊದಲ ಗಂಟೆಯೊಳಗೆ ಬ್ಯಾಂಕ್ ಖಾತೆ ಫ್ರೀಜ್ ಮಾಡುವ ಮತ್ತು ಸಾಕ್ಷ್ಯ ಉಳಿಸುವ ಕ್ರಮ.',
    },
    terms: {
      badge: 'ನಿಯಮಗಳು',
      title: 'ಸೇವಾ ನಿಯಮಗಳು',
      subtitle: 'ಸುರಕ್ಷಿತ ಬಳಕೆ, ಸಾಕ್ಷ್ಯ ಸಂರಕ್ಷಣೆ ಮತ್ತು ಕಾನೂನು ಮಾಹಿತಿ.',
    },
  },
  ta: {
    methodology: {
      badge: 'சரிபார்ப்பு முறை',
      title: 'பல-அடுக்கு தடயவியல் சரிபார்ப்பு முறை',
      subtitle: 'உள்ளூர் SHA-256 மற்றும் 4 Veridex துணை அமைப்புகள் இணைந்து செயல்படும் விதம்.',
    },
    limitations: {
      badge: 'வரம்புகள்',
      title: 'அமைப்பு வரம்புகள் & துல்லியம்',
      subtitle: 'தடயவியல் மதிப்பெண்கள் வழிகாட்டுதலுக்கு மட்டுமே—அதிகாரப்பூர்வ எண்கள் மூலம் உறுதிப்படுத்தவும்.',
    },
    zeroRetention: {
      badge: 'தரவு பாதுகாப்பு',
      title: 'ஜீரோ-ரிடென்ஷன் தற்காலிக நினைவக பாதுகாப்பு',
      subtitle: 'பதிவேற்றப்பட்ட கோப்புகள் RAM நினைவகத்தில் மட்டுமே சரிபார்க்கப்பட்டு உடனே நீக்கப்படும்.',
    },
    about: {
      badge: 'நோக்கம்',
      title: 'Veridex Shield பற்றி',
      subtitle: 'டிஜிட்டல் மிரட்டல் மற்றும் மோசடிகளில் இருந்து பாதுகாக்க ப்ரீதம் பாபலேஷ்வர் உருவாக்கியது.',
    },
    fieldGuide: {
      badge: 'கையேடு',
      title: 'டீப்ஃபேக் & மோசடி வழிகாட்டி',
      subtitle: 'டிஜிட்டல் கைது, போலி KYC மற்றும் .APK மோசடிகளை அடையாளம் காணும் முறை.',
    },
    helpline1930: {
      badge: 'அவசர நெறிமுறை',
      title: 'இந்திய சைபர் உதவி எண் (1930) நெறிமுறை',
      subtitle: 'பணத்தை முடக்க மற்றும் அசல் ஆதாரங்களை பாதுகாக்க உடனடி படிகள்.',
    },
    terms: {
      badge: 'விதிமுறைகள்',
      title: 'சேவை விதிமுறைகள்',
      subtitle: 'பொறுப்பான பயன்பாடு மற்றும் பாதுகாப்பு விதிகள்.',
    },
  },
  te: {
    methodology: {
      badge: 'పరిశీలనా విధానం',
      title: 'బహుళ-స్థాయి ఫోరెన్సిక్ నిర్ధారణ విధానం',
      subtitle: 'స్థానిక SHA-256 హ్యాష్ మరియు 4 Veridex రక్షణ విభాగాలు ఎలా పనిచేస్తాయి.',
    },
    limitations: {
      badge: 'పరిమితులు',
      title: 'సిస్టమ్ పరిమితులు & ఖచ్చితత్వం',
      subtitle: 'ఆటోమేటెడ్ స్కోర్లు తక్షణ మార్గదర్శకానికి మాత్రమే—అధికారిక బ్యాంక్/పోలీస్ నంబర్లతో నిర్ధారించండి.',
    },
    zeroRetention: {
      badge: 'డేటా భద్రత',
      title: 'జీరో-రిటెన్షన్ అస్థిర మెమరీ భద్రత',
      subtitle: 'స్క్రీన్‌షాట్‌లు మరియు వాయిస్ క్లిప్‌లు RAM లో మాత్రమే పరిశీలించబడి వెంటనే తొలగించబడతాయి.',
    },
    about: {
      badge: 'లక్ష్యం',
      title: 'Veridex Shield గురించి',
      subtitle: 'కుటుంబాలు మరియు పౌరుల సైబర్ భద్రత కోసం ప్రీతమ్ బబలేశ్వర్ రూపొందించారు.',
    },
    fieldGuide: {
      badge: 'మార్గదర్శిని',
      title: 'డీప్‌ఫేక్ & స్కామ్ ఫీల్డ్ గైడ్',
      subtitle: 'డిజిటల్ అరెస్ట్, నకిలీ KYC మరియు .APK మోసాలను గుర్తించే చెక్‌లిస్ట్.',
    },
    helpline1930: {
      badge: 'అత్యవసర విధానం',
      title: 'ఇండియా సైబర్ హెల్ప్‌లైన్ (1930) ప్రోటోకాల్',
      subtitle: 'గోల్డెన్ అవర్‌లో ఖాతాను ఫ్రీజ్ చేయడం మరియు అసలు ఆధారాలను భద్రపరచడం.',
    },
    terms: {
      badge: 'నిబంధనలు',
      title: 'సేవా నిబంధనలు',
      subtitle: 'బాధ్యతాయుతమైన వినియోగం మరియు పౌర రక్షణ నియమాలు.',
    },
  },
  mr: {
    methodology: {
      badge: 'पडताळणी पद्धत',
      title: 'बहु-स्तरीय फॉरेन्सिक पडताळणी पद्धत',
      subtitle: 'स्थानिक SHA-256 आणि 4 Veridex उपप्रणाली एकत्र कशा कार्य करतात.',
    },
    limitations: {
      badge: 'मर्यादा',
      title: 'सिस्टम मर्यादा आणि अचूकता',
      subtitle: 'स्वयंचलित फॉरेन्सिक गुण मदतीसाठी आहेत—अधिकृत बँक/पोलिस क्रमांकावर खात्री करा.',
    },
    zeroRetention: {
      badge: 'शून्य-साठवणूक सुरक्षा',
      title: 'झिरो-रिटेंशन तात्पुरती मेमरी सुरक्षा',
      subtitle: 'स्क्रीनशॉट आणि ऑडिओ क्लिप फक्त RAM मध्ये तपासून लगेच काढून टाकल्या जातात.',
    },
    about: {
      badge: 'उद्देश',
      title: 'Veridex Shield बद्दल',
      subtitle: 'नागरिक आणि कुटुंबांच्या सायबर सुरक्षिततेसाठी प्रीतम बाबलेश्वर यांनी तयार केले.',
    },
    fieldGuide: {
      badge: 'मार्गदर्शिका',
      title: 'डीपफेक आणि सायबर फसवणूक मार्गदर्शिका',
      subtitle: 'डिजिटल अरेस्ट, बनावट KYC आणि .APK फसवणूक ओळखण्याची यादी.',
    },
    helpline1930: {
      badge: 'तातडीची कार्यवाही',
      title: 'भारत सायबर हेल्पलाइन (1930) प्रोटोकॉल',
      subtitle: 'गोल्डन अवरमध्ये पैसे गोठवण्यासाठी आणि मूळ पुरावे जपण्यासाठी कार्यवाही.',
    },
    terms: {
      badge: 'अटी',
      title: 'सेवेच्या अटी',
      subtitle: 'जबाबदार वापर आणि सुरक्षा नियम.',
    },
  },
  bn: {
    methodology: {
      badge: 'যাচাইকরণ পদ্ধতি',
      title: 'মাল্টি-লেয়ার ফরেনসিক যাচাইকরণ পদ্ধতি',
      subtitle: 'স্থানীয় SHA-256 এবং ৪টি Veridex সুরক্ষা সাবসিস্টেম কীভাবে একসাথে কাজ করে।',
    },
    limitations: {
      badge: 'সীমাবদ্ধতা',
      title: 'সিস্টেমের সীমাবদ্ধতা ও নির্ভুলতা',
      subtitle: 'স্বয়ংক্রিয় ফলাফল প্রাথমিক সহায়তার জন্য—জরুরি ক্ষেত্রে সরকারি বা ব্যাংকের আসল নম্বরে যাচাই করুন।',
    },
    zeroRetention: {
      badge: 'ডেটা নিরাপত্তা',
      title: 'জিরো-রিটেনশন অস্থায়ী মেমরি নিরাপত্তা',
      subtitle: 'আপলোড করা ফাইল শুধুমাত্র RAM-এ পরীক্ষা করে তাৎক্ষণিক মুছে ফেলা হয়।',
    },
    about: {
      badge: 'উদ্দেশ্য',
      title: 'Veridex Shield সম্পর্কে',
      subtitle: 'পরিবার ও নাগরিকদের সাইবার সুরক্ষার জন্য প্রীতম বাবলেশ্বর কর্তৃক নির্মিত।',
    },
    fieldGuide: {
      badge: 'নির্দেশিকা',
      title: 'ডিপফেক ও সাইবার প্রতারণা ফিল্ড গাইড',
      subtitle: 'ডিজিটাল অ্যারেস্ট, ভুয়া KYC এবং .APK প্রতারণা চেনার উপায়।',
    },
    helpline1930: {
      badge: 'জরুরি প্রোটোকল',
      title: 'ভারত সাইবার হেল্পলাইন (1930) প্রোটোকল',
      subtitle: 'গোল্ডেন আওয়ারে টাকা ফ্রিজ করা এবং মূল প্রমাণ সংরক্ষণের ধাপ।',
    },
    terms: {
      badge: 'শর্তাবলী',
      title: 'পরিষেবার শর্তাবলী',
      subtitle: 'দায়িত্বশীল ব্যবহার ও নাগরিক সুরক্ষার শর্তসমূহ।',
    },
  },
};

export function getGovernanceTopicContent(
  topic: GovernanceTopicId,
  lang: SupportedLanguage
): GovernanceTopicContent {
  const base = EN_GOVERNANCE[topic];
  const loc = LOCALIZED_TITLES[lang]?.[topic];
  if (!loc) return base;
  return {
    ...base,
    badge: loc.badge || base.badge,
    title: loc.title || base.title,
    subtitle: loc.subtitle || base.subtitle,
  };
}
