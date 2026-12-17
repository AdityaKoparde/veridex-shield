import type { SupportedLanguage } from '../data/veridexData';

export interface RecoveryStepDefinition {
  id: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10;
  sourceUrl: string;
  sourceLabel: string;
  lastVerified: string;
  /** Flagged when step touches legal/regulatory procedure for human legal review. */
  needsLegalReview?: boolean;
  /** Optional direct tel:1930 link — ONLY tel:1930 is permitted, never invented bank numbers. */
  directTelHref?: 'tel:1930';
}

export interface RecoveryStepCopy {
  title: string;
  note: string;
}

export interface RecoveryLocalePack {
  entryLabel: string;
  pageBadge: string;
  pageTitle: string;
  topBanner: string;
  notLegalAdvice: string;
  offlineLocalBadge: string;
  elapsedLabel: string;
  elapsedPrompt: string;
  elapsedFuture: string;
  progressLabel: string;
  todoLabel: string;
  doneLabel: string;
  sourceLabelPrefix: string;
  verifiedLabelPrefix: string;
  call1930Label: string;
  caseFormTitle: string;
  caseFormSubtitle: string;
  formFields: {
    amount: string;
    amountPlaceholder: string;
    lossDateTime: string;
    utrOrTxId: string;
    utrPlaceholder: string;
    receiverUpiOrAccount: string;
    receiverPlaceholder: string;
    howContacted: string;
    howContactedPlaceholder: string;
    linksOrNumbers: string;
    linksPlaceholder: string;
    bankName: string;
    bankNamePlaceholder: string;
    bankHelpline: string;
    bankHelplinePlaceholder: string;
    bankHelplineHint: string;
    ncrpAckNumber: string;
    ncrpPlaceholder: string;
    otherComplaintNumbers: string;
    otherPlaceholder: string;
  };
  scriptsSectionTitle: string;
  scriptsSectionSubtitle: string;
  copyCallScript: string;
  copyBankEmail: string;
  copyPortalSummary: string;
  copiedLabel: string;
  callScriptHeading: string;
  bankEmailHeading: string;
  portalSummaryHeading: string;
  checklistSectionTitle: string;
  deleteCaseButton: string;
  deleteCaseConfirmText: string;
  deleteCaseConfirmYes: string;
  deleteCaseCancel: string;
  deletedNotice: string;
  backToScanner: string;
  legalReviewNote: string;
  steps: Record<RecoveryStepDefinition['id'], RecoveryStepCopy>;
}

/**
 * REVIEW_FLAG (Human Legal Review Required):
 * Steps 7, 8, 9, and 10 describe Indian cybercrime fund-restoration, court-order release,
 * and RBI Ombudsman escalation workflows. All wording is kept strictly to the approved
 * specification without extra legal claims and flagged for periodic human legal verification.
 */
export const RECOVERY_STEP_DEFINITIONS: readonly RecoveryStepDefinition[] = [
  {
    id: 1,
    sourceUrl: 'https://www.rbi.org.in/commonperson/English/Scripts/Notification.aspx?Id=2607',
    sourceLabel: 'RBI Customer Liability Notification',
    lastVerified: '2026-04-01',
    needsLegalReview: true,
  },
  {
    id: 2,
    sourceUrl: 'https://cybercrime.gov.in/',
    sourceLabel: 'National Cyber Crime Reporting Portal (NCRP)',
    lastVerified: '2026-04-01',
    directTelHref: 'tel:1930',
  },
  {
    id: 3,
    sourceUrl: 'https://cybercrime.gov.in/Webform/Crime_TrackComplaint.aspx',
    sourceLabel: 'NCRP Track Your Complaint',
    lastVerified: '2026-04-01',
  },
  {
    id: 4,
    sourceUrl: 'https://www.npci.org.in/what-we-do/upi/dispute-redressal-mechanism',
    sourceLabel: 'NPCI UPI Dispute Redressal Mechanism',
    lastVerified: '2026-04-01',
  },
  {
    id: 5,
    sourceUrl: 'https://www.cert-in.org.in/',
    sourceLabel: 'CERT-In Security Guidelines',
    lastVerified: '2026-04-01',
  },
  {
    id: 6,
    sourceUrl: 'https://cybercrime.gov.in/Webform/FAQ.aspx',
    sourceLabel: 'NCRP Citizen FAQ & Police Filing',
    lastVerified: '2026-04-01',
    needsLegalReview: true,
  },
  {
    id: 7,
    sourceUrl: 'https://cybercrime.gov.in/',
    sourceLabel: 'MHA / I4C National Cyber Crime Portal',
    lastVerified: '2026-04-01',
    needsLegalReview: true,
  },
  {
    id: 8,
    sourceUrl: 'https://nalsa.gov.in/',
    sourceLabel: 'NALSA Legal Services Authority',
    lastVerified: '2026-04-01',
    needsLegalReview: true,
  },
  {
    id: 9,
    sourceUrl: 'https://cms.rbi.org.in/',
    sourceLabel: 'RBI Complaint Management System (CMS)',
    lastVerified: '2026-04-01',
    needsLegalReview: true,
  },
  {
    id: 10,
    sourceUrl: 'https://cms.rbi.org.in/',
    sourceLabel: 'RBI Integrated Ombudsman Scheme (RB-IOS)',
    lastVerified: '2026-04-01',
    needsLegalReview: true,
  },
] as const;

// REVIEW_FLAG: All 7 language packs below contain translated emergency & procedural phrasing.
// Legal/regulatory wording in steps 1, 6, 7, 8, 9, 10 and disclaimers should be reviewed by a human reviewer.
const EN_PACK: RecoveryLocalePack = {
  entryLabel: 'I already lost money',
  pageBadge: 'RECOVERY PLAYBOOK · OFFLINE LOCAL CASE FILE',
  pageTitle: 'I already lost money — Step-by-Step Recovery Playbook',
  topBanner:
    'Veridex cannot recover money. Acting fast improves the chance that funds are held. Recovery is not guaranteed.',
  notLegalAdvice: 'Not legal advice',
  offlineLocalBadge: 'Saved only on this device · Zero network sync',
  elapsedLabel: 'Elapsed since loss',
  elapsedPrompt: 'Enter loss date and time below to track elapsed time',
  elapsedFuture: 'Loss time is in the future — check date/time',
  progressLabel: 'Completed',
  todoLabel: 'To do',
  doneLabel: 'Done',
  sourceLabelPrefix: 'Source',
  verifiedLabelPrefix: 'Last verified',
  call1930Label: 'Call 1930',
  caseFormTitle: 'Optional Case Record (stays on your device)',
  caseFormSubtitle:
    'Fill in only what you know. Everything stays in your browser storage and is never uploaded.',
  formFields: {
    amount: 'Amount lost (INR)',
    amountPlaceholder: 'e.g. 25,000',
    lossDateTime: 'Date and time of loss',
    utrOrTxId: 'UTR or transaction ID',
    utrPlaceholder: '12-digit UTR / IMPS / UPI ref',
    receiverUpiOrAccount: 'Receiver UPI ID or account',
    receiverPlaceholder: 'e.g. name@bank or account number',
    howContacted: 'How you were contacted',
    howContactedPlaceholder: 'WhatsApp call, SMS link, fake customer care...',
    linksOrNumbers: 'Suspicious links or phone numbers',
    linksPlaceholder: 'Paste phone numbers, URLs, or handles',
    bankName: 'Your bank or payment app',
    bankNamePlaceholder: 'e.g. SBI, HDFC, ICICI, PhonePe',
    bankHelpline: 'Your bank fraud helpline (type from card/app)',
    bankHelplinePlaceholder: 'Type the number from the back of your card or bank app',
    bankHelplineHint: 'Type the official number from your card or bank app. Veridex never guesses bank phone numbers.',
    ncrpAckNumber: 'NCRP acknowledgement number',
    ncrpPlaceholder: '14-digit acknowledgement from 1930 / cybercrime.gov.in',
    otherComplaintNumbers: 'Other complaint numbers',
    otherPlaceholder: 'Bank ticket ID, UPI dispute ID, or FIR number',
  },
  scriptsSectionTitle: 'Ready-to-Copy Scripts & Summaries',
  scriptsSectionSubtitle: 'Built locally from your case form. Blank fields show [fill in].',
  copyCallScript: 'Copy 30-second call script',
  copyBankEmail: 'Copy bank email',
  copyPortalSummary: 'Copy short portal summary',
  copiedLabel: 'Copied',
  callScriptHeading: '30-Second Call Script',
  bankEmailHeading: 'Bank Fraud Email',
  portalSummaryHeading: 'Short Portal Summary',
  checklistSectionTitle: '10-Step Recovery Checklist',
  deleteCaseButton: 'Delete my case',
  deleteCaseConfirmText:
    'This permanently clears your saved case details and step checkmarks from this browser.',
  deleteCaseConfirmYes: 'Yes, delete now',
  deleteCaseCancel: 'Keep my case',
  deletedNotice: 'Your local case record has been deleted from this device.',
  backToScanner: 'Back to Scanner',
  legalReviewNote: 'Not legal advice. Verify current procedures with your bank, police, or an advocate.',
  steps: {
    1: {
      title: 'Call bank fraud line',
      note: 'Use the official number on the back of your card or inside your bank app to freeze the account or card and log a fraud dispute.',
    },
    2: {
      title: 'Call 1930 or file at cybercrime.gov.in',
      note: 'Report the transaction details quickly so the national cybercrime desk can notify banks to place a hold on funds.',
    },
    3: {
      title: 'Save the NCRP acknowledgement number',
      note: 'Write down the acknowledgement number from 1930 or cybercrime.gov.in in the form above — banks and police will ask for it.',
    },
    4: {
      title: 'Dispute in the payment app',
      note: 'Open the transaction inside your UPI or payment app and raise an unauthorised / fraud dispute with the UTR number.',
    },
    5: {
      title: 'Save evidence first, then secure the phone',
      note: 'Take unedited screenshots of chats, call logs, SMS, and payment receipts before deleting anything; then remove unknown apps and change passwords/PINs.',
    },
    6: {
      title: 'Police complaint or FIR',
      note: 'Visit your local police station or cybercrime cell with printed screenshots, bank statement, and your NCRP acknowledgement number.',
    },
    7: {
      title: 'If funds are held, Money Restoration Module request',
      note: 'Check your complaint status and ask the investigating officer about submitting a Money Restoration Module request where funds have been placed on hold.',
    },
    8: {
      title: 'If a court order is needed, ask the officer or an advocate',
      note: 'Ask the investigating officer or a qualified advocate whether a Magistrate/court release order is required for your held funds.',
    },
    9: {
      title: 'Banks must release within 48 hours of an order, so keep a copy of it',
      note: 'Keep a clear copy of the court or release order and share it with the bank branch or nodal desk so you can track release.',
    },
    10: {
      title: 'Escalate: bank grievance officer, then RBI Ombudsman',
      note: 'If the bank does not resolve your written dispute, escalate to the bank Principal Nodal / Grievance Officer, and then to the RBI Ombudsman portal.',
    },
  },
};

const KN_PACK: RecoveryLocalePack = {
  ...EN_PACK,
  entryLabel: 'ನಾನು ಈಗಾಗಲೇ ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದೇನೆ',
  pageBadge: 'ಹಣ ಮರುಪಡೆಯುವಿಕೆ ಮಾರ್ಗದರ್ಶಿ · ಆಫ್‌ಲೈನ್ ಸ್ಥಳೀಯ ಕೇಸ್ ಫೈಲ್',
  pageTitle: 'ನಾನು ಈಗಾಗಲೇ ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದೇನೆ — ಹಂತ-ಹಂತದ ಮಾರ್ಗದರ್ಶಿ',
  topBanner:
    'Veridex ಹಣವನ್ನು ಮರುಪಡೆಯಲು ಸಾಧ್ಯವಿಲ್ಲ. ವೇಗವಾಗಿ ಕ್ರಮ ಕೈಗೊಳ್ಳುವುದರಿಂದ ಹಣ ತಡೆಹಿಡಿಯುವ ಸಾಧ್ಯತೆ ಹೆಚ್ಚುತ್ತದೆ. ಹಣ ಮರಳಿ ಸಿಗುವ ಖಾತರಿ ಇಲ್ಲ.',
  notLegalAdvice: 'ಕಾನೂನು ಸಲಹೆ ಅಲ್ಲ',
  offlineLocalBadge: 'ಈ ಸಾಧನದಲ್ಲಿ ಮಾತ್ರ ಉಳಿಸಲಾಗಿದೆ · ನೆಟ್‌ವರ್ಕ್ ಅಪ್‌ಲೋಡ್ ಇಲ್ಲ',
  elapsedLabel: 'ಹಣ ಕಳೆದುಕೊಂಡ ನಂತರ ಕಳೆದ ಸಮಯ',
  elapsedPrompt: 'ಕಳೆದ ಸಮಯ ನೋಡಲು ಕೆಳಗೆ ದಿನಾಂಕ ಮತ್ತು ಸಮಯ ನಮೂದಿಸಿ',
  elapsedFuture: 'ನಮೂದಿಸಿದ ಸಮಯ ಭವಿಷ್ಯದಲ್ಲಿದೆ — ದಿನಾಂಕ ಪರಿಶೀಲಿಸಿ',
  progressLabel: 'ಪೂರ್ಣಗೊಂಡಿದೆ',
  todoLabel: 'ಮಾಡಬೇಕಿದೆ',
  doneLabel: 'ಮುಗಿದಿದೆ',
  sourceLabelPrefix: 'ಮೂಲ',
  verifiedLabelPrefix: 'ಕೊನೆಯ ಪರಿಶೀಲನೆ',
  call1930Label: '1930 ಗೆ ಕರೆ ಮಾಡಿ',
  caseFormTitle: 'ಐಚ್ಛಿಕ ಕೇಸ್ ವಿವರಗಳು (ನಿಮ್ಮ ಸಾಧನದಲ್ಲಿ ಮಾತ್ರ)',
  caseFormSubtitle: 'ನಿಮಗೆ ತಿಳಿದಿರುವ ವಿವರಗಳನ್ನು ಮಾತ್ರ ತುಂಬಿ. ಯಾವುದೂ ಸರ್ವರ್‌ಗೆ ಹೋಗುವುದಿಲ್ಲ.',
  scriptsSectionTitle: 'ಕಾಪಿ ಮಾಡಲು ಸಿದ್ಧವಿರುವ ಸ್ಕ್ರಿಪ್ಟ್‌ಗಳು',
  scriptsSectionSubtitle: 'ನಿಮ್ಮ ಫಾರ್ಮ್ ಆಧರಿಸಿ ತಯಾರಿಸಲಾಗಿದೆ. ಖಾಲಿ ಜಾಗದಲ್ಲಿ [fill in] ಕಾಣಿಸುತ್ತದೆ.',
  copyCallScript: '30-ಸೆಕೆಂಡ್ ಕರೆ ಸ್ಕ್ರಿಪ್ಟ್ ಕಾಪಿ ಮಾಡಿ',
  copyBankEmail: 'ಬ್ಯಾಂಕ್ ಇಮೇಲ್ ಕಾಪಿ ಮಾಡಿ',
  copyPortalSummary: 'ಪೋರ್ಟಲ್ ಸಾರಾಂಶ ಕಾಪಿ ಮಾಡಿ',
  copiedLabel: 'ಕಾಪಿ ಆಗಿದೆ',
  checklistSectionTitle: '10-ಹಂತಗಳ ಕ್ರಮ ಪಟ್ಟಿ',
  deleteCaseButton: 'ನನ್ನ ಕೇಸ್ ಅಳಿಸಿ',
  deleteCaseConfirmText: 'ಈ ಬ್ರೌಸರ್‌ನಲ್ಲಿ ಉಳಿಸಿದ ನಿಮ್ಮ ಕೇಸ್ ವಿವರಗಳು ಮತ್ತು ಟಿಕ್ ಗುರುತುಗಳು ಶಾಶ್ವತವಾಗಿ ಅಳಿಸಲ್ಪಡುತ್ತವೆ.',
  deleteCaseConfirmYes: 'ಹೌದು, ಈಗ ಅಳಿಸಿ',
  deleteCaseCancel: 'ಉಳಿಸಿಕೊಳ್ಳಿ',
  deletedNotice: 'ನಿಮ್ಮ ಸ್ಥಳೀಯ ಕೇಸ್ ದಾಖಲೆಯನ್ನು ಈ ಸಾಧನದಿಂದ ಅಳಿಸಲಾಗಿದೆ.',
  backToScanner: 'ಸ್ಕ್ಯಾನರ್‌ಗೆ ಹಿಂತಿರುಗಿ',
  legalReviewNote: 'ಇದು ಕಾನೂನು ಸಲಹೆ ಅಲ್ಲ. ನಿಮ್ಮ ಬ್ಯಾಂಕ್, ಪೊಲೀಸ್ ಅಥವಾ ವಕೀಲರೊಂದಿಗೆ ಪ್ರಕ್ರಿಯೆ ದೃಢೀಕರಿಸಿ.',
  steps: {
    1: { title: 'ಬ್ಯಾಂಕ್ ವಂಚನೆ ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ', note: 'ನಿಮ್ಮ ಕಾರ್ಡ್ ಹಿಂದೆ ಅಥವಾ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್‌ನಲ್ಲಿರುವ ಅಧಿಕೃತ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಿ ವಂಚನೆ ದೂರು ದಾಖಲಿಸಿ.' },
    2: { title: '1930 ಗೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ', note: 'ಹಣ ತಡೆಹಿಡಿಯಲು ತಕ್ಷಣ ವ್ಯವಹಾರ ವಿವರಗಳನ್ನು ವರದಿ ಮಾಡಿ.' },
    3: { title: 'NCRP ಸ್ವೀಕೃತಿ ಸಂಖ್ಯೆಯನ್ನು ಉಳಿಸಿ', note: '1930 ಅಥವಾ cybercrime.gov.in ನೀಡಿದ ಸ್ವೀಕೃತಿ ಸಂಖ್ಯೆಯನ್ನು ಮೇಲಿನ ಫಾರ್ಮ್‌ನಲ್ಲಿ ಬರೆದಿಡಿ.' },
    4: { title: 'ಪಾವತಿ ಆ್ಯಪ್‌ನಲ್ಲಿ ವಿವಾದ (Dispute) ದಾಖಲಿಸಿ', note: 'ನಿಮ್ಮ UPI/ಪಾವತಿ ಆ್ಯಪ್‌ನಲ್ಲಿ UTR ಸಂಖ್ಯೆಯೊಂದಿಗೆ ವಂಚನೆ ವಿವಾದ ದಾಖಲಿಸಿ.' },
    5: { title: 'ಮೊದಲು ಸಾಕ್ಷ್ಯ ಉಳಿಸಿ, ನಂತರ ಫೋನ್ ಸುರಕ್ಷಿತಗೊಳಿಸಿ', note: 'ಏನನ್ನೂ ಅಳಿಸುವ ಮುನ್ನ ಚಾಟ್, ಕರೆ, SMS ಮತ್ತು ರಸೀದಿ ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಉಳಿಸಿ; ನಂತರ ಅಪರಿಚಿತ ಆ್ಯಪ್ ತೆಗೆದು ಪಿನ್ ಬದಲಿಸಿ.' },
    6: { title: 'ಪೊಲೀಸ್ ದೂರು ಅಥವಾ FIR', note: 'ಸ್ಕ್ರೀನ್‌ಶಾಟ್, ಬ್ಯಾಂಕ್ ಸ್ಟೇಟ್‌ಮೆಂಟ್ ಮತ್ತು NCRP ಸಂಖ್ಯೆಯೊಂದಿಗೆ ಸ್ಥಳೀಯ ಪೊಲೀಸ್ ಅಥವಾ ಸೈಬರ್ ಠಾಣೆಗೆ ಭೇಟಿ ನೀಡಿ.' },
    7: { title: 'ಹಣ ತಡೆಹಿಡಿದಿದ್ದರೆ, Money Restoration Module ವಿನಂತಿ', note: 'ಹಣ ತಡೆಹಿಡಿದಿದ್ದರೆ Money Restoration Module ವಿನಂತಿಯ ಬಗ್ಗೆ ತನಿಖಾಧಿಕಾರಿಯನ್ನು ಕೇಳಿ.' },
    8: { title: 'ನ್ಯಾಯಾಲಯದ ಆದೇಶ ಅಗತ್ಯವಿದ್ದರೆ, ಅಧಿಕಾರಿ ಅಥವಾ ವಕೀಲರನ್ನು ಕೇಳಿ', note: 'ತಡೆಹಿಡಿದ ಹಣ ಬಿಡುಗಡೆಗೆ ನ್ಯಾಯಾಲಯದ ಆದೇಶ ಬೇಕೇ ಎಂದು ತನಿಖಾಧಿಕಾರಿ ಅಥವಾ ವಕೀಲರನ್ನು ಕೇಳಿ.' },
    9: { title: 'ಆದೇಶದ 48 ಗಂಟೆಗಳಲ್ಲಿ ಬ್ಯಾಂಕ್ ಬಿಡುಗಡೆ ಮಾಡಬೇಕು, ಆದ್ದರಿಂದ ಪ್ರತಿಯನ್ನು ಇಟ್ಟುಕೊಳ್ಳಿ', note: 'ಆದೇಶದ ಸ್ಪಷ್ಟ ಪ್ರತಿಯನ್ನು ಸುರಕ್ಷಿತವಾಗಿಟ್ಟು ಬ್ಯಾಂಕ್ ಶಾಖೆಗೆ ನೀಡಿ.' },
    10: { title: 'ಮುಂದಿನ ಹಂತ: ಬ್ಯಾಂಕ್ ದೂರು ಅಧಿಕಾರಿ, ನಂತರ RBI ಒಂಬುಡ್ಸ್‌ಮನ್', note: 'ಬ್ಯಾಂಕ್ ಸ್ಪಂದಿಸದಿದ್ದರೆ ಬ್ಯಾಂಕ್ ನೋಡಲ್ ಅಧಿಕಾರಿ, ನಂತರ RBI ಒಂಬುಡ್ಸ್‌ಮನ್‌ಗೆ ದೂರು ನೀಡಿ.' },
  },
};

const HI_PACK: RecoveryLocalePack = {
  ...EN_PACK,
  entryLabel: 'मेरे पैसे पहले ही कट गए हैं',
  pageBadge: 'रिकवरी प्लेबुक · ऑफ़लाइन लोकल केस फ़ाइल',
  pageTitle: 'मेरे पैसे पहले ही कट गए हैं — चरण-दर-चरण रिकवरी गाइड',
  topBanner:
    'Veridex पैसे वापस नहीं दिला सकता। जल्दी कार्रवाई करने से पैसे रोके जाने की संभावना बढ़ती है। पैसे वापस मिलने की गारंटी नहीं है।',
  notLegalAdvice: 'कानूनी सलाह नहीं है',
  offlineLocalBadge: 'केवल इस डिवाइस पर सहेजा गया · कोई नेटवर्क अपलोड नहीं',
  elapsedLabel: 'नुकसान के बाद बीता समय',
  elapsedPrompt: 'बीता समय देखने के लिए नीचे तारीख और समय दर्ज करें',
  elapsedFuture: 'दर्ज समय भविष्य का है — तारीख जांचें',
  progressLabel: 'पूर्ण',
  todoLabel: 'करना बाकी',
  doneLabel: 'हो गया',
  sourceLabelPrefix: 'स्रोत',
  verifiedLabelPrefix: 'अंतिम सत्यापन',
  call1930Label: '1930 पर कॉल करें',
  caseFormTitle: 'वैकल्पिक केस विवरण (केवल आपके डिवाइस पर)',
  caseFormSubtitle: 'जितना पता हो उतना ही भरें। सारा डेटा केवल आपके ब्राउज़र में रहता है।',
  scriptsSectionTitle: 'कॉपी करने के लिए तैयार स्क्रिप्ट',
  scriptsSectionSubtitle: 'आपके फ़ॉर्म से तैयार। खाली जगहों पर [fill in] दिखेगा।',
  copyCallScript: '30-सेकंड कॉल स्क्रिप्ट कॉपी करें',
  copyBankEmail: 'बैंक ईमेल कॉपी करें',
  copyPortalSummary: 'पोर्टल सारांश कॉपी करें',
  copiedLabel: 'कॉपी हो गया',
  checklistSectionTitle: '10-चरणीय रिकवरी चेकलिस्ट',
  deleteCaseButton: 'मेरा केस हटाएँ',
  deleteCaseConfirmText: 'यह इस ब्राउज़र से आपके केस विवरण और चेकलिस्ट को स्थायी रूप से हटा देगा।',
  deleteCaseConfirmYes: 'हाँ, अभी हटाएँ',
  deleteCaseCancel: 'केस रखें',
  deletedNotice: 'आपका लोकल केस रिकॉर्ड इस डिवाइस से हटा दिया गया है।',
  backToScanner: 'स्कैनर पर वापस जाएँ',
  legalReviewNote: 'यह कानूनी सलाह नहीं है। अपने बैंक, पुलिस या अधिवक्ता से प्रक्रिया की पुष्टि करें।',
  steps: {
    1: { title: 'बैंक की धोखाधड़ी हेल्पलाइन पर कॉल करें', note: 'अपने कार्ड के पीछे या बैंक ऐप में दिए आधिकारिक नंबर पर कॉल करके खाता/कार्ड सुरक्षित करें और विवाद दर्ज कराएँ।' },
    2: { title: '1930 पर कॉल करें या cybercrime.gov.in पर शिकायत दर्ज करें', note: 'राशि होल्ड कराने के लिए तुरंत लेन-देन का विवरण दर्ज कराएँ।' },
    3: { title: 'NCRP पावती (Acknowledgement) नंबर संभाल कर रखें', note: '1930 या cybercrime.gov.in से मिला नंबर ऊपर फ़ॉर्म में लिख लें।' },
    4: { title: 'भुगतान ऐप में विवाद (Dispute) दर्ज करें', note: 'अपने UPI या पेमेंट ऐप में UTR नंबर के साथ फ्रॉड विवाद दर्ज करें।' },
    5: { title: 'पहले सबूत सहेजें, फिर फ़ोन सुरक्षित करें', note: 'कुछ भी डिलीट करने से पहले चैट, कॉल लॉग, SMS और रसीद के स्क्रीनशॉट रखें; फिर संदिग्ध ऐप हटाएँ और पिन/पासवर्ड बदलें।' },
    6: { title: 'पुलिस शिकायत या FIR', note: 'स्क्रीनशॉट, बैंक स्टेटमेंट और NCRP नंबर के साथ स्थानीय पुलिस या साइबर सेल में जाएँ।' },
    7: { title: 'यदि राशि होल्ड है, तो Money Restoration Module अनुरोध', note: 'राशि होल्ड होने पर जाँच अधिकारी से Money Restoration Module अनुरोध के बारे में पूछें।' },
    8: { title: 'यदि न्यायालय का आदेश चाहिए, तो अधिकारी या अधिवक्ता से पूछें', note: 'होल्ड राशि जारी कराने के लिए कोर्ट ऑर्डर जरूरी है या नहीं, यह अधिकारी या वकील से पूछें।' },
    9: { title: 'आदेश के 48 घंटे के भीतर बैंक को राशि जारी करनी होती है, इसलिए इसकी प्रति रखें', note: 'आदेश की स्पष्ट प्रति अपने पास रखें और बैंक शाखा/नोडल डेस्क को सौंपें।' },
    10: { title: 'एस्केलेट करें: बैंक शिकायत अधिकारी, फिर RBI लोकपाल', note: 'समाधान न मिलने पर बैंक के प्रिंसिपल नोडल/शिकायत अधिकारी और फिर RBI ओम्बड्समैन पोर्टल पर शिकायत करें।' },
  },
};

const TA_PACK: RecoveryLocalePack = {
  ...EN_PACK,
  entryLabel: 'நான் ஏற்கனவே பணத்தை இழந்துவிட்டேன்',
  pageBadge: 'மீட்பு வழிகாட்டி · ஆஃப்லைன் உள்ளூர் கோப்பு',
  pageTitle: 'நான் ஏற்கனவே பணத்தை இழந்துவிட்டேன் — படிப்படியான வழிகாட்டி',
  topBanner:
    'Veridex பணத்தை மீட்டுத் தர முடியாது. விரைவாகச் செயல்படுவது பணம் நிறுத்தி வைக்கப்படும் வாய்ப்பை மேம்படுத்தும். மீட்புக்கு உத்தரவாதம் இல்லை.',
  notLegalAdvice: 'சட்ட ஆலோசனை அல்ல',
  offlineLocalBadge: 'இந்த சாதனத்தில் மட்டுமே சேமிக்கப்பட்டது · இணைய பதிவேற்றம் இல்லை',
  elapsedLabel: 'இழப்புக்குப் பிறகு கடந்த நேரம்',
  elapsedPrompt: 'கடந்த நேரத்தைக் காண கீழே தேதி மற்றும் நேரத்தை உள்ளிடவும்',
  elapsedFuture: 'நேரம் எதிர்காலத்தில் உள்ளது — தேதியைச் சரிபார்க்கவும்',
  progressLabel: 'முடிந்தது',
  todoLabel: 'செய்ய வேண்டியது',
  doneLabel: 'முடிந்தது',
  sourceLabelPrefix: 'ஆதாரம்',
  verifiedLabelPrefix: 'கடைசி சரிபார்ப்பு',
  call1930Label: '1930 அழைக்கவும்',
  caseFormTitle: 'விருப்ப வழக்குப் படிவம் (உங்கள் சாதனத்தில் மட்டும்)',
  caseFormSubtitle: 'உங்களுக்குத் தெரிந்தவற்றை மட்டும் நிரப்பவும். எதுவும் சர்வரில் சேமிக்கப்படாது.',
  scriptsSectionTitle: 'நகலெடுக்கத் தயார் உரைகள்',
  scriptsSectionSubtitle: 'உங்கள் படிவத்திலிருந்து உருவாக்கப்பட்டது. காலியான இடங்களில் [fill in] காட்டும்.',
  copyCallScript: '30-வினாடி அழைப்பு உரையை நகலெடு',
  copyBankEmail: 'வங்கி மின்னஞ்சலை நகலெடு',
  copyPortalSummary: 'போர்டல் சுருக்கத்தை நகலெடு',
  copiedLabel: 'நகலெடுக்கப்பட்டது',
  checklistSectionTitle: '10-படி மீட்பு சரிபார்ப்பு பட்டியல்',
  deleteCaseButton: 'என் வழக்கை அழி',
  deleteCaseConfirmText: 'இது உங்கள் உலாவியில் சேமிக்கப்பட்ட வழக்கு விவரங்களையும் தேர்வுகளையும் நிரந்தரமாக அழிக்கும்.',
  deleteCaseConfirmYes: 'ஆம், இப்போது அழி',
  deleteCaseCancel: 'வைத்திரு',
  deletedNotice: 'உங்கள் உள்ளூர் வழக்குப் பதிவு இந்த சாதனத்திலிருந்து அழிக்கப்பட்டது.',
  backToScanner: 'ஸ்கேனருக்குத் திரும்பு',
  legalReviewNote: 'இது சட்ட ஆலோசனை அல்ல. வங்கி, காவல்துறை அல்லது வழக்கறிஞரிடம் உறுதிசெய்யவும்.',
  steps: {
    1: { title: 'வங்கி மோசடி உதவி எண்ணை அழைக்கவும்', note: 'உங்கள் அட்டையின் பின்புறம் அல்லது வங்கி செயலியில் உள்ள அதிகாரப்பூர்வ எண்ணை அழைத்து புகார் பதிவு செய்யவும்.' },
    2: { title: '1930 அழைக்கவும் அல்லது cybercrime.gov.in-இல் புகார் செய்யவும்', note: 'பணத்தை நிறுத்தி வைக்க உடனடியாக பரிவர்த்தனை விவரங்களைப் பதிவு செய்யவும்.' },
    3: { title: 'NCRP ஒப்புகை எண்ணை சேமிக்கவும்', note: '1930 அல்லது cybercrime.gov.in வழங்கிய ஒப்புகை எண்ணை மேலே பதிவு செய்யவும்.' },
    4: { title: 'கட்டண செயலியில் புகார் (Dispute) செய்யவும்', note: 'UPI/கட்டண செயலியில் UTR எண்ணுடன் மோசடி புகாரை உயர்த்தவும்.' },
    5: { title: 'முதலில் ஆதாரங்களைச் சேமித்து, பின்னர் போனை பாதுகாக்கவும்', note: 'எதையும் அழிக்கும் முன் ஸ்கிரீன்ஷாட்களைச் சேமித்து, பின்னர் சந்தேக செயலிகளை நீக்கி PIN மாற்றவும்.' },
    6: { title: 'காவல் புகார் அல்லது FIR', note: 'ஆதாரங்கள், வங்கி அறிக்கை மற்றும் NCRP எண்ணுடன் காவல் நிலையம் அல்லது சைபர் பிரிவை அணுகவும்.' },
    7: { title: 'பணம் நிறுத்தி வைக்கப்பட்டிருந்தால், Money Restoration Module கோரிக்கை', note: 'நிறுத்தி வைக்கப்பட்ட பணத்திற்கு Money Restoration Module கோரிக்கை குறித்து அதிகாரியிடம் கேளுங்கள்.' },
    8: { title: 'நீதிமன்ற உத்தரவு தேவைப்பட்டால், அதிகாரி அல்லது வழக்கறிஞரிடம் கேளுங்கள்', note: 'நீதிமன்ற விடுவிப்பு உத்தரவு தேவையா என விசாரணை அதிகாரி அல்லது வழக்கறிஞரிடம் கேளுங்கள்.' },
    9: { title: 'உத்தரவுக்குப் பிறகு 48 மணி நேரத்தில் வங்கி விடுவிக்க வேண்டும், எனவே நகலை வைத்திருங்கள்', note: 'உத்தரவின் நகலைப் பாதுகாப்பாக வைத்து வங்கியில் சமர்ப்பிக்கவும்.' },
    10: { title: 'மேல்முறையீடு: வங்கி குறைதீர்ப்பு அதிகாரி, பின்னர் RBI ஒம்பட்ஸ்மேன்', note: 'தீர்வு கிடைக்காவிட்டால் வங்கி குறைதீர்ப்பு அதிகாரி, பின்னர் RBI ஒம்பட்ஸ்மேன் போர்டலில் புகார் செய்யவும்.' },
  },
};

const TE_PACK: RecoveryLocalePack = {
  ...EN_PACK,
  entryLabel: 'నేను ఇప్పటికే డబ్బు కోల్పోయాను',
  pageBadge: 'రికవరీ ప్లేబుక్ · ఆఫ్‌లైన్ లోకల్ కేస్ ఫైల్',
  pageTitle: 'నేను ఇప్పటికే డబ్బు కోల్పోయాను — దశలవారీ రికవరీ గైడ్',
  topBanner:
    'Veridex డబ్బును తిరిగి రాబట్టలేదు. వేగంగా స్పందిస్తే నిధులు నిలిపివేయబడే అవకాశం పెరుగుతుంది. డబ్బు తిరిగి వస్తుందని హామీ లేదు.',
  notLegalAdvice: 'న్యాయ సలహా కాదు',
  offlineLocalBadge: 'ఈ పరికరంలో మాత్రమే సేవ్ చేయబడింది · నెట్‌వర్క్ అప్‌లోడ్ లేదు',
  elapsedLabel: 'నష్టం జరిగినప్పటి నుండి గడిచిన సమయం',
  elapsedPrompt: 'గడిచిన సమయం చూడటానికి క్రింద తేదీ మరియు సమయం నమోదు చేయండి',
  elapsedFuture: 'సమయం భవిష్యత్తులో ఉంది — తేదీని తనిఖీ చేయండి',
  progressLabel: 'పూర్తయింది',
  todoLabel: 'చేయాల్సింది',
  doneLabel: 'పూర్తయింది',
  sourceLabelPrefix: 'మూలం',
  verifiedLabelPrefix: 'చివరి ధృవీకరణ',
  call1930Label: '1930 కు కాల్ చేయండి',
  caseFormTitle: 'ఐచ్ఛిక కేస్ వివరాలు (మీ పరికరంలో మాత్రమే)',
  caseFormSubtitle: 'మీకు తెలిసిన వివరాలు మాత్రమే నమోదు చేయండి. ఏదీ సర్వర్‌కు పంపబడదు.',
  scriptsSectionTitle: 'కాపీ చేయడానికి సిద్ధంగా ఉన్న స్క్రిప్ట్‌లు',
  scriptsSectionSubtitle: 'మీ ఫారమ్ నుండి రూపొందించబడింది. ఖాళీ స్థలాలలో [fill in] కనిపిస్తుంది.',
  copyCallScript: '30-సెకన్ల కాల్ స్క్రిప్ట్ కాపీ చేయండి',
  copyBankEmail: 'బ్యాంక్ ఇమెయిల్ కాపీ చేయండి',
  copyPortalSummary: 'పోర్టల్ సారాంశం కాపీ చేయండి',
  copiedLabel: 'కాపీ అయింది',
  checklistSectionTitle: '10-దశల రికవరీ చెక్‌లిస్ట్',
  deleteCaseButton: 'నా కేసును తొలగించు',
  deleteCaseConfirmText: 'ఇది ఈ బ్రౌజర్ నుండి మీ కేస్ వివరాలు మరియు చెక్‌మార్క్‌లను శాశ్వతంగా తొలగిస్తుంది.',
  deleteCaseConfirmYes: 'అవును, ఇప్పుడే తొలగించు',
  deleteCaseCancel: 'ఉంచు',
  deletedNotice: 'మీ స్థానిక కేస్ రికార్డ్ ఈ పరికరం నుండి తొలగించబడింది.',
  backToScanner: 'స్కానర్‌కు తిరిగి వెళ్ళండి',
  legalReviewNote: 'ఇది న్యాయ సలహా కాదు. మీ బ్యాంక్, పోలీసు లేదా న్యాయవాదితో నిర్ధారించండి.',
  steps: {
    1: { title: 'బ్యాంక్ ఫ్రాడ్ హెల్ప్‌లైన్‌కు కాల్ చేయండి', note: 'మీ కార్డ్ వెనుక లేదా బ్యాంక్ యాప్‌లో ఉన్న అధికారిక నంబర్‌కు కాల్ చేసి వివాదం నమోదు చేయండి.' },
    2: { title: '1930 కు కాల్ చేయండి లేదా cybercrime.gov.in లో ఫిర్యాదు చేయండి', note: 'నిధులు హోల్డ్ అయ్యేందుకు వెంటనే లావాదేవీ వివరాలు నివేదించండి.' },
    3: { title: 'NCRP అక్నాలెడ్జ్‌మెంట్ నంబర్‌ను సేవ్ చేయండి', note: '1930 లేదా cybercrime.gov.in ఇచ్చిన నంబర్‌ను పై ఫారమ్‌లో సేవ్ చేయండి.' },
    4: { title: 'చెల్లింపు యాప్‌లో డిస్ప్యూట్ నమోదు చేయండి', note: 'మీ UPI/పేమెంట్ యాప్‌లో UTR నంబర్‌తో ఫ్రాడ్ డిస్ప్యూట్ వేయండి.' },
    5: { title: 'ముందుగా సాక్ష్యం సేవ్ చేసి, తర్వాత ఫోన్‌ను సురక్షితం చేయండి', note: 'ఏదీ తొలగించే ముందు స్క్రీన్‌షాట్లు సేవ్ చేసి, తర్వాత అనుమానాస్పద యాప్‌లు తొలగించి PIN మార్చండి.' },
    6: { title: 'పోలీస్ ఫిర్యాదు లేదా FIR', note: 'సాక్ష్యాలు, బ్యాంక్ స్టేట్‌మెంట్ మరియు NCRP నంబర్‌తో పోలీస్ లేదా సైబర్ సెల్‌ను సంప్రదించండి.' },
    7: { title: 'నిధులు హోల్డ్‌లో ఉంటే, Money Restoration Module అభ్యర్థన', note: 'నిధులు హోల్డ్‌లో ఉంటే Money Restoration Module అభ్యర్థన గురించి దర్యాప్తు అధికారిని అడగండి.' },
    8: { title: 'కోర్టు ఆదేశం అవసరమైతే, అధికారిని లేదా న్యాయవాదిని అడగండి', note: 'కోర్టు రిలీజ్ ఆదేశం అవసరమా అని అధికారి లేదా న్యాయవాదిని అడగండి.' },
    9: { title: 'ఆదేశం తర్వాత 48 గంటల్లో బ్యాంక్ విడుదల చేయాలి, కాబట్టి కాపీ ఉంచుకోండి', note: 'ఆదేశం యొక్క స్పష్టమైన కాపీని భద్రపరచి బ్యాంక్‌కు అందజేయండి.' },
    10: { title: 'ఎస్కలేట్ చేయండి: బ్యాంక్ గ్రీవెన్స్ అధికారి, ఆపై RBI అంబుడ్స్‌మన్', note: 'పరిష్కారం కాకపోతే బ్యాంక్ గ్రీవెన్స్ అధికారి, తర్వాత RBI అంబుడ్స్‌మన్ పోర్టల్‌లో ఫిర్యాదు చేయండి.' },
  },
};

const MR_PACK: RecoveryLocalePack = {
  ...EN_PACK,
  entryLabel: 'माझे पैसे आधीच गेले आहेत',
  pageBadge: 'रिकव्हरी प्लेबुक · ऑफलाइन लोकल केस फाइल',
  pageTitle: 'माझे पैसे आधीच गेले आहेत — टप्प्याटप्प्याने मार्गदर्शक',
  topBanner:
    'Veridex पैसे परत मिळवून देऊ शकत नाही. लवकर कृती केल्यास रक्कम थांबवली जाण्याची शक्यता वाढते. पैसे परत मिळण्याची हमी नाही.',
  notLegalAdvice: 'कायदेशीर सल्ला नाही',
  offlineLocalBadge: 'फक्त या डिव्हाइसवर जतन · कोणताही नेटवर्क अपलोड नाही',
  elapsedLabel: 'नुकसानानंतर गेलेला वेळ',
  elapsedPrompt: 'गेलेला वेळ पाहण्यासाठी खाली तारीख व वेळ टाका',
  elapsedFuture: 'वेळ भविष्यातील आहे — तारीख तपासा',
  progressLabel: 'पूर्ण',
  todoLabel: 'बाकी',
  doneLabel: 'पूर्ण',
  sourceLabelPrefix: 'स्रोत',
  verifiedLabelPrefix: 'शेवटची पडताळणी',
  call1930Label: '1930 वर कॉल करा',
  caseFormTitle: 'पर्यायी केस तपशील (फक्त तुमच्या डिव्हाइसवर)',
  caseFormSubtitle: 'जितकी माहिती आहे तितकीच भरा. सर्व डेटा फक्त ब्राउझरमध्ये राहतो.',
  scriptsSectionTitle: 'कॉपी करण्यासाठी तयार स्क्रिप्ट्स',
  scriptsSectionSubtitle: 'तुमच्या फॉर्मवरून तयार. रिकाम्या जागी [fill in] दिसेल.',
  copyCallScript: '30-सेकंद कॉल स्क्रिप्ट कॉपी करा',
  copyBankEmail: 'बँक ईमेल कॉपी करा',
  copyPortalSummary: 'पोर्टल सारांश कॉपी करा',
  copiedLabel: 'कॉपी झाले',
  checklistSectionTitle: '10-टप्प्यांची रिकव्हरी यादी',
  deleteCaseButton: 'माझा केस हटवा',
  deleteCaseConfirmText: 'यामुळे तुमच्या ब्राउझरमधील सेव्ह केलेला केस आणि चेकलिस्ट कायमचा हटवला जाईल.',
  deleteCaseConfirmYes: 'होय, आत्ता हटवा',
  deleteCaseCancel: 'जतन ठेवा',
  deletedNotice: 'तुमची स्थानिक केस नोंद या डिव्हाइसवरून हटवली आहे.',
  backToScanner: 'स्कॅनरवर परत जा',
  legalReviewNote: 'हा कायदेशीर सल्ला नाही. बँक, पोलीस किंवा वकिलांकडून प्रक्रिया तपासा.',
  steps: {
    1: { title: 'बँकेच्या फसवणूक हेल्पलाइनवर कॉल करा', note: 'कार्डच्या मागील किंवा बँक अ‍ॅपमधील अधिकृत क्रमांकावर कॉल करून तक्रार नोंदवा.' },
    2: { title: '1930 वर कॉल करा किंवा cybercrime.gov.in वर तक्रार नोंदवा', note: 'पैसे थांबवण्यासाठी तात्काळ व्यवहाराचा तपशील नोंदवा.' },
    3: { title: 'NCRP पोचपावती (Acknowledgement) क्रमांक जतन करा', note: '1930 किंवा cybercrime.gov.in कडून मिळालेला क्रमांक वरील फॉर्ममध्ये लिहा.' },
    4: { title: 'पेमेंट अ‍ॅपमध्ये तक्रार (Dispute) नोंदवा', note: 'UPI/पेमेंट अ‍ॅपमध्ये UTR क्रमांकासह फसवणूक विवाद नोंदवा.' },
    5: { title: 'आधी पुरावे जतन करा, नंतर फोन सुरक्षित करा', note: 'काहीही डिलीट करण्यापूर्वी स्क्रीनशॉट जतन करा; नंतर संशयास्पद अ‍ॅप्स काढा आणि पिन बदला.' },
    6: { title: 'पोलीस तक्रार किंवा FIR', note: 'पुरावे, बँक स्टेटमेंट आणि NCRP क्रमांकासह पोलीस किंवा सायबर सेलमध्ये जा.' },
    7: { title: 'पैसे होल्ड असल्यास, Money Restoration Module विनंती', note: 'रक्कम होल्ड असल्यास तपास अधिकाऱ्यांना Money Restoration Module विनंतीबद्दल विचारा.' },
    8: { title: 'न्यायालयाचा आदेश लागल्यास, अधिकारी किंवा वकिलांना विचारा', note: 'होल्ड रक्कम मिळण्यासाठी न्यायालयीन आदेश आवश्यक आहे का ते विचारा.' },
    9: { title: 'आदेशानंतर 48 तासांत बँकेने रक्कम द्यावी, त्यामुळे प्रत जपून ठेवा', note: 'आदेशाची स्पष्ट प्रत जतन करून बँकेकडे द्या.' },
    10: { title: 'पुढील टप्पा: बँक तक्रार अधिकारी, नंतर RBI लोकपाल', note: 'तोडगा न निघाल्यास बँक तक्रार अधिकारी व नंतर RBI ओम्बड्समन पोर्टलवर तक्रार करा.' },
  },
};

const BN_PACK: RecoveryLocalePack = {
  ...EN_PACK,
  entryLabel: 'আমার টাকা ইতিমধ্যেই চলে গেছে',
  pageBadge: 'রিকভারি প্লেবুক · অফলাইন লোকাল কেস ফাইল',
  pageTitle: 'আমার টাকা ইতিমধ্যেই চলে গেছে — ধাপে ধাপে নির্দেশিকা',
  topBanner:
    'Veridex টাকা উদ্ধার করতে পারে না। দ্রুত পদক্ষেপ নিলে টাকা আটকে রাখার সম্ভাবনা বাড়ে। টাকা ফেরত পাওয়ার কোনো গ্যারান্টি নেই।',
  notLegalAdvice: 'আইনি পরামর্শ নয়',
  offlineLocalBadge: 'শুধুমাত্র এই ডিভাইসে সংরক্ষিত · কোনো নেটওয়ার্ক আপলোড নেই',
  elapsedLabel: 'টাকা হারানোর পর অতিবাহিত সময়',
  elapsedPrompt: 'অতিবাহিত সময় দেখতে নিচে তারিখ ও সময় লিখুন',
  elapsedFuture: 'সময়টি ভবিষ্যতের — তারিখ যাচাই করুন',
  progressLabel: 'সম্পন্ন',
  todoLabel: 'বাকি আছে',
  doneLabel: 'সম্পন্ন',
  sourceLabelPrefix: 'উৎস',
  verifiedLabelPrefix: 'সর্বশেষ যাচাই',
  call1930Label: '1930-এ কল করুন',
  caseFormTitle: 'ঐচ্ছিক কেস ফর্ম (শুধুমাত্র আপনার ডিভাইসে)',
  caseFormSubtitle: 'যতটুকু জানেন ততটুকুই লিখুন। সব তথ্য কেবল আপনার ব্রাউজারে থাকে।',
  scriptsSectionTitle: 'কপি করার জন্য প্রস্তুত স্ক্রিপ্ট',
  scriptsSectionSubtitle: 'আপনার ফর্ম থেকে তৈরি। ফাঁকা ঘরে [fill in] দেখাবে।',
  copyCallScript: '30-সেকেন্ডের কল স্ক্রিপ্ট কপি করুন',
  copyBankEmail: 'ব্যাংক ইমেইল কপি করুন',
  copyPortalSummary: 'পোর্টাল সারাংশ কপি করুন',
  copiedLabel: 'কপি হয়েছে',
  checklistSectionTitle: '10-ধাপের রিকভারি চেকলিস্ট',
  deleteCaseButton: 'আমার কেস মুছুন',
  deleteCaseConfirmText: 'এটি আপনার ব্রাউজারে সংরক্ষিত কেস তথ্য ও টিক চিহ্ন স্থায়ীভাবে মুছে ফেলবে।',
  deleteCaseConfirmYes: 'হ্যাঁ, এখনই মুছুন',
  deleteCaseCancel: 'রেখে দিন',
  deletedNotice: 'আপনার লোকাল কেস রেকর্ড এই ডিভাইস থেকে মুছে ফেলা হয়েছে।',
  backToScanner: 'স্ক্যানারে ফিরে যান',
  legalReviewNote: 'এটি আইনি পরামর্শ নয়। আপনার ব্যাংক, পুলিশ বা আইনজীবীর সাথে প্রক্রিয়া যাচাই করুন।',
  steps: {
    1: { title: 'ব্যাংকের ফ্রড হেল্পলাইনে কল করুন', note: 'কার্ডের পেছনে বা ব্যাংক অ্যাপে থাকা সরকারি নম্বরে কল করে ফ্রড ডিসপিউট নথিভুক্ত করুন।' },
    2: { title: '1930-এ কল করুন অথবা cybercrime.gov.in-এ অভিযোগ করুন', note: 'টাকা আটকে রাখতে দ্রুত লেনদেনের বিবরণ জানান।' },
    3: { title: 'NCRP স্বীকৃতি (Acknowledgement) নম্বর সংরক্ষণ করুন', note: '1930 বা cybercrime.gov.in থেকে পাওয়া নম্বরটি উপরের ফর্মে লিখে রাখুন।' },
    4: { title: 'পেমেন্ট অ্যাপে ডিসপিউট করুন', note: 'আপনার UPI/পেমেন্ট অ্যাপে UTR নম্বর দিয়ে ফ্রড ডিসপিউট তুলুন।' },
    5: { title: 'আগে প্রমাণ সংরক্ষণ করুন, তারপর ফোন নিরাপদ করুন', note: 'কিছু মোছার আগে চ্যাট, কল, SMS ও রসিদের স্ক্রিনশট রাখুন; তারপর সন্দেহজনক অ্যাপ মুছে পিন বদলান।' },
    6: { title: 'পুলিশ অভিযোগ বা FIR', note: 'স্ক্রিনশট, ব্যাংক স্টেটমেন্ট ও NCRP নম্বর নিয়ে স্থানীয় পুলিশ বা সাইবার সেলে যান।' },
    7: { title: 'টাকা হোল্ড থাকলে, Money Restoration Module অনুরোধ', note: 'টাকা হোল্ড হয়ে থাকলে তদন্তকারী কর্মকর্তার কাছে Money Restoration Module অনুরোধ সম্পর্কে জানুন।' },
    8: { title: 'আদালতের আদেশ প্রয়োজন হলে, কর্মকর্তা বা আইনজীবীকে জিজ্ঞাসা করুন', note: 'হোল্ড থাকা টাকা তুলতে কোর্ট অর্ডার লাগবে কিনা কর্মকর্তা বা আইনজীবীর সাথে কথা বলুন।' },
    9: { title: 'আদেশের 48 ঘণ্টার মধ্যে ব্যাংককে টাকা ছাড়তে হয়, তাই এর একটি কপি রাখুন', note: 'আদেশের স্পষ্ট কপি সংরক্ষণ করুন এবং ব্যাংকের শাখায় জমা দিন।' },
    10: { title: 'পরবর্তী ধাপ: ব্যাংক অভিযোগ কর্মকর্তা, তারপর RBI ওম্বাডসম্যান', note: 'সমাধান না হলে ব্যাংকের গ্রিভান্স অফিসার ও পরে RBI ওম্বাডসম্যান পোর্টালে অভিযোগ করুন।' },
  },
};

export const RECOVERY_LOCALE_PACKS: Record<SupportedLanguage, RecoveryLocalePack> = {
  en: EN_PACK,
  kn: KN_PACK,
  hi: HI_PACK,
  ta: TA_PACK,
  te: TE_PACK,
  mr: MR_PACK,
  bn: BN_PACK,
};

export function getRecoveryLocalePack(language: SupportedLanguage): RecoveryLocalePack {
  return RECOVERY_LOCALE_PACKS[language] || EN_PACK;
}
