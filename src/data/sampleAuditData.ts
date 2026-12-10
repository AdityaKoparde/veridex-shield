import { analyzeThreatDeterministic, type DeterministicAnalysisResult } from '../utils/scamEngine';
import {
  buildSubsystemConfidenceMatrix,
  formatIstTimestamp,
  type SubsystemConfidenceItem,
} from '../utils/forensics';

export interface SampleAuditDossierData {
  reportId: string;
  ledgerId: string;
  timestampIso: string;
  istTimestamp: string;
  sha256: string;
  channelLabel: string;
  fileName: string;
  sampleInputText: string;
  plainLanguageSummary: string;
  analysis: DeterministicAnalysisResult;
  subsystems: SubsystemConfidenceItem[];
  actionSteps: Array<{ title: string; detail: string }>;
}

const SAMPLE_KYC_PAYLOAD =
  'URGENT: Dear SBI YONO User, your PAN KYC expires tonight at 11:59 PM. Account will be frozen. Update now at http://sbi-kyc-verify-now.xyz/update and install SBI_KYC_Support.apk to restore netbanking.';

export function getSampleAuditCase(): SampleAuditDossierData {
  const analysis = analyzeThreatDeterministic(SAMPLE_KYC_PAYLOAD, 'Media / APK', {
    fileName: 'SBI_KYC_Support.apk',
  });

  const timestampIso = '2026-04-12T08:42:18.000Z';
  const istTimestamp = formatIstTimestamp(timestampIso);
  const sha256 = '9f84c2e17b09d4a6532c81f0e6b44a9c3d1e720f4b8c1d6a90e23f7b14c8e502';
  const ledgerId = 'VRX-2026-9F84C2';

  const subsystems = buildSubsystemConfidenceMatrix({
    analysis,
    hasMediaAttached: true,
    mediaMime: 'image/png',
    diagnostics: {
      scamRadarCacheHit: false,
      safeBrowsingStatus: 'Spoofed SBI domain pattern + high-risk .xyz TLD flagged',
      virusTotalStatus: 'Unauthorized sideload binary SBI_KYC_Support.apk flagged',
      whoisStatus: 'Recently registered unverified phishing host (< 14 days)',
      hiveAiStatus: 'No synthetic frame manipulation detected in static payload',
      realityDefenderStatus: 'Text + APK attack vector (no voice stream attached)',
    },
    aiStatusNote: 'Urgency coercion, PAN freeze bluff & banking impersonation confirmed',
  });

  return {
    reportId: 'sample_kyc_apk_2026',
    ledgerId,
    timestampIso,
    istTimestamp,
    sha256,
    channelLabel: 'SMS + Phishing URL + Sideloaded .APK',
    fileName: 'SBI_KYC_Support.apk',
    sampleInputText: SAMPLE_KYC_PAYLOAD,
    plainLanguageSummary:
      'Potentially Fraudulent — This is a fake bank KYC scare message pairing a deceptive .xyz domain with a malicious Android installer (.APK) designed to steal OTPs and banking logins. Real banks never send APK files or urgent night deadlines over SMS.',
    analysis,
    subsystems,
    actionSteps: [
      {
        title: 'Do Not Click or Install APK',
        detail: 'Delete the installer immediately. If installed, turn on Airplane Mode and uninstall unknown apps via Settings.',
      },
      {
        title: 'Dial 1930 Within the Golden Hour',
        detail: 'If any OTP, PIN, or money was shared, call India Cyber Helpline 1930 or file on cybercrime.gov.in immediately.',
      },
      {
        title: 'Freeze Bank Channels & UPI AutoPay',
        detail: 'Notify your Bank Principal Nodal Officer under RBI Zero-Liability protection and revoke suspicious UPI mandates.',
      },
    ],
  };
}
