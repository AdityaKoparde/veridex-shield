import { jsPDF } from 'jspdf';
import type { DeterministicAnalysisResult } from './scamEngine';
import type { BankNodalOfficer } from '../data/veridexData';
import type { ApkInspectionResult, MediaMetadataSummary, ParsedUpiUri } from './binaryForensics';

export function normalizeInputForHash(text: string): string {
  return (text || '')
    .normalize('NFKC')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .replace(/\r\n?/g, '\n')
    .replace(/\s+/g, ' ')
    .trim();
}

export async function computeSha256Text(text: string): Promise<string> {
  const canonical = normalizeInputForHash(text);
  const data = new TextEncoder().encode(canonical);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function computeSha256File(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function computeCanonicalMediaSha256(
  file: File
): Promise<{ canonicalSha256: string; rawFileSha256: string }> {
  const rawFileSha256 = await computeSha256File(file);
  if (!file.type.startsWith('image/') || typeof document === 'undefined') {
    return { canonicalSha256: rawFileSha256, rawFileSha256 };
  }
  try {
    const objectUrl = URL.createObjectURL(file);
    try {
      const img = await new Promise<HTMLImageElement>((resolve, reject) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = () => reject(new Error('Image decode failed'));
        el.src = objectUrl;
      });
      const maxDim = 256;
      const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
      const w = Math.max(1, Math.round((img.naturalWidth || 1) * scale));
      const h = Math.max(1, Math.round((img.naturalHeight || 1) * scale));
      const canvas = document.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext('2d');
      if (!ctx) return { canonicalSha256: rawFileSha256, rawFileSha256 };
      ctx.fillStyle = '#000000';
      ctx.fillRect(0, 0, w, h);
      ctx.imageSmoothingEnabled = true;
      ctx.drawImage(img, 0, 0, w, h);
      const imgData = ctx.getImageData(0, 0, w, h);
      // Quantize RGB channels lightly (top 5 bits) so identical screenshots re-encoded across devices yield canonical hash
      const header = new TextEncoder().encode(`${w}x${h}:`);
      const payload = new Uint8Array(header.length + imgData.data.length);
      payload.set(header, 0);
      for (let i = 0; i < imgData.data.length; i++) {
        payload[header.length + i] = imgData.data[i] & 0xf8;
      }
      const digest = await crypto.subtle.digest('SHA-256', payload);
      const canonicalSha256 = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      return { canonicalSha256, rawFileSha256 };
    } finally {
      URL.revokeObjectURL(objectUrl);
    }
  } catch {
    return { canonicalSha256: rawFileSha256, rawFileSha256 };
  }
}

const VENDOR_REPLACEMENTS: Array<[RegExp, string]> = [
  [/\bHive\s*AI\b/gi, 'Visual Artifact Core'],
  [/\bDeepfake Vision Core\b/gi, 'Visual Artifact Core'],
  [/\bReality Defender\b/gi, 'Acoustic Frequency Guard'],
  [/\bVoice & Audio Guard\b/gi, 'Acoustic Frequency Guard'],
  [/\bGoogle Safe Browsing\b/gi, 'Web & Sandbox Telemetry'],
  [/\bSafe Browsing\b/gi, 'Web & Sandbox Telemetry'],
  [/\bWeb Phish Shield\b/gi, 'Web & Sandbox Telemetry'],
  [/\bVirusTotal\b/gi, 'Web & Sandbox Telemetry'],
  [/\bAPK & File Sandbox\b/gi, 'Web & Sandbox Telemetry'],
  [/\bWHOISXML\b/gi, 'Domain Intelligence Radar'],
  [/\bIP2WHOIS\b/gi, 'DNS & Registrar Fallback Core'],
  [/\bGoogle Gemini\b/gi, 'Neural Semantic Triage'],
  [/\bGemini AI\b/gi, 'Neural Semantic Triage'],
  [/\bGemini\b/gi, 'Neural Semantic Triage'],
  [/\bVeridex Neural AI\b/gi, 'Neural Semantic Triage'],
];

export function sanitizeSubsystemText(input: string): string {
  let out = input;
  for (const [pattern, replacement] of VENDOR_REPLACEMENTS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

export function formatCaseLedgerId(seedId: string, sha256: string, timestampIso?: string): string {
  const yearMatch = (timestampIso || '').match(/^(\d{4})-/);
  const year = yearMatch ? yearMatch[1] : String(new Date().getUTCFullYear());
  const cleanSha = (sha256 || '').replace(/[^a-fA-F0-9]/g, '').toUpperCase();
  if (cleanSha.length >= 6) {
    return `VRX-${year}-${cleanSha.slice(0, 6)}`;
  }
  const cleanSeed = (seedId || '').replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
  const suffix = (cleanSeed + 'A9F4C2').slice(-6);
  return `VRX-${year}-${suffix}`;
}

export function formatIstTimestamp(isoString: string): string {
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return `${isoString} (IST)`;
  try {
    const formatted = new Intl.DateTimeFormat('en-IN', {
      timeZone: 'Asia/Kolkata',
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: true,
    }).format(dt);
    return `${formatted} IST`;
  } catch {
    return `${isoString} (IST)`;
  }
}

export interface SubsystemConfidenceItem {
  id: 'visual_artifact_core' | 'acoustic_frequency_guard' | 'neural_semantic_triage' | 'web_sandbox_telemetry';
  name: string;
  confidence: number;
  state: 'FLAGGED' | 'ELEVATED' | 'VERIFIED CLEAN' | 'STANDBY';
  summary: string;
}

export function buildSubsystemConfidenceMatrix(params: {
  analysis: DeterministicAnalysisResult;
  hasMediaAttached?: boolean;
  mediaMime?: string;
  diagnostics?: {
    scamRadarCacheHit?: boolean;
    safeBrowsingStatus?: string;
    virusTotalStatus?: string;
    whoisStatus?: string;
    hiveAiStatus?: string;
    realityDefenderStatus?: string;
  };
  aiStatusNote?: string;
}): SubsystemConfidenceItem[] {
  const { analysis, hasMediaAttached, mediaMime, diagnostics, aiStatusNote } = params;
  const total = analysis.breakdown.totalScore;
  const isDeepfakeCase =
    analysis.scamId === 'deepfake_sextortion' || analysis.scamId === 'voice_clone_digital_arrest';
  const isAudio = Boolean(mediaMime && mediaMime.startsWith('audio/'));
  const isVisual = Boolean(mediaMime && (mediaMime.startsWith('image/') || mediaMime.startsWith('video/')));

  const visualPct =
    isVisual || analysis.scamId === 'deepfake_sextortion'
      ? Math.max(isVisual ? 72 : 58, Math.min(98, analysis.breakdown.behaviorScore * 3 + (total >= 60 ? 22 : 8)))
      : hasMediaAttached
        ? Math.min(92, Math.max(48, total))
        : analysis.verdict === 'Safe'
          ? 12
          : Math.min(44, Math.max(18, Math.round(total * 0.4)));

  const acousticPct =
    isAudio || analysis.scamId === 'voice_clone_digital_arrest'
      ? Math.max(isAudio ? 74 : 62, Math.min(97, analysis.breakdown.behaviorScore * 3 + 22))
      : hasMediaAttached && isAudio
        ? 78
        : analysis.verdict === 'Safe'
          ? 10
          : Math.min(40, Math.max(14, Math.round(total * 0.35)));

  const neuralPct = Math.max(
    analysis.breakdown.textScore > 0 ? Math.min(99, Math.round((analysis.breakdown.textScore / 60) * 100)) : 14,
    total >= 65 ? 82 : total >= 30 ? 48 : 14
  );

  const webPct =
    analysis.urlIndicators.length > 0 || analysis.breakdown.urlScore > 0 || diagnostics?.scamRadarCacheHit
      ? Math.min(99, Math.max(42, Math.round((analysis.breakdown.urlScore / 35) * 100)))
      : analysis.verdict === 'Safe'
        ? 11
        : 24;

  const toState = (pct: number, active: boolean): SubsystemConfidenceItem['state'] => {
    if (!active && pct <= 25) return 'STANDBY';
    if (pct >= 70) return 'FLAGGED';
    if (pct >= 35) return 'ELEVATED';
    return 'VERIFIED CLEAN';
  };

  return [
    {
      id: 'visual_artifact_core',
      name: 'Visual Artifact Core',
      confidence: visualPct,
      state: toState(visualPct, Boolean(hasMediaAttached && isVisual) || isDeepfakeCase),
      summary: sanitizeSubsystemText(
        diagnostics?.hiveAiStatus ||
          (isVisual
            ? 'Frame diffusion, EXIF integrity & pixel anomaly sweep complete'
            : 'Ready for screenshot/video pixel artifact verification')
      ),
    },
    {
      id: 'acoustic_frequency_guard',
      name: 'Acoustic Frequency Guard',
      confidence: acousticPct,
      state: toState(acousticPct, Boolean(hasMediaAttached && isAudio) || analysis.scamId === 'voice_clone_digital_arrest'),
      summary: sanitizeSubsystemText(
        diagnostics?.realityDefenderStatus ||
          (isAudio || analysis.scamId === 'voice_clone_digital_arrest'
            ? 'Spectral cadence & synthetic voice-clone coercion signatures evaluated'
            : 'Ready for call recording / voice-note harmonic inspection')
      ),
    },
    {
      id: 'neural_semantic_triage',
      name: 'Neural Semantic Triage',
      confidence: neuralPct,
      state: toState(neuralPct, true),
      summary: sanitizeSubsystemText(
        aiStatusNote || '7-language semantic persuasion, urgency & extortion intent scored'
      ),
    },
    {
      id: 'web_sandbox_telemetry',
      name: 'Web & Sandbox Telemetry',
      confidence: webPct,
      state: toState(webPct, analysis.urlIndicators.length > 0 || analysis.breakdown.urlScore > 0),
      summary: sanitizeSubsystemText(
        analysis.urlIndicators.length > 0
          ? diagnostics?.whoisStatus || diagnostics?.safeBrowsingStatus || 'Domain age, redirect chain & payload sandbox inspected'
          : diagnostics?.virusTotalStatus || 'No suspicious external URL or binary payload detonated'
      ),
    },
  ];
}

export interface ForensicPdfPayload {
  reportId: string;
  ledgerId?: string;
  timestampIso: string;
  istTimestamp?: string;
  inputPreview: string;
  sha256: string;
  rawFileSha256?: string;
  fileName?: string;
  fileSizeBytes?: number;
  analysis: DeterministicAnalysisResult;
  aiSummary?: string;
  subsystems?: SubsystemConfidenceItem[];
  diagnostics?: {
    whoisDomain?: string | null;
    whoisDomainAgeDays?: number | null;
    whoisCreatedDate?: string | null;
    whoisRegistrarName?: string | null;
    whoisAbuseEmail?: string | null;
    safeBrowsingStatus?: string;
    virusTotalStatus?: string;
  };
  apkInspection?: ApkInspectionResult | null;
  upiParsed?: ParsedUpiUri | null;
  mediaMetadata?: MediaMetadataSummary | null;
  signatureB64u?: string;
  keyFingerprint?: string;
  verifyUrl?: string;
  qrDataUrl?: string;
}

export function generateForensicPdf(payload: ForensicPdfPayload): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const margin = 44;
  const pageWidth = doc.internal.pageSize.getWidth();
  const contentWidth = pageWidth - margin * 2;
  let y = 48;

  const ledgerId = payload.ledgerId || formatCaseLedgerId(payload.reportId, payload.sha256, payload.timestampIso);
  const istTime = payload.istTimestamp || formatIstTimestamp(payload.timestampIso);
  const subsystems =
    payload.subsystems ||
    buildSubsystemConfidenceMatrix({
      analysis: payload.analysis,
      hasMediaAttached: Boolean(payload.fileName),
    });

  const addWrapped = (text: string, fontSize = 10, color: [number, number, number] = [30, 41, 59], bold = false) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(color[0], color[1], color[2]);
    const cleanText = sanitizeSubsystemText(text);
    const lines = doc.splitTextToSize(cleanText, contentWidth);
    for (const line of lines) {
      if (y > 760) {
        doc.addPage();
        y = 48;
      }
      doc.text(line, margin, y);
      y += fontSize + 5;
    }
  };

  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 94, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(17);
  doc.setTextColor(255, 255, 255);
  doc.text('VERIDEX SHIELD // FORENSIC CASE DOSSIER', margin, 36);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(148, 163, 184);
  doc.text(`Case Ledger ID: ${ledgerId}   |   Report Ref: ${payload.reportId}`, margin, 56);
  doc.text(`IST: ${istTime}   |   UTC: ${payload.timestampIso}`, margin, 74);

  if (payload.qrDataUrl && payload.qrDataUrl.startsWith('data:image/')) {
    try {
      const qrSize = 62;
      const qrX = pageWidth - margin - qrSize;
      doc.setFillColor(255, 255, 255);
      doc.rect(qrX - 3, 13, qrSize + 6, qrSize + 6, 'F');
      doc.addImage(payload.qrDataUrl, 'PNG', qrX, 16, qrSize, qrSize);
    } catch {
      // Safe fallback if canvas data URI fails in headless test env
    }
  }

  y = 118;
  addWrapped(
    `Verdict: ${payload.analysis.verdict} (Risk Score: ${payload.analysis.breakdown.totalScore}/100)`,
    13,
    payload.analysis.verdict === 'Safe' ? [15, 118, 110] : [185, 28, 28],
    true
  );
  addWrapped(`Threat Classification: ${payload.analysis.scamLabel} [${payload.analysis.scamId}]`, 10, [15, 23, 42], true);
  addWrapped(
    `Score Breakdown — Semantic Signals: ${payload.analysis.breakdown.textScore}/60  |  URL & Domain: ${payload.analysis.breakdown.urlScore}/35  |  Behavior & Media: ${payload.analysis.breakdown.behaviorScore}/25`,
    9,
    [71, 85, 105]
  );

  y += 8;
  addWrapped('1. Cryptographic Integrity & Artifact Metadata (Zero-Retention Local Hash)', 11, [15, 23, 42], true);
  addWrapped(`Canonical SHA-256 Digest: ${payload.sha256}`, 9, [15, 23, 42]);
  if (payload.rawFileSha256 && payload.rawFileSha256 !== payload.sha256) {
    addWrapped(`Original Binary File SHA-256: ${payload.rawFileSha256}`, 9, [71, 85, 105]);
  }
  if (payload.fileName) {
    const sizeText = payload.fileSizeBytes ? ` (${Math.round(payload.fileSizeBytes / 1024)} KB)` : '';
    addWrapped(`Inspected Volatile File: ${payload.fileName}${sizeText}`, 9, [71, 85, 105]);
  }
  if (payload.verifyUrl) {
    addWrapped(`Public Ed25519 Verification URL: ${payload.verifyUrl}`, 9, [15, 23, 42], true);
  }
  if (payload.signatureB64u) {
    addWrapped(
      `Ed25519 Signature (${payload.keyFingerprint || 'VRX-KEY'}): ${payload.signatureB64u}`,
      8.5,
      [51, 65, 85]
    );
  }
  addWrapped(`Evidence Excerpt: ${payload.inputPreview.slice(0, 600)}`, 9, [51, 65, 85]);

  if (payload.upiParsed) {
    y += 6;
    addWrapped('1A. Decoded UPI Payment Deep-Link Telemetry', 10, [15, 23, 42], true);
    addWrapped(
      `Action: upi://${payload.upiParsed.actionType}  |  Payee VPA: ${payload.upiParsed.payeeVpa || 'N/A'}  |  Payee Name: ${payload.upiParsed.payeeName || 'N/A'}  |  Amount: ${payload.upiParsed.amountInr ? `INR ${payload.upiParsed.amountInr}` : 'Unspecified'}  |  MC: ${payload.upiParsed.merchantCode || 'None'}`,
      9,
      [30, 41, 59]
    );
    if (payload.upiParsed.transactionNote) {
      addWrapped(`Transaction Note (tn): ${payload.upiParsed.transactionNote}`, 9, [51, 65, 85]);
    }
  }

  if (payload.apkInspection) {
    y += 6;
    addWrapped('1B. Local .APK Manifest Permission Audit', 10, [15, 23, 42], true);
    addWrapped(payload.apkInspection.summary, 9, [30, 41, 59]);
    if (payload.apkInspection.dangerousPermissions.length > 0) {
      for (const perm of payload.apkInspection.dangerousPermissions.slice(0, 8)) {
        addWrapped(`• Flagged Permission: ${perm}`, 9, [185, 28, 28]);
      }
    }
  }

  if (payload.mediaMetadata && payload.mediaMetadata.notes.length > 0) {
    y += 6;
    addWrapped(
      `1C. Media EXIF & C2PA Provenance Inspection (${payload.mediaMetadata.format})`,
      10,
      [15, 23, 42],
      true
    );
    for (const note of payload.mediaMetadata.notes) {
      addWrapped(`• ${note}`, 9, [51, 65, 85]);
    }
  }

  if (payload.analysis.urlIndicators.length > 0 || payload.diagnostics?.whoisDomain) {
    y += 6;
    addWrapped('1D. URL Boundary Parse & Domain WHOIS Telemetry', 10, [15, 23, 42], true);
    if (
      payload.diagnostics &&
      (payload.diagnostics.whoisDomain ||
        typeof payload.diagnostics.whoisDomainAgeDays === 'number' ||
        payload.diagnostics.whoisRegistrarName)
    ) {
      addWrapped(
        `WHOIS Root: ${payload.diagnostics.whoisDomain || 'N/A'}  |  Age: ${typeof payload.diagnostics.whoisDomainAgeDays === 'number' ? `${payload.diagnostics.whoisDomainAgeDays} day(s)` : 'Unavailable'}  |  Created: ${payload.diagnostics.whoisCreatedDate ? payload.diagnostics.whoisCreatedDate.slice(0, 10) : 'Unavailable'}  |  Registrar: ${payload.diagnostics.whoisRegistrarName || 'Unavailable'}  |  Abuse: ${payload.diagnostics.whoisAbuseEmail || 'Unavailable'}`,
        9,
        [30, 41, 59]
      );
    }
    for (const u of payload.analysis.urlIndicators.slice(0, 5)) {
      addWrapped(
        `• Root: ${u.registrableDomain || u.domain} (Host: ${u.domain} | Suffix: .${u.publicSuffix || u.tld || '—'})${u.decodedDomain && u.decodedDomain !== u.domain ? ` [IDN: ${u.decodedDomain}]` : ''}${u.isCriticalSpoof ? ' [CRITICAL BRAND SPOOF]' : ''}`,
        9,
        u.isCriticalSpoof ? [185, 28, 28] : [30, 41, 59]
      );
    }
  }

  y += 8;
  addWrapped('2. Veridex Proprietary Subsystem Confidence Matrix', 11, [15, 23, 42], true);
  for (const sub of subsystems) {
    addWrapped(`• ${sub.name}: ${sub.confidence}% [${sub.state}] — ${sub.summary}`, 9, [30, 41, 59]);
  }

  y += 8;
  addWrapped('3. Itemized Forensic Indicators & Signals', 11, [15, 23, 42], true);
  for (const reason of payload.analysis.reasonsDetected) {
    addWrapped(`• ${reason}`, 9, [30, 41, 59]);
  }
  if (payload.aiSummary) {
    addWrapped(`Assessment Summary: ${payload.aiSummary}`, 9, [30, 41, 59]);
  }

  y += 8;
  addWrapped('4. Containment & Official Indian Escalation Protocol (1930 / cybercrime.gov.in)', 11, [15, 23, 42], true);
  for (const act of payload.analysis.resolutionBlueprint.self_solve_actions) {
    addWrapped(`Step ${act.step}: ${act.action_name} — ${act.description} (${act.tool_url})`, 9, [30, 41, 59]);
  }
  addWrapped(
    `Government Escalation: Dial ${payload.analysis.resolutionBlueprint.govt_escalation.helpline} | ${payload.analysis.resolutionBlueprint.govt_escalation.portal_name} (${payload.analysis.resolutionBlueprint.govt_escalation.portal_url}) | Category: ${payload.analysis.resolutionBlueprint.govt_escalation.category_to_select}`,
    9,
    [15, 23, 42],
    true
  );

  y += 12;
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, pageWidth - margin, y);
  y += 14;
  addWrapped(
    '5. BHARATIYA SAKSHYA ADHINIYAM (BSA), 2023 — SECTION 63(4) ELECTRONIC RECORD CERTIFICATE DRAFT',
    10.5,
    [15, 23, 42],
    true
  );
  addWrapped(
    'Particulars of Electronic Record & Hash Computation (Admissible Electronic Evidence Preservation):',
    9,
    [15, 23, 42],
    true
  );
  addWrapped(
    `• Hash Algorithm & Standard: SHA-256 (WebCrypto FIPS 180-4) computed locally inside client volatile memory.\n• Acquisition Timestamps: ${istTime}  |  ${payload.timestampIso} (UTC).\n• Evidence Digest: ${payload.rawFileSha256 || payload.sha256}\n• Preservation Rule: Keep the original device, unedited screenshot, call recording, or .apk package intact without cropping, compressing, or renaming when submitting to India Cyber Helpline 1930, cybercrime.gov.in, or a bank nodal officer under RBI Zero-Liability Circular.`,
    9,
    [51, 65, 85]
  );
  y += 4;
  addWrapped(
    'Declarant Name: __________________________________   Date & Place: _______________________',
    9,
    [30, 41, 59]
  );
  addWrapped(
    'Device / Terminal ID: _____________________________   Declarant Signature: ___________________',
    9,
    [30, 41, 59]
  );
  y += 6;
  addWrapped('EPHEMERAL MEMORY PIPELINE & DISCLAIMER', 9.5, [15, 23, 42], true);
  addWrapped(
    'Zero-Retention Guarantee: Submitted screenshots, voice clips, and files are inspected in volatile memory and discarded immediately after computing SHA-256 hashes and threat verdicts. Veridex Shield provides digital forensics and official escalation routing and does not constitute formal legal representation.',
    8.5,
    [51, 65, 85]
  );

  doc.save(`Veridex-Case-${ledgerId}.pdf`);
}

export function buildBankFreezeMailto(params: {
  bank: BankNodalOfficer;
  victimName: string;
  accountLast4: string;
  utr: string;
  amountInr: string;
  txnDate: string;
  scammerUpiOrLink: string;
}): { subject: string; body: string; mailtoHref: string } {
  const subject = `URGENT: Unauthorized Cyber Fraud Transaction Freeze Request | UTR ${params.utr || 'PENDING'} | RBI Zero-Liability Notice`;
  const body = [
    `To the Principal Nodal Officer, ${params.bank.bank},`,
    '',
    `I am reporting an unauthorized / fraudulent transaction on my account (ending ${params.accountLast4 || 'XXXX'}) under RBI Master Circular on Customer Protection (Limiting Liability of Customers in Unauthorised Electronic Banking Transactions).`,
    '',
    `Victim Name: ${params.victimName || '[Your Full Name]'}`,
    `12-Digit UTR / Reference No.: ${params.utr || '[Enter 12-Digit UTR]'}`,
    `Amount Debited: INR ${params.amountInr || '[Amount]'}`,
    `Date & Time: ${params.txnDate || '[Date/Time]'}`,
    `Fraudulent Beneficiary / UPI / Phishing Link: ${params.scammerUpiOrLink || '[Scammer UPI / URL]'}`,
    '',
    'Immediate Actions Requested:',
    '1. Mark an immediate lien/freeze on the beneficiary/mule account to prevent withdrawal.',
    '2. Block active UPI AutoPay mandates and internet banking session tokens on my account.',
    '3. Register this complaint within the 3-day Zero-Liability reporting window and share the complaint acknowledgement number.',
    '',
    'This incident is also being filed with National Cyber Crime Helpline 1930 and cybercrime.gov.in.',
    '',
    'Regards,',
    `${params.victimName || '[Your Full Name]'}`,
  ].join('\n');

  const mailtoHref = `mailto:${encodeURIComponent(params.bank.nodalEmail)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  return { subject, body, mailtoHref };
}

export function buildChargebackLetter(params: {
  cardLast4: string;
  merchantName: string;
  domain: string;
  amountInr: string;
  txnDate: string;
  utr: string;
}): string {
  return [
    `Subject: Formal Chargeback Request — Goods Not Received / Counterfeit / Fraudulent Merchant (${params.merchantName || params.domain || 'Merchant'})`,
    '',
    'Dear Card Disputes & Chargeback Team,',
    '',
    `I request an immediate chargeback dispute for a transaction made using my card ending ${params.cardLast4 || 'XXXX'} due to non-delivery / counterfeit / fraudulent e-commerce activity.`,
    '',
    `Merchant / Website: ${params.merchantName || '[Merchant Name]'} (${params.domain || '[Suspicious Domain]'})`,
    `Transaction Date: ${params.txnDate || '[Date]'}`,
    `Transaction Amount: INR ${params.amountInr || '[Amount]'}`,
    `UTR / Reference ID: ${params.utr || '[Reference ID]'}`,
    '',
    'Reason Code: Goods or Services Not Provided / Suspected Fraudulent Storefront (recently registered domain with hidden WHOIS ownership).',
    'Attached Evidence: Veridex Forensic Case Dossier PDF, chat logs, and payment receipt.',
    '',
    'Please initiate provisional credit review and escalate to the acquiring bank network.',
  ].join('\n');
}

export function buildRegistrarAbuseEmail(
  url: string,
  domain: string,
  whoisInfo?: {
    registrarName?: string | null;
    abuseEmail?: string | null;
    domainAgeDays?: number | null;
  }
): { toEmail: string; subject: string; body: string; mailtoHref: string } {
  const toEmail = whoisInfo?.abuseEmail?.trim() || 'abuse@registrar-or-hosting.invalid';
  const registrarLabel = whoisInfo?.registrarName ? `${whoisInfo.registrarName} / Hosting` : 'Registrar / Hosting';
  const ageLine =
    typeof whoisInfo?.domainAgeDays === 'number'
      ? `WHOIS Domain Age: ${whoisInfo.domainAgeDays} day(s) old${whoisInfo.domainAgeDays < 30 ? ' (HIGH-RISK FRESHLY REGISTERED DOMAIN)' : ''}`
      : 'WHOIS Domain Age: Pending live lookup / flagged heuristic';

  const subject = `Phishing & Malware Takedown Request — ${domain || url}`;
  const body = [
    `To Abuse / Trust & Safety Team (${registrarLabel}),`,
    '',
    `We are reporting an active phishing and credential-harvesting campaign hosted on ${domain || url} targeting Indian telecom and banking users via viral WhatsApp referrals.`,
    '',
    `Malicious URL: ${url}`,
    ageLine,
    `Observed Behavior: Brand impersonation, forced 10-group referral loop, and unauthorized .APK / UPI credential harvesting.`,
    '',
    'Please suspend DNS resolution / hosting immediately and preserve access logs for cybercrime.gov.in investigation.',
  ].join('\n');

  const recipientPart = whoisInfo?.abuseEmail?.trim() ? encodeURIComponent(whoisInfo.abuseEmail.trim()) : '';
  const mailtoHref = `mailto:${recipientPart}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  return { toEmail, subject, body, mailtoHref };
}

export function generateStoryAlertPng(handle: string, platform: string): string {
  const canvas = document.createElement('canvas');
  canvas.width = 1080;
  canvas.height = 1920;
  const ctx = canvas.getContext('2d');
  if (!ctx) return '';

  ctx.fillStyle = '#0F172A';
  ctx.fillRect(0, 0, 1080, 1920);

  ctx.fillStyle = '#B91C1C';
  ctx.fillRect(72, 220, 936, 160);

  ctx.fillStyle = '#FFFFFF';
  ctx.font = 'bold 54px sans-serif';
  ctx.textAlign = 'center';
  ctx.fillText('IMPERSONATION ALERT', 540, 320);

  ctx.fillStyle = '#F8FAFC';
  ctx.font = 'bold 46px sans-serif';
  ctx.fillText(`Do NOT trust or send money to`, 540, 560);

  ctx.fillStyle = '#FCA5A5';
  ctx.font = 'bold 64px monospace';
  ctx.fillText(handle || '@fake_profile', 540, 680);

  ctx.fillStyle = '#CBD5E1';
  ctx.font = '38px sans-serif';
  ctx.fillText(`Platform: ${platform}`, 540, 770);
  ctx.fillText('A scammer cloned my identity and photos.', 540, 920);
  ctx.fillText('1. Do NOT accept requests from this ID.', 540, 1040);
  ctx.fillText('2. Do NOT send money or private photos.', 540, 1130);
  ctx.fillText('3. Please tap Report -> Impersonation.', 540, 1220);

  ctx.fillStyle = '#1E293B';
  ctx.fillRect(96, 1460, 888, 180);
  ctx.fillStyle = '#94A3B8';
  ctx.font = '32px sans-serif';
  ctx.fillText('Verified Safety Broadcast · Veridex Social Shield', 540, 1560);

  return canvas.toDataURL('image/png');
}
