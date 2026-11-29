import { jsPDF } from 'jspdf';
import type { DeterministicAnalysisResult } from './scamEngine';
import type { BankNodalOfficer } from '../data/veridexData';

export async function computeSha256Text(text: string): Promise<string> {
  const data = new TextEncoder().encode(text);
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

export interface ForensicPdfPayload {
  reportId: string;
  timestampIso: string;
  inputPreview: string;
  sha256: string;
  fileName?: string;
  analysis: DeterministicAnalysisResult;
  aiSummary?: string;
}

export function generateForensicPdf(payload: ForensicPdfPayload): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const margin = 44;
  const pageWidth = doc.internal.pageSize.getWidth();
  const contentWidth = pageWidth - margin * 2;
  let y = 48;

  const addWrapped = (text: string, fontSize = 10, color: [number, number, number] = [30, 41, 59], bold = false) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(color[0], color[1], color[2]);
    const lines = doc.splitTextToSize(text, contentWidth);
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
  doc.rect(0, 0, pageWidth, 86, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.setTextColor(255, 255, 255);
  doc.text('VERIDEX FORENSIC EVIDENCE REPORT', margin, 38);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(148, 163, 184);
  doc.text(`Report ID: ${payload.reportId}  |  Generated (UTC): ${payload.timestampIso}`, margin, 60);

  y = 112;
  addWrapped(`Verdict: ${payload.analysis.verdict} (Risk Score: ${payload.analysis.breakdown.totalScore}/100)`, 13, [185, 28, 28], true);
  addWrapped(`Scam Taxonomy: ${payload.analysis.scamLabel} [${payload.analysis.scamId}]`, 10, [15, 23, 42], true);
  addWrapped(
    `Score Breakdown — Text Signals: ${payload.analysis.breakdown.textScore}/60  |  URL/Domain: ${payload.analysis.breakdown.urlScore}/35  |  Behavior/Media: ${payload.analysis.breakdown.behaviorScore}/25`,
    9,
    [71, 85, 105]
  );

  y += 8;
  addWrapped('1. Cryptographic Integrity (Zero-Storage Client-Side Hash)', 11, [15, 23, 42], true);
  addWrapped(`SHA-256 Digest: ${payload.sha256}`, 9, [15, 23, 42]);
  if (payload.fileName) {
    addWrapped(`Original File Inspected in Volatile RAM: ${payload.fileName}`, 9, [71, 85, 105]);
  }
  addWrapped(`Evidence Excerpt: ${payload.inputPreview.slice(0, 600)}`, 9, [51, 65, 85]);

  y += 8;
  addWrapped('2. Itemized Technical Indicators & Reasons Detected', 11, [15, 23, 42], true);
  for (const reason of payload.analysis.reasonsDetected) {
    addWrapped(`• ${reason}`, 9, [30, 41, 59]);
  }
  if (payload.aiSummary) {
    addWrapped(`AI Threat Assessment: ${payload.aiSummary}`, 9, [30, 41, 59]);
  }

  y += 8;
  addWrapped('3. Containment (Self-Solve) & Official Indian Escalation Path', 11, [15, 23, 42], true);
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
  addWrapped('SECTION 65B / BHARATIYA SAKSHYA ADHINIYAM (BSA) ADMISSIBILITY NOTE', 10, [15, 23, 42], true);
  addWrapped(
    'Preserve the original device, raw unedited screenshot, call recording, or .apk file in its original state without cropping, compressing, or renaming. Courts in India require the original source device or file alongside a Section 65B / BSA Section 63 certificate for electronic evidence admissibility.',
    9,
    [51, 65, 85]
  );
  y += 6;
  addWrapped('LEGAL & PRIVACY DISCLAIMER', 10, [15, 23, 42], true);
  addWrapped(
    'Zero-Storage Guarantee: Uploaded deepfake media, screenshots, and voice notes are processed in volatile memory and discarded immediately after computing SHA-256 hashes and threat scores. Veridex provides automated technical forensics, self-help containment workflows, and official portal routing, and does not constitute formal legal representation.',
    9,
    [51, 65, 85]
  );

  doc.save(`Veridex-Forensic-Report-${payload.reportId}.pdf`);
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
    'Attached Evidence: Veridex Forensic Report PDF, chat logs, and payment receipt.',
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
  const registrarLabel = whoisInfo?.registrarName ? `${whoisInfo.registrarName} / Hosting` : 'Registrar / Cloudflare';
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
