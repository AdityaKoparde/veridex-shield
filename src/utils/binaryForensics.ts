// Client-side zero-upload binary & URI forensics for .APK manifests, upi://pay links,
// and image EXIF / PNG / C2PA provenance metadata.

export interface ApkInspectionResult {
  isValidZip: boolean;
  hasAndroidManifest: boolean;
  hasClassesDex: boolean;
  dangerousPermissions: string[];
  allPermissions: string[];
  riskBoost: number;
  summary: string;
}

export interface ParsedUpiUri {
  rawUri: string;
  actionType: 'pay' | 'collect' | 'mandate' | 'other';
  payeeVpa: string | null;
  payeeName: string | null;
  amountInr: string | null;
  currency: string | null;
  transactionNote: string | null;
  merchantCode: string | null;
  transactionRef: string | null;
  mode: string | null;
  suspiciousFlags: string[];
  riskBoost: number;
}

export interface MediaMetadataSummary {
  format: 'JPEG' | 'PNG' | 'WEBP' | 'AUDIO' | 'VIDEO' | 'APK' | 'UNKNOWN';
  fileSizeBytes: number;
  width?: number;
  height?: number;
  make?: string;
  model?: string;
  software?: string;
  dateTimeOriginal?: string;
  hasGpsTag?: boolean;
  metadataStripped?: boolean;
  c2paDetected: boolean;
  aiToolMarkers: string[];
  notes: string[];
}

const DANGEROUS_ANDROID_PERMISSIONS: ReadonlyArray<{ name: string; label: string; severity: number }> = [
  { name: 'BIND_ACCESSIBILITY_SERVICE', label: 'Accessibility Service Control (Screen/Tap Hijack)', severity: 18 },
  { name: 'READ_SMS', label: 'Read SMS / OTP Interception', severity: 16 },
  { name: 'RECEIVE_SMS', label: 'Receive SMS / Live OTP Sniffing', severity: 15 },
  { name: 'SEND_SMS', label: 'Silent Outbound SMS Sending', severity: 14 },
  { name: 'SYSTEM_ALERT_WINDOW', label: 'Draw Over Other Apps (Overlay Phishing)', severity: 15 },
  { name: 'REQUEST_INSTALL_PACKAGES', label: 'Drop / Install Additional APKs', severity: 14 },
  { name: 'READ_CONTACTS', label: 'Harvest Full Contact List (Extortion Risk)', severity: 12 },
  { name: 'READ_CALL_LOG', label: 'Read Call History', severity: 10 },
  { name: 'QUERY_ALL_PACKAGES', label: 'Enumerate Installed Banking/UPI Apps', severity: 8 },
  { name: 'READ_PHONE_STATE', label: 'Read Device IMEI / Phone Identity', severity: 5 },
  { name: 'RECORD_AUDIO', label: 'Background Microphone Capture', severity: 8 },
  { name: 'CAMERA', label: 'Camera Access', severity: 4 },
  { name: 'ACCESS_FINE_LOCATION', label: 'Precise GPS Location', severity: 4 },
];

function decodeAsciiAndUtf16LeStrings(bytes: Uint8Array, maxScanBytes = 4 * 1024 * 1024): string {
  const slice = bytes.length > maxScanBytes ? bytes.subarray(0, maxScanBytes) : bytes;
  const asciiDecoder = new TextDecoder('latin1');
  const asciiText = asciiDecoder.decode(slice);

  // Android Binary XML (AXML) encodes strings in UTF-16LE inside the string pool;
  // extract ASCII-range UTF-16LE runs efficiently without allocating huge strings.
  const utf16Chars: string[] = [];
  for (let i = 0; i + 1 < slice.length; i += 2) {
    const lo = slice[i];
    const hi = slice[i + 1];
    if (hi === 0 && lo >= 32 && lo <= 126) {
      utf16Chars.push(String.fromCharCode(lo));
    } else if (utf16Chars.length > 0 && utf16Chars[utf16Chars.length - 1] !== '\n') {
      utf16Chars.push('\n');
    }
  }
  return `${asciiText}\n${utf16Chars.join('')}`;
}

export function inspectApkBytes(bytes: Uint8Array): ApkInspectionResult {
  const isValidZip =
    bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05);

  const combinedText = decodeAsciiAndUtf16LeStrings(bytes);
  const hasAndroidManifest = /AndroidManifest\.xml/i.test(combinedText);
  const hasClassesDex = /classes\d*\.dex/i.test(combinedText);

  const matchedAll: string[] = [];
  const matchedDangerous: string[] = [];
  let riskBoost = 0;

  for (const perm of DANGEROUS_ANDROID_PERMISSIONS) {
    if (combinedText.includes(perm.name)) {
      matchedAll.push(perm.name);
      if (perm.severity >= 8) {
        matchedDangerous.push(`${perm.name} (${perm.label})`);
        riskBoost += perm.severity;
      }
    }
  }

  riskBoost = Math.min(35, riskBoost);

  const summary = !isValidZip
    ? 'File carries .apk extension without standard ZIP/APK header; inspect cautiously.'
    : matchedDangerous.length > 0
      ? `Local APK binary scan found ${matchedDangerous.length} high-risk Android permission(s): ${matchedDangerous
          .slice(0, 4)
          .map((d) => d.split(' ')[0])
          .join(', ')}.`
      : hasAndroidManifest
        ? 'Valid APK container inspected locally; no high-risk SMS/Accessibility permission strings detected in manifest slice.'
        : 'APK archive inspected locally.';

  return {
    isValidZip,
    hasAndroidManifest,
    hasClassesDex,
    dangerousPermissions: matchedDangerous,
    allPermissions: matchedAll,
    riskBoost,
    summary,
  };
}

export async function inspectApkFile(file: File): Promise<ApkInspectionResult> {
  const buf = await file.arrayBuffer();
  return inspectApkBytes(new Uint8Array(buf));
}

export function parseUpiPaymentUri(input: string): ParsedUpiUri | null {
  const match = input.match(/\bupi:\/\/(pay|collect|mandate|[a-z0-9_-]+)\?[^\s<>"']+/i);
  if (!match) return null;

  const rawUri = match[0].replace(/[),.;!?]+$/, '');
  const actionRaw = match[1].toLowerCase();
  const actionType: ParsedUpiUri['actionType'] =
    actionRaw === 'pay' || actionRaw === 'collect' || actionRaw === 'mandate' ? actionRaw : 'other';

  const queryIndex = rawUri.indexOf('?');
  const queryStr = queryIndex >= 0 ? rawUri.slice(queryIndex + 1) : '';
  const params = new URLSearchParams(queryStr);

  const getClean = (k: string): string | null => {
    const val = params.get(k)?.trim();
    return val ? val : null;
  };

  const payeeVpa = getClean('pa');
  const payeeName = getClean('pn');
  const amountInr = getClean('am');
  const currency = getClean('cu');
  const transactionNote = getClean('tn');
  const merchantCode = getClean('mc');
  const transactionRef = getClean('tr') || getClean('tid');
  const mode = getClean('mode');

  const suspiciousFlags: string[] = [];
  let riskBoost = 0;

  if (actionType === 'collect' || actionType === 'mandate') {
    suspiciousFlags.push(`UPI ${actionType.toUpperCase()} URI requests debit/recurring mandate authorization`);
    riskBoost += 18;
  }

  if (payeeVpa && !/^[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9]{2,}$/.test(payeeVpa)) {
    suspiciousFlags.push(`Malformed UPI VPA handle (${payeeVpa})`);
    riskBoost += 12;
  }

  const combinedMeta = `${payeeVpa || ''} ${payeeName || ''} ${transactionNote || ''}`.toLowerCase();
  if (/(kyc|reward|cashback|lottery|refund|claim|customs|arrest|fine|penalty|loan|tax|verification)/i.test(combinedMeta)) {
    suspiciousFlags.push('UPI payee/note references KYC, cashback, refund, loan, or penalty verification');
    riskBoost += 18;
  }

  if (!merchantCode && /(cashback|prize|refund|reward|official|bank|govt)/i.test(combinedMeta)) {
    suspiciousFlags.push('Missing NPCI Merchant Category Code (mc) despite claiming institutional/reward payout');
    riskBoost += 10;
  }

  const numericAmt = amountInr ? Number(amountInr) : NaN;
  if (Number.isFinite(numericAmt) && numericAmt >= 5000 && suspiciousFlags.length > 0) {
    suspiciousFlags.push(`High-value INR ${numericAmt} payment request tied to risk signals`);
    riskBoost += 8;
  }

  return {
    rawUri,
    actionType,
    payeeVpa,
    payeeName,
    amountInr,
    currency,
    transactionNote,
    merchantCode,
    transactionRef,
    mode,
    suspiciousFlags,
    riskBoost: Math.min(35, riskBoost),
  };
}

const AI_SOFTWARE_MARKERS = [
  'photoshop',
  'gimp',
  'canva',
  'midjourney',
  'stable diffusion',
  'automatic1111',
  'comfyui',
  'dall-e',
  'dall·e',
  'firefly',
  'faceapp',
  'remini',
  'deepface',
  'elevenlabs',
  'imagen',
];

function readAsciiNullTerm(view: DataView, offset: number, maxLen: number): string {
  const chars: string[] = [];
  const limit = Math.min(view.byteLength, offset + maxLen);
  for (let i = offset; i < limit; i++) {
    const code = view.getUint8(i);
    if (code === 0) break;
    if (code >= 32 && code <= 126) chars.push(String.fromCharCode(code));
  }
  return chars.join('').trim();
}

function parseExifTiffBlock(
  bytes: Uint8Array,
  tiffStart: number
): { make?: string; model?: string; software?: string; dateTimeOriginal?: string; hasGpsTag: boolean } {
  const out: { make?: string; model?: string; software?: string; dateTimeOriginal?: string; hasGpsTag: boolean } = {
    hasGpsTag: false,
  };
  if (tiffStart + 8 > bytes.length) return out;

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const byteOrder = String.fromCharCode(view.getUint8(tiffStart), view.getUint8(tiffStart + 1));
  const littleEndian = byteOrder === 'II';
  if (!littleEndian && byteOrder !== 'MM') return out;

  const magic = view.getUint16(tiffStart + 2, littleEndian);
  if (magic !== 42) return out;

  const ifd0Offset = view.getUint32(tiffStart + 4, littleEndian);
  const parseIfd = (ifdRelOffset: number, depth = 0) => {
    if (depth > 2) return;
    const absIfd = tiffStart + ifdRelOffset;
    if (absIfd + 2 > bytes.length) return;
    const entryCount = view.getUint16(absIfd, littleEndian);
    for (let i = 0; i < Math.min(entryCount, 64); i++) {
      const entryOff = absIfd + 2 + i * 12;
      if (entryOff + 12 > bytes.length) break;
      const tag = view.getUint16(entryOff, littleEndian);
      const type = view.getUint16(entryOff + 2, littleEndian);
      const count = view.getUint32(entryOff + 4, littleEndian);
      const valOrOff = view.getUint32(entryOff + 8, littleEndian);

      const getAscii = () => {
        if (type !== 2 || count === 0 || count > 256) return undefined;
        if (count <= 4) return readAsciiNullTerm(view, entryOff + 8, count);
        const absStr = tiffStart + valOrOff;
        if (absStr + count > bytes.length) return undefined;
        return readAsciiNullTerm(view, absStr, count);
      };

      if (tag === 0x010f) out.make = getAscii() || out.make;
      else if (tag === 0x0110) out.model = getAscii() || out.model;
      else if (tag === 0x0131) out.software = getAscii() || out.software;
      else if (tag === 0x9003 || tag === 0x0132) out.dateTimeOriginal = getAscii() || out.dateTimeOriginal;
      else if (tag === 0x8825) out.hasGpsTag = true;
      else if (tag === 0x8769 && valOrOff > 0) parseIfd(valOrOff, depth + 1);
    }
  };

  parseIfd(ifd0Offset, 0);
  return out;
}

export function extractMediaMetadataFromBytes(
  bytes: Uint8Array,
  mimeType: string,
  fileName?: string
): MediaMetadataSummary {
  const lowerName = (fileName || '').toLowerCase();
  const lowerMime = (mimeType || '').toLowerCase();

  let format: MediaMetadataSummary['format'] = 'UNKNOWN';
  if (lowerName.endsWith('.apk') || lowerMime.includes('android.package-archive')) format = 'APK';
  else if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) format = 'JPEG';
  else if (bytes.length >= 4 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47)
    format = 'PNG';
  else if (lowerMime.includes('webp')) format = 'WEBP';
  else if (lowerMime.startsWith('audio/')) format = 'AUDIO';
  else if (lowerMime.startsWith('video/')) format = 'VIDEO';

  const summary: MediaMetadataSummary = {
    format,
    fileSizeBytes: bytes.length,
    c2paDetected: false,
    aiToolMarkers: [],
    notes: [],
  };

  const scanCap = Math.min(bytes.length, 512 * 1024);
  const headText = new TextDecoder('latin1').decode(bytes.subarray(0, scanCap));

  if (/c2pa/i.test(headText) && /jumb|jumd|claim|assertion/i.test(headText)) {
    summary.c2paDetected = true;
    summary.notes.push('C2PA Content Credentials provenance container detected.');
  }

  for (const marker of AI_SOFTWARE_MARKERS) {
    if (headText.toLowerCase().includes(marker)) {
      summary.aiToolMarkers.push(marker);
    }
  }

  if (format === 'JPEG') {
    let offset = 2;
    let foundExif = false;
    while (offset + 4 < bytes.length) {
      if (bytes[offset] !== 0xff) break;
      const marker = bytes[offset + 1];
      if (marker === 0xda || marker === 0xd9) break; // SOS or EOI
      if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd8)) {
        offset += 2;
        continue;
      }
      const segLen = (bytes[offset + 2] << 8) | bytes[offset + 3];
      if (segLen < 2 || offset + 2 + segLen > bytes.length) break;

      if (
        marker === 0xe1 &&
        segLen >= 14 &&
        bytes[offset + 4] === 0x45 &&
        bytes[offset + 5] === 0x78 &&
        bytes[offset + 6] === 0x69 &&
        bytes[offset + 7] === 0x66
      ) {
        foundExif = true;
        const exifData = parseExifTiffBlock(bytes, offset + 10);
        summary.make = exifData.make;
        summary.model = exifData.model;
        summary.software = exifData.software;
        summary.dateTimeOriginal = exifData.dateTimeOriginal;
        summary.hasGpsTag = exifData.hasGpsTag;
      } else if ((marker === 0xc0 || marker === 0xc2) && segLen >= 7) {
        summary.height = (bytes[offset + 5] << 8) | bytes[offset + 6];
        summary.width = (bytes[offset + 7] << 8) | bytes[offset + 8];
      }
      offset += 2 + segLen;
    }

    if (!foundExif) {
      summary.metadataStripped = true;
      summary.notes.push('JPEG has no EXIF camera header (common after WhatsApp/social re-encoding; informational only).');
    } else {
      const device = [summary.make, summary.model].filter(Boolean).join(' ');
      if (device) summary.notes.push(`EXIF Camera: ${device}`);
      if (summary.software) summary.notes.push(`EXIF Software: ${summary.software}`);
      if (summary.dateTimeOriginal) summary.notes.push(`EXIF Captured: ${summary.dateTimeOriginal}`);
    }
  } else if (format === 'PNG') {
    let offset = 8;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    while (offset + 12 <= bytes.length) {
      const chunkLen = view.getUint32(offset, false);
      const chunkType = String.fromCharCode(
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7]
      );
      if (offset + 12 + chunkLen > bytes.length) break;
      const dataStart = offset + 8;
      if (chunkType === 'IHDR' && chunkLen >= 8) {
        summary.width = view.getUint32(dataStart, false);
        summary.height = view.getUint32(dataStart + 4, false);
      } else if (chunkType === 'tEXt' || chunkType === 'iTXt') {
        const text = new TextDecoder('latin1').decode(bytes.subarray(dataStart, dataStart + Math.min(chunkLen, 600)));
        const clean = text.replace(/\u0000+/g, ': ').trim();
        if (/software|creator|generator|parameters|prompt/i.test(clean) && !summary.software) {
          summary.software = clean.slice(0, 120);
        }
      } else if (chunkType === 'caBX' || chunkType === 'jumb') {
        summary.c2paDetected = true;
      }
      if (chunkType === 'IEND') break;
      offset += 12 + chunkLen;
    }
    if (summary.software) {
      summary.notes.push(`PNG Metadata Tag: ${summary.software}`);
    }
  }

  if (summary.aiToolMarkers.length > 0) {
    summary.notes.push(`Editing/AI software signature present in file metadata: ${summary.aiToolMarkers.join(', ')}.`);
  }

  return summary;
}

export async function extractMediaMetadata(file: File): Promise<MediaMetadataSummary> {
  const cap = Math.min(file.size, 2 * 1024 * 1024);
  const slice = file.slice(0, cap);
  const buf = await slice.arrayBuffer();
  return extractMediaMetadataFromBytes(new Uint8Array(buf), file.type, file.name);
}
