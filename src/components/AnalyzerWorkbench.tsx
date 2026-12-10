import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Dna,
  ExternalLink,
  FileText,
  ImageDown,
  KeyRound,
  Loader2,
  MessageCircle,
  PhoneCall,
  Printer,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';
import { SAMPLE_PRESETS, LANGUAGE_LABELS, type SupportedLanguage } from '../data/veridexData';
import {
  analyzeThreatDeterministic,
  isAllowlistedHost,
  RESOLUTION_BLUEPRINTS,
  type AnalysisChannel,
  type DeterministicAnalysisResult,
  type HighlightedPhrase,
  type ScamTaxonomyId,
  type ThreatVerdict,
} from '../utils/scamEngine';
import { getLocalizedVerdictSummary } from '../utils/chatSupport';
import {
  buildSubsystemConfidenceMatrix,
  computeCanonicalMediaSha256,
  computeSha256Text,
  formatCaseLedgerId,
  formatIstTimestamp,
  generateForensicPdf,
  sanitizeSubsystemText,
  type SubsystemConfidenceItem,
} from '../utils/forensics';
import {
  extractMediaMetadata,
  inspectApkFile,
  parseUpiPaymentUri,
  type ApkInspectionResult,
  type MediaMetadataSummary,
  type ParsedUpiUri,
} from '../utils/binaryForensics';
import { getCachedVerdictFirestore, saveCachedVerdictFirestore } from '../firebase';
import { trackScanEvent } from '../utils/analytics';
import { sanitizeSafeHref } from '../utils/urlSanitizer';
import { useLanguage } from '../contexts/LanguageContext';
import {
  drawWhatsAppWarningCardPng,
  generateQrDataUrl,
  getVerifyUrl,
  signVerdictOnServer,
} from '../utils/verdictVerification';
import { ForensicPrintModal, type ForensicDossierPrintData } from './ForensicPrintModal';
import { LinkXRayCard } from './LinkXRayCard';
import { SampleAuditAndSolutions } from './SampleAuditAndSolutions';
import { ScamRewindPlayer } from './ScamRewindPlayer';

export interface ThreatEngineStatusItem {
  id: string;
  name: string;
  role: string;
  configured: boolean;
}

export interface ExternalDiagnostics {
  scamRadarCacheHit: boolean;
  scamRadarMatches: string[];
  safeBrowsingStatus: string;
  virusTotalStatus: string;
  whoisStatus: string;
  whoisDomain?: string | null;
  whoisDomainAgeDays?: number | null;
  whoisCreatedDate?: string | null;
  whoisRegistrarName?: string | null;
  whoisProvider?: string;
  whoisAbuseEmail?: string | null;
  hiveAiStatus: string;
  realityDefenderStatus: string;
}

export interface AnalyzedScanEntry {
  id: string;
  ledgerId: string;
  channel: AnalysisChannel;
  inputPreview: string;
  verdict: ThreatVerdict;
  riskScore: number;
  scamCategory: string;
  sha256: string;
  rawFileSha256?: string;
  reasons: string[];
  feedbackStatus: 'unreviewed' | 'correct' | 'incorrect';
  groundTruth: ThreatVerdict | '';
  adminNote: string;
  devicePlatform: 'web' | 'android';
  createdAt: string;
  istTimestamp: string;
  fileName?: string;
  fileSizeBytes?: number;
  analysis: DeterministicAnalysisResult;
  aiStatusNote: string;
  safeBrowsingStatus: string;
  aiSummary?: string;
  detectedLanguage?: string;
  diagnostics?: ExternalDiagnostics;
  subsystems: SubsystemConfidenceItem[];
  apkInspection?: ApkInspectionResult | null;
  upiParsed?: ParsedUpiUri | null;
  mediaMetadata?: MediaMetadataSummary | null;
  cacheHit?: boolean;
  scamDnaCount?: number;
  signatureB64u?: string;
  keyFingerprint?: string;
  verifyUrl?: string;
  qrDataUrl?: string;
}

interface AnalyzerWorkbenchProps {
  radarIndicators: string[];
  language: SupportedLanguage;
  onScanComplete: (entry: AnalyzedScanEntry) => void;
  onJumpToSocialShield: () => void;
  onJumpToLinkKiller: () => void;
  onOpenPanicMode: () => void;
  sampleOpen?: boolean;
  onToggleSample?: (next: boolean) => void;
  sampleSectionRef?: React.RefObject<HTMLElement | null>;
  sharedInitialInput?: string;
  onConsumeSharedInput?: () => void;
  onOpenVerifyLedger?: (ledgerId: string) => void;
}

const MAX_MEDIA_BYTES = 10 * 1024 * 1024;

const HERO_DEMO_CHIPS: Array<{
  id: string;
  key: 'scanner.chipDigitalArrest' | 'scanner.chipKanglish' | 'scanner.chipUpiKyc' | 'scanner.chipLoanApk';
}> = [
  { id: 'digital-arrest', key: 'scanner.chipDigitalArrest' },
  { id: 'kanglish-airtel', key: 'scanner.chipKanglish' },
  { id: 'upi-kyc-phish', key: 'scanner.chipUpiKyc' },
  { id: 'loan-apk', key: 'scanner.chipLoanApk' },
];

const DEEPFAKE_WARNING_TEMPLATE =
  'URGENT SAFETY ALERT: Fraudsters have used AI tools to create fake/morphed images/videos using my identity to blackmail me. Do NOT open, believe, reply to, or forward any suspicious messages or links sent in my name, and please block/report the sender immediately.';

function HighlightedContent({
  text,
  spans,
}: {
  text: string;
  spans: DeterministicAnalysisResult['highlightedPhrases'];
}) {
  if (!spans.length) {
    return (
      <p className="text-sm text-slate-300 leading-relaxed whitespace-pre-wrap break-words">
        {text}
      </p>
    );
  }

  const nodes: React.ReactNode[] = [];
  let cursor = 0;
  spans.forEach((span, idx) => {
    if (span.start < cursor) return;
    if (span.start > cursor) {
      nodes.push(<span key={`t-${idx}`}>{text.slice(cursor, span.start)}</span>);
    }
    nodes.push(
      <mark
        key={`m-${idx}`}
        title={`${span.category} (+${span.weight})`}
        className="rounded bg-[#FF2E63]/20 px-1 py-0.5 font-medium text-[#FF8AA8] border-b border-[#FF2E63]/70"
      >
        {text.slice(span.start, span.end)}
      </mark>
    );
    cursor = span.end;
  });
  if (cursor < text.length) {
    nodes.push(<span key="tail">{text.slice(cursor)}</span>);
  }

  return (
    <p className="text-sm text-slate-200 leading-relaxed whitespace-pre-wrap break-words">
      {nodes}
    </p>
  );
}

function RiskGauge({
  score,
  verdict,
  outOf100Label,
}: {
  score: number;
  verdict: ThreatVerdict;
  outOf100Label: string;
}) {
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const dashOffset = circumference - (clamped / 100) * circumference;
  const strokeColor =
    verdict === 'Potentially Fraudulent'
      ? '#FF2E63'
      : verdict === 'Suspicious'
        ? '#F59E0B'
        : '#00F0FF';

  return (
    <div className="relative w-28 h-28 flex items-center justify-center shrink-0">
      <svg className="w-28 h-28 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
        <circle
          cx="50"
          cy="50"
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.16)"
          strokeWidth="8"
        />
        <circle
          cx="50"
          cy="50"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{ transition: 'stroke-dashoffset 0.5s ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="font-mono text-2xl font-bold text-white tabular-nums leading-none">
          {clamped}
        </span>
        <span className="text-[10px] font-medium uppercase tracking-wider text-slate-400 mt-1">
          {outOf100Label}
        </span>
      </div>
    </div>
  );
}

export const AnalyzerWorkbench: React.FC<AnalyzerWorkbenchProps> = ({
  radarIndicators,
  language,
  onScanComplete,
  onJumpToSocialShield,
  onJumpToLinkKiller,
  onOpenPanicMode,
  sampleOpen,
  onToggleSample,
  sampleSectionRef,
  sharedInitialInput,
  onConsumeSharedInput,
  onOpenVerifyLedger,
}) => {
  const { t, tVerdict } = useLanguage();
  const [channel, setChannel] = useState<AnalysisChannel>('Auto');
  const [inputText, setInputText] = useState<string>('');
  const [uploadedFileName, setUploadedFileName] = useState<string>('');
  const [uploadedFileSize, setUploadedFileSize] = useState<number | undefined>(undefined);
  const [uploadedMediaBase64, setUploadedMediaBase64] = useState<string>('');
  const [uploadedMediaMime, setUploadedMediaMime] = useState<string>('');
  const [fileSha256, setFileSha256] = useState<string>('');
  const [rawFileSha256, setRawFileSha256] = useState<string>('');
  const [apkInspection, setApkInspection] = useState<ApkInspectionResult | null>(null);
  const [mediaMetadata, setMediaMetadata] = useState<MediaMetadataSummary | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [scanPhase, setScanPhase] = useState<'idle' | 'hashing' | 'triage' | 'complete'>('idle');
  const [scanStage, setScanStage] = useState<1 | 2 | 3 | 4>(1);
  const [scanDurationMs, setScanDurationMs] = useState<number | null>(null);
  const [scanElapsedMs, setScanElapsedMs] = useState<number>(0);
  const [errorMsg, setErrorMsg] = useState('');
  const [activeResult, setActiveResult] = useState<AnalyzedScanEntry | null>(null);
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);
  const [showJsonSchema, setShowJsonSchema] = useState(false);
  const [printModalOpen, setPrintModalOpen] = useState(false);
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [copiedJson, setCopiedJson] = useState(false);
  const [copiedDeepfakeAlert, setCopiedDeepfakeAlert] = useState(false);
  const [copiedChainBreaker, setCopiedChainBreaker] = useState(false);
  const [isSpeaking, setIsSpeaking] = useState(false);
  const [sharedNotice, setSharedNotice] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const resultsRef = useRef<HTMLDivElement | null>(null);
  const analyzingRef = useRef<boolean>(false);

  useEffect(() => {
    if (sharedInitialInput && sharedInitialInput.trim()) {
      setInputText(sharedInitialInput.trim());
      setSharedNotice(true);
      onConsumeSharedInput?.();
    }
  }, [sharedInitialInput, onConsumeSharedInput]);

  useEffect(() => {
    return () => {
      if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
        window.speechSynthesis.cancel();
      }
    };
  }, []);

  useEffect(() => {
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
      setIsSpeaking(false);
    }
  }, [language, activeResult?.id]);

  useEffect(() => {
    if (!isAnalyzing) {
      setScanElapsedMs(0);
      return;
    }
    const start = performance.now();
    setScanElapsedMs(100);
    const id = window.setInterval(() => {
      setScanElapsedMs(Math.round(performance.now() - start));
    }, 100);
    return () => window.clearInterval(id);
  }, [isAnalyzing]);

  const attachCryptographicSignatureAndQr = (entrySnapshot: AnalyzedScanEntry, fetchDna = false) => {
    const targetVerifyUrl = getVerifyUrl(entrySnapshot.ledgerId);
    const dnaPromise = fetchDna
      ? fetch('/api/scam-dna', { signal: AbortSignal.timeout(3500) })
          .then((r) => (r.ok ? r.json() : null))
          .then((d: { counts?: Record<string, number> } | null) =>
            d?.counts?.[entrySnapshot.scamCategory] ?? undefined
          )
          .catch(() => undefined)
      : Promise.resolve(entrySnapshot.scamDnaCount);

    void Promise.all([
      signVerdictOnServer({
        ledgerId: entrySnapshot.ledgerId,
        sha256: entrySnapshot.sha256,
        verdict: entrySnapshot.verdict,
        riskScore: entrySnapshot.riskScore,
        scamCategory: entrySnapshot.scamCategory,
        scamLabel: entrySnapshot.analysis.scamLabel,
        channel: entrySnapshot.channel,
        issuedAtIso: entrySnapshot.createdAt,
      }),
      generateQrDataUrl(targetVerifyUrl),
      dnaPromise,
    ]).then(([signed, qr, fetchedDnaCount]) => {
      setActiveResult((prev) => {
        if (!prev || prev.id !== entrySnapshot.id) return prev;
        return {
          ...prev,
          signatureB64u: signed?.signatureB64u || prev.signatureB64u,
          keyFingerprint: signed?.keyFingerprint || prev.keyFingerprint,
          verifyUrl: targetVerifyUrl,
          qrDataUrl: qr || prev.qrDataUrl,
          scamDnaCount: fetchedDnaCount ?? prev.scamDnaCount,
        };
      });
    });
  };

  const processSelectedFile = async (file: File) => {
    setErrorMsg('');
    setUploadedFileName(file.name);
    setUploadedFileSize(file.size);
    const { canonicalSha256, rawFileSha256: rawHash } = await computeCanonicalMediaSha256(file);
    setFileSha256(canonicalSha256);
    setRawFileSha256(rawHash);

    if (file.name.toLowerCase().endsWith('.apk')) {
      const apkRes = await inspectApkFile(file);
      setApkInspection(apkRes);
      setMediaMetadata(null);
      setUploadedMediaBase64('');
      setUploadedMediaMime('');
      setChannel('Media / APK');
    } else if (
      file.type.startsWith('image/') ||
      file.type.startsWith('audio/') ||
      file.type.startsWith('video/')
    ) {
      setApkInspection(null);
      const metaRes = await extractMediaMetadata(file);
      setMediaMetadata(metaRes);
      if (file.size > MAX_MEDIA_BYTES) {
        setUploadedMediaBase64('');
        setUploadedMediaMime('');
        setErrorMsg(t('scanner.errTooLarge'));
      } else {
        const reader = new FileReader();
        reader.onload = () => {
          if (typeof reader.result === 'string') {
            setUploadedMediaBase64(reader.result);
            setUploadedMediaMime(file.type);
          }
        };
        reader.readAsDataURL(file);
      }
      setChannel('Media / APK');
    } else {
      setApkInspection(null);
      setMediaMetadata(null);
      setUploadedMediaBase64('');
      setUploadedMediaMime('');
    }
    if (!inputText.trim()) {
      setInputText(`Inspecting uploaded file: ${file.name} (${Math.round(file.size / 1024)} KB)`);
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      await processSelectedFile(file);
    }
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      await processSelectedFile(file);
    }
  };

  const handleAnalyze = async (
    overrideText?: string,
    overrideChannel?: AnalysisChannel,
    overrideFileName?: string
  ) => {
    if (analyzingRef.current) return;
    const textToAnalyze = (overrideText ?? inputText).trim();
    const chosenChannel = overrideChannel ?? channel;
    const activeFileName = overrideFileName !== undefined ? overrideFileName : uploadedFileName;

    if (!textToAnalyze && !uploadedMediaBase64 && !fileSha256) {
      setErrorMsg(t('scanner.errEmpty'));
      return;
    }

    analyzingRef.current = true;
    setErrorMsg('');
    setIsAnalyzing(true);
    setScanPhase('hashing');
    setScanStage(1);
    setScanDurationMs(null);
    const startedAt = performance.now();

    try {
      const activeApkInspection = overrideFileName !== undefined ? null : apkInspection;
      const activeMediaMeta = overrideFileName !== undefined ? null : mediaMetadata;
      const activeRawFileSha = overrideFileName !== undefined ? '' : rawFileSha256;
      const activeFileSize = overrideFileName !== undefined ? undefined : uploadedFileSize;

      const deterministic = analyzeThreatDeterministic(textToAnalyze, chosenChannel, {
        fileName: activeFileName,
        radarIndicators,
        apkInspection: activeApkInspection,
        mediaMetadata: activeMediaMeta,
      });
      const upiParsed = parseUpiPaymentUri(textToAnalyze);

      const isFilePlaceholder = !textToAnalyze || textToAnalyze.startsWith('Inspecting uploaded file:');
      const computedHash = fileSha256
        ? isFilePlaceholder
          ? fileSha256
          : await computeSha256Text(`${fileSha256}:${textToAnalyze}`)
        : await computeSha256Text(textToAnalyze);
      setScanPhase('triage');
      setScanStage(2);
      const urls = deterministic.urlIndicators.map((u) => u.url);
      const scanId = `scan_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
      const createdAt = new Date().toISOString();
      const istTimestamp = formatIstTimestamp(createdAt);
      const ledgerId = formatCaseLedgerId(scanId, computedHash, createdAt);

      const isCleanAllowlisted =
        deterministic.urlIndicators.length > 0 &&
        deterministic.urlIndicators.every(
          (u) =>
            isAllowlistedHost(u.domain) &&
            !u.hasCredentialSpoofing &&
            !u.hasOpenRedirect &&
            !u.hasPunycodeOrHomoglyph &&
            !u.isCriticalSpoof &&
            !u.isIpHost &&
            !u.isShortener &&
            !u.brandImpersonation
        ) &&
        deterministic.breakdown.textScore === 0 &&
        deterministic.reasonsDetected.length === 0;

      // Fast Cross-Phone Shared Deterministic Cache Check (~0.05s)
      const cachedVerdict = await getCachedVerdictFirestore(computedHash);
      if (cachedVerdict) {
        const cachedScamId =
          cachedVerdict.scamCategory in RESOLUTION_BLUEPRINTS
            ? (cachedVerdict.scamCategory as ScamTaxonomyId)
            : deterministic.scamId;
        const cachedBlueprint = RESOLUTION_BLUEPRINTS[cachedScamId] || deterministic.resolutionBlueprint;
        const cachedAnalysis: DeterministicAnalysisResult = {
          ...deterministic,
          channelDetected: cachedVerdict.channelDetected,
          verdict: cachedVerdict.verdict,
          scamId: cachedScamId,
          scamLabel: cachedVerdict.scamLabel || cachedBlueprint.title,
          breakdown: {
            textScore: cachedVerdict.textScore,
            urlScore: cachedVerdict.urlScore,
            behaviorScore: cachedVerdict.behaviorScore,
            totalScore: cachedVerdict.riskScore,
          },
          reasonsDetected:
            cachedVerdict.reasons.length > 0 ? cachedVerdict.reasons : deterministic.reasonsDetected,
          resolutionBlueprint: cachedBlueprint,
        };
        const cachedDiagnostics: ExternalDiagnostics = {
          scamRadarCacheHit: true,
          scamRadarMatches: deterministic.radarMatches,
          safeBrowsingStatus: 'Verified via shared deterministic verdict ledger',
          virusTotalStatus: 'Verified via shared deterministic verdict ledger',
          whoisStatus: 'Verified via shared deterministic verdict ledger',
          hiveAiStatus: 'Verified via shared deterministic verdict ledger',
          realityDefenderStatus: 'Verified via shared deterministic verdict ledger',
        };
        const cachedSubsystems = buildSubsystemConfidenceMatrix({
          analysis: cachedAnalysis,
          hasMediaAttached: Boolean(uploadedMediaBase64 || activeFileName),
          mediaMime: uploadedMediaMime,
          diagnostics: cachedDiagnostics,
          aiStatusNote: cachedVerdict.aiStatusNote || 'Shared Deterministic Verdict Cache Hit (~0.05s)',
        });
        const cachedEntry: AnalyzedScanEntry = {
          id: scanId,
          ledgerId: cachedVerdict.ledgerId || ledgerId,
          channel: cachedVerdict.channelDetected,
          inputPreview: textToAnalyze.slice(0, 1200) || `File: ${activeFileName}`,
          verdict: cachedVerdict.verdict,
          riskScore: cachedVerdict.riskScore,
          scamCategory: cachedVerdict.scamCategory,
          sha256: computedHash,
          rawFileSha256: activeRawFileSha || undefined,
          reasons: cachedAnalysis.reasonsDetected.map(sanitizeSubsystemText),
          feedbackStatus: 'unreviewed',
          groundTruth: '',
          adminNote: '',
          devicePlatform: 'web',
          createdAt,
          istTimestamp,
          fileName: activeFileName || undefined,
          fileSizeBytes: activeFileSize,
          analysis: cachedAnalysis,
          aiStatusNote:
            cachedVerdict.aiStatusNote || 'Matched shared cross-device deterministic verdict cache.',
          safeBrowsingStatus: cachedDiagnostics.safeBrowsingStatus,
          aiSummary: cachedVerdict.language === language ? cachedVerdict.aiSummary : undefined,
          diagnostics: cachedDiagnostics,
          subsystems: cachedSubsystems,
          apkInspection: activeApkInspection,
          upiParsed,
          mediaMetadata: activeMediaMeta,
          cacheHit: true,
        };

        void fetch('/api/traffic/hit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ verdict: cachedVerdict.verdict }),
          keepalive: true,
        }).catch(() => {});
        trackScanEvent({
          verdict: cachedEntry.verdict,
          channel: cachedEntry.channel,
          cached: true,
        });

        setScanStage(4);
        setActiveResult(cachedEntry);
        attachCryptographicSignatureAndQr(cachedEntry, true);
        onScanComplete(cachedEntry);
        setScanDurationMs(Math.max(40, Math.round(performance.now() - startedAt)));
        setScanPhase('complete');
        setTimeout(() => {
          resultsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }, 40);
        return;
      }

      let aiStatusNote = 'Neural Semantic Triage active · Verifying domain & sandbox telemetry...';
      let safeBrowsingStatus = 'Inspecting web links & redirects...';
      let aiSummary: string | undefined;
      let detectedLanguage: string | undefined;
      let cacheHitFlag = false;
      let scamDnaCount: number | undefined;
      let finalResult = deterministic;
      let diagnostics: ExternalDiagnostics = {
        scamRadarCacheHit: false,
        scamRadarMatches: deterministic.radarMatches,
        safeBrowsingStatus: 'Checking link safety...',
        virusTotalStatus: 'Inspecting payload & binary signatures...',
        whoisStatus: 'Evaluating domain age & registrar records...',
        hiveAiStatus: uploadedMediaBase64
          ? 'Visual Artifact Core: sweeping frame signatures...'
          : 'Ready when screenshot/video is attached',
        realityDefenderStatus: uploadedMediaBase64
          ? 'Acoustic Frequency Guard: inspecting voice harmonics...'
          : 'Ready when audio clip is attached',
      };

      const initialSubsystems = buildSubsystemConfidenceMatrix({
        analysis: deterministic,
        hasMediaAttached: Boolean(uploadedMediaBase64 || activeFileName),
        mediaMime: uploadedMediaMime,
        diagnostics,
        aiStatusNote,
      });

      const instantEntry: AnalyzedScanEntry = {
        id: scanId,
        ledgerId,
        channel: deterministic.channelDetected,
        inputPreview: textToAnalyze.slice(0, 1200) || `File: ${activeFileName}`,
        verdict: deterministic.verdict,
        riskScore: deterministic.breakdown.totalScore,
        scamCategory: deterministic.scamId,
        sha256: computedHash,
        rawFileSha256: activeRawFileSha || undefined,
        reasons: deterministic.reasonsDetected.map(sanitizeSubsystemText),
        feedbackStatus: 'unreviewed',
        groundTruth: '',
        adminNote: '',
        devicePlatform: 'web',
        createdAt,
        istTimestamp,
        fileName: activeFileName || undefined,
        fileSizeBytes: activeFileSize,
        analysis: deterministic,
        aiStatusNote,
        safeBrowsingStatus,
        diagnostics,
        subsystems: initialSubsystems,
        apkInspection: activeApkInspection,
        upiParsed,
        mediaMetadata: activeMediaMeta,
      };
      setActiveResult(instantEntry);

      aiStatusNote = 'Neural Semantic Triage & local rules completed.';
      safeBrowsingStatus = 'Web & Sandbox Telemetry check complete.';
      setScanStage(3);

      try {
        const resp = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: AbortSignal.timeout(13500),
          body: JSON.stringify({
            content: textToAnalyze,
            channel: chosenChannel,
            urls,
            mediaBase64: uploadedMediaBase64 || undefined,
            mediaMimeType: uploadedMediaMime || undefined,
            fileName: activeFileName || undefined,
            fileSha256: activeRawFileSha || fileSha256 || undefined,
            cacheSha256: computedHash,
            language,
            uiLanguage: language,
          }),
        });
        if (resp.ok) {
          const data = (await resp.json()) as {
            scamRadarCacheHit?: boolean;
            cacheHit?: boolean;
            scamRadarMatches?: string[];
            aiStatus: string;
            aiStatusNote: string;
            safeBrowsing?: { flaggedUrls?: string[]; status?: string };
            virusTotal?: {
              checked: boolean;
              maliciousCount: number;
              suspiciousCount: number;
              totalEngines: number;
              flaggedUrls: string[];
              fileFlagged: boolean;
              status: string;
            };
            whois?: {
              checked: boolean;
              provider: string;
              domain: string | null;
              domainAgeDays: number | null;
              isFreshDomain: boolean;
              createdDate?: string | null;
              registrarName: string | null;
              abuseEmail: string | null;
              status: string;
            };
            hiveAi?: {
              checked: boolean;
              deepfakeScore: number | null;
              flagged: boolean;
              matchedClasses: string[];
              status: string;
            };
            realityDefender?: {
              checked: boolean;
              deepfakeScore: number | null;
              verdictStatus: string | null;
              flagged: boolean;
              status: string;
            };
            aiAssessment?: {
              verdict?: ThreatVerdict;
              scamId?: string;
              detectedLanguage?: string;
              aiRiskScore?: number;
              deepfakeProbability?: number;
              summary?: string;
              highlightedRiskyPhrases?: string[];
              detectedSignals?: string[];
              recommendedFirstAction?: string;
            } | null;
            scamDna?: {
              scamId?: string;
              count?: number;
            };
          };

          cacheHitFlag = Boolean(data.cacheHit || data.scamRadarCacheHit);
          if (typeof data.scamDna?.count === 'number') {
            scamDnaCount = data.scamDna.count;
          }
          aiStatusNote = sanitizeSubsystemText(data.aiStatusNote || aiStatusNote);
          safeBrowsingStatus = sanitizeSubsystemText(data.safeBrowsing?.status || safeBrowsingStatus);

          diagnostics = {
            scamRadarCacheHit: Boolean(data.scamRadarCacheHit || data.cacheHit),
            scamRadarMatches: data.scamRadarMatches || deterministic.radarMatches,
            safeBrowsingStatus: sanitizeSubsystemText(data.safeBrowsing?.status || 'Heuristic URL parser active'),
            virusTotalStatus: sanitizeSubsystemText(data.virusTotal?.status || 'Binary & APK heuristic rules active'),
            whoisStatus: sanitizeSubsystemText(data.whois?.status || 'Domain Intelligence Radar heuristic active'),
            whoisDomain: data.whois?.domain ?? null,
            whoisDomainAgeDays: data.whois?.domainAgeDays,
            whoisCreatedDate: data.whois?.createdDate ?? null,
            whoisRegistrarName: data.whois?.registrarName ?? null,
            whoisProvider: data.whois?.provider ? sanitizeSubsystemText(data.whois.provider) : undefined,
            whoisAbuseEmail: data.whois?.abuseEmail,
            hiveAiStatus: sanitizeSubsystemText(data.hiveAi?.status || 'Visual Artifact Core ready'),
            realityDefenderStatus: sanitizeSubsystemText(
              data.realityDefender?.status || 'Acoustic Frequency Guard ready'
            ),
          };

          const extraReasons: string[] = [];
          let boostedTextScore = finalResult.breakdown.textScore;
          let boostedUrlScore = finalResult.breakdown.urlScore;
          let boostedBehaviorScore = finalResult.breakdown.behaviorScore;
          let boostedTotal = finalResult.breakdown.totalScore;
          let nextVerdict: ThreatVerdict = finalResult.verdict;
          let nextScamId: ScamTaxonomyId = finalResult.scamId;

          if (data.scamRadarMatches?.length) {
            boostedBehaviorScore = Math.max(boostedBehaviorScore, 22);
            boostedTotal = Math.max(boostedTotal, 84);
            nextVerdict = 'Potentially Fraudulent';
            const msg = `Scam Radar verified match: ${data.scamRadarMatches.join(', ')}`;
            if (!finalResult.reasonsDetected.some((r) => r.includes(data.scamRadarMatches![0]))) {
              extraReasons.push(msg);
            }
          }

          if (data.safeBrowsing?.flaggedUrls?.length) {
            boostedUrlScore = 35;
            boostedTotal = Math.max(boostedTotal, 88);
            nextVerdict = 'Potentially Fraudulent';
            extraReasons.push(
              `Web & Sandbox Telemetry flagged malicious URL(s): ${data.safeBrowsing.flaggedUrls.join(', ')}`
            );
          }

          if (
            data.virusTotal &&
            (data.virusTotal.fileFlagged ||
              data.virusTotal.maliciousCount > 0 ||
              data.virusTotal.flaggedUrls.length > 0)
          ) {
            boostedBehaviorScore = 25;
            boostedUrlScore = Math.max(boostedUrlScore, 30);
            boostedTotal = Math.max(boostedTotal, 92);
            nextVerdict = 'Potentially Fraudulent';
            if (data.virusTotal.fileFlagged && nextScamId === 'benign_communication') {
              nextScamId = 'fake_loan_apk';
            }
            extraReasons.push(
              `Web & Sandbox Telemetry flagged ${data.virusTotal.maliciousCount} malicious / ${data.virusTotal.suspiciousCount} suspicious detection(s).`
            );
          }

          const hasCriticalUrlSpoof = finalResult.urlIndicators.some((u) => u.isCriticalSpoof);
          if (hasCriticalUrlSpoof && !isCleanAllowlisted) {
            boostedUrlScore = Math.max(boostedUrlScore, 35);
            boostedTotal = Math.max(boostedTotal, 85);
            nextVerdict = 'Potentially Fraudulent';
          }

          const hasShortener = finalResult.urlIndicators.some((u) => u.isShortener);
          if (hasShortener && !isCleanAllowlisted) {
            boostedUrlScore = Math.max(boostedUrlScore, 30);
            boostedBehaviorScore = Math.max(boostedBehaviorScore, 15);
            boostedTotal = Math.max(boostedTotal, 65);
            if (nextVerdict === 'Safe') nextVerdict = 'Suspicious';
          }

          // Hard Veto: freshly registered domain (<30 days, non-allowlisted) => minimum 65/100 (Suspicious)
          if (data.whois?.isFreshDomain && !isCleanAllowlisted) {
            boostedUrlScore = Math.max(boostedUrlScore, Math.min(35, boostedUrlScore + 25));
            boostedBehaviorScore = Math.max(boostedBehaviorScore, 15);
            boostedTotal = Math.max(boostedTotal, 65);
            if (boostedTotal >= 75) {
              nextVerdict = 'Potentially Fraudulent';
            } else if (nextVerdict === 'Safe') {
              nextVerdict = 'Suspicious';
            }
            extraReasons.push(
              `Domain Intelligence Radar Hard Veto: freshly registered domain (${data.whois.domainAgeDays} days old${data.whois.createdDate ? `, created ${data.whois.createdDate.slice(0, 10)}` : ''}${data.whois.registrarName ? `, registrar ${data.whois.registrarName}` : ''}${data.whois.abuseEmail ? `; abuse contact ${data.whois.abuseEmail}` : ''}).`
            );
          }

          if (data.hiveAi?.flagged) {
            boostedBehaviorScore = 25;
            boostedTotal = Math.max(boostedTotal, 90);
            nextVerdict = 'Potentially Fraudulent';
            if (nextScamId !== 'voice_clone_digital_arrest') {
              nextScamId = 'deepfake_sextortion';
            }
            extraReasons.push(
              `Visual Artifact Core synthetic/deepfake score ${data.hiveAi.deepfakeScore}% (${data.hiveAi.matchedClasses.join(', ') || 'AI manipulated'}).`
            );
          }

          if (data.realityDefender?.flagged) {
            boostedBehaviorScore = 25;
            boostedTotal = Math.max(boostedTotal, 90);
            nextVerdict = 'Potentially Fraudulent';
            if (nextScamId !== 'voice_clone_digital_arrest') {
              nextScamId = 'deepfake_sextortion';
            }
            extraReasons.push(
              `Acoustic Frequency Guard flagged media as ${data.realityDefender.verdictStatus || 'MANIPULATED'}${data.realityDefender.deepfakeScore !== null ? ` (${data.realityDefender.deepfakeScore}%)` : ''}.`
            );
          }

          let nextBlueprint = RESOLUTION_BLUEPRINTS[nextScamId] || finalResult.resolutionBlueprint;
          const mergedHighlights: HighlightedPhrase[] = [...finalResult.highlightedPhrases];
          const mergedReasons = [...extraReasons, ...finalResult.reasonsDetected].map(sanitizeSubsystemText);

          if (data.aiAssessment) {
            const ai = data.aiAssessment;
            if (ai.detectedLanguage) {
              detectedLanguage = ai.detectedLanguage;
            }

            if (ai.summary) {
              aiSummary = sanitizeSubsystemText(ai.summary);
              if (
                typeof ai.deepfakeProbability === 'number' &&
                ai.deepfakeProbability >= 75 &&
                uploadedMediaBase64
              ) {
                aiSummary = `${aiSummary} (Synthetic media probability: ${ai.deepfakeProbability}%)`;
              }
            }

            if (!isCleanAllowlisted) {
              if (Array.isArray(ai.highlightedRiskyPhrases) && textToAnalyze) {
                const lowerPreview = textToAnalyze.toLowerCase();
                for (const rawPhrase of ai.highlightedRiskyPhrases) {
                  if (typeof rawPhrase !== 'string') continue;
                  const cleanPhrase = rawPhrase.trim();
                  if (cleanPhrase.length < 2) continue;
                  const start = lowerPreview.indexOf(cleanPhrase.toLowerCase());
                  if (start < 0) continue;
                  const end = start + cleanPhrase.length;
                  const overlaps = mergedHighlights.some((h) => !(end <= h.start || start >= h.end));
                  if (!overlaps) {
                    mergedHighlights.push({
                      phrase: textToAnalyze.slice(start, end),
                      category: 'Neural Semantic Risk Phrase',
                      weight: 25,
                      start,
                      end,
                    });
                  }
                }
              }

              if (Array.isArray(ai.detectedSignals)) {
                for (const sig of ai.detectedSignals) {
                  const cleanSig = typeof sig === 'string' ? sanitizeSubsystemText(sig.trim()) : '';
                  if (cleanSig && !mergedReasons.includes(cleanSig)) {
                    mergedReasons.push(cleanSig);
                  }
                }
              }

              const aiScore =
                typeof ai.aiRiskScore === 'number'
                  ? Math.max(0, Math.min(100, Math.round(ai.aiRiskScore)))
                  : 0;
              boostedTotal = Math.max(boostedTotal, aiScore);
              if (aiScore > finalResult.breakdown.totalScore) {
                boostedTextScore = Math.max(boostedTextScore, Math.min(60, Math.round(aiScore * 0.6)));
              }

              if (boostedTotal >= 75 || ai.verdict === 'Potentially Fraudulent') {
                boostedTotal = Math.max(boostedTotal, 75);
                nextVerdict = 'Potentially Fraudulent';
              } else if ((boostedTotal >= 28 || ai.verdict === 'Suspicious') && nextVerdict === 'Safe') {
                nextVerdict = 'Suspicious';
              }

              if (
                ai.scamId &&
                ai.scamId !== 'benign_communication' &&
                ai.scamId in RESOLUTION_BLUEPRINTS &&
                (nextScamId === 'benign_communication' || aiScore > finalResult.breakdown.totalScore)
              ) {
                nextScamId = ai.scamId as ScamTaxonomyId;
                nextBlueprint = { ...RESOLUTION_BLUEPRINTS[nextScamId] };
              }
            }
          }

          if (isCleanAllowlisted) {
            nextVerdict = 'Safe';
            nextScamId = 'benign_communication';
            nextBlueprint = { ...RESOLUTION_BLUEPRINTS.benign_communication };
            boostedTextScore = 0;
            boostedUrlScore = 0;
            boostedBehaviorScore = 0;
            boostedTotal = Math.min(8, boostedTotal);
          }

          const nextUrgency =
            nextVerdict === 'Safe'
              ? 'LOW'
              : nextBlueprint.urgency_level === 'CRITICAL' || boostedTotal >= 85
                ? 'CRITICAL'
                : boostedTotal >= 65
                  ? 'HIGH'
                  : nextBlueprint.urgency_level;

          finalResult = {
            ...finalResult,
            verdict: nextVerdict,
            scamId: nextScamId,
            scamLabel: nextBlueprint.title,
            breakdown: {
              textScore: boostedTextScore,
              urlScore: boostedUrlScore,
              behaviorScore: boostedBehaviorScore,
              totalScore: Math.min(100, boostedTotal),
            },
            highlightedPhrases: mergedHighlights.sort((a, b) => a.start - b.start),
            reasonsDetected: mergedReasons,
            resolutionBlueprint: {
              ...nextBlueprint,
              urgency_level: nextUrgency,
            },
          };
        } else {
          aiStatusNote = `Live sandbox returned HTTP ${resp.status}; deterministic rules completed triage.`;
        }
      } catch {
        aiStatusNote = 'Offline deterministic rules engine completed triage.';
      }

      setScanStage(4);
      const subsystems = buildSubsystemConfidenceMatrix({
        analysis: finalResult,
        hasMediaAttached: Boolean(uploadedMediaBase64 || activeFileName),
        mediaMime: uploadedMediaMime,
        diagnostics,
        aiStatusNote,
      });

      const entry: AnalyzedScanEntry = {
        id: scanId,
        ledgerId,
        channel: finalResult.channelDetected,
        inputPreview: textToAnalyze.slice(0, 1200) || `File: ${activeFileName}`,
        verdict: finalResult.verdict,
        riskScore: finalResult.breakdown.totalScore,
        scamCategory: finalResult.scamId,
        sha256: computedHash,
        rawFileSha256: activeRawFileSha || undefined,
        reasons: finalResult.reasonsDetected.map(sanitizeSubsystemText),
        feedbackStatus: 'unreviewed',
        groundTruth: '',
        adminNote: '',
        devicePlatform: 'web',
        createdAt,
        istTimestamp,
        fileName: activeFileName || undefined,
        fileSizeBytes: activeFileSize,
        analysis: finalResult,
        aiStatusNote,
        safeBrowsingStatus,
        aiSummary,
        detectedLanguage,
        diagnostics,
        subsystems,
        apkInspection: activeApkInspection,
        upiParsed,
        mediaMetadata: activeMediaMeta,
        cacheHit: cacheHitFlag,
        scamDnaCount,
      };

      void saveCachedVerdictFirestore({
        sha256: computedHash,
        ledgerId,
        verdict: entry.verdict,
        riskScore: entry.riskScore,
        textScore: entry.analysis.breakdown.textScore,
        urlScore: entry.analysis.breakdown.urlScore,
        behaviorScore: entry.analysis.breakdown.behaviorScore,
        scamCategory: entry.scamCategory,
        scamLabel: entry.analysis.scamLabel,
        channelDetected: entry.channel,
        reasons: entry.reasons,
        aiSummary: entry.aiSummary,
        aiStatusNote: entry.aiStatusNote,
        language,
      });

      trackScanEvent({
        verdict: entry.verdict,
        channel: entry.channel,
        cached: cacheHitFlag,
      });

      setActiveResult(entry);
      attachCryptographicSignatureAndQr(entry, typeof scamDnaCount !== 'number');
      onScanComplete(entry);
      setScanDurationMs(Math.max(120, Math.round(performance.now() - startedAt)));
      setScanPhase('complete');
      setTimeout(() => {
        resultsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 60);
    } finally {
      analyzingRef.current = false;
      setIsAnalyzing(false);
    }
  };

  const handleReadVerdictAloud = () => {
    if (!activeResult || typeof window === 'undefined' || !('speechSynthesis' in window)) return;
    if (isSpeaking) {
      window.speechSynthesis.cancel();
      setIsSpeaking(false);
      return;
    }
    window.speechSynthesis.cancel();
    const localizedSummary = getLocalizedVerdictSummary(
      activeResult.analysis,
      language,
      activeResult.aiSummary
    );
    const firstAction = activeResult.analysis.resolutionBlueprint.self_solve_actions[0]?.action_name || '';
    const msg = `${tVerdict(activeResult.verdict)}. ${activeResult.riskScore} / 100. ${localizedSummary} ${firstAction}.`;
    const utter = new SpeechSynthesisUtterance(msg);
    utter.lang = LANGUAGE_LABELS[language].speechLang;
    utter.rate = 0.95;
    utter.onend = () => setIsSpeaking(false);
    utter.onerror = () => setIsSpeaking(false);
    setIsSpeaking(true);
    window.speechSynthesis.speak(utter);
  };

  const handleDownloadWhatsAppCard = async () => {
    if (!activeResult) return;
    const summaryText = getLocalizedVerdictSummary(
      activeResult.analysis,
      language,
      activeResult.aiSummary
    );
    const verifyHref = activeResult.verifyUrl || getVerifyUrl(activeResult.ledgerId);
    const pngData = await drawWhatsAppWarningCardPng({
      ledgerId: activeResult.ledgerId,
      verdictLabel: tVerdict(activeResult.verdict),
      scamLabel: activeResult.analysis.scamLabel,
      riskScore: activeResult.riskScore,
      summary: summaryText,
      verifyUrl: verifyHref,
      qrDataUrl: activeResult.qrDataUrl,
    });
    if (!pngData) return;
    const link = document.createElement('a');
    link.href = pngData;
    link.download = `Veridex-Alert-${activeResult.ledgerId}.png`;
    link.click();
  };

  const buildTapActionCards = (entry: AnalyzedScanEntry) => {
    const scamId = entry.analysis.scamId;
    const blueprintActions = entry.analysis.resolutionBlueprint.self_solve_actions.slice(0, 2);

    type ActionCard = {
      id: string;
      title: string;
      instruction: string;
      ctaLabel: string;
      kind: 'tel' | 'url' | 'fn' | 'copy';
      href?: string;
      onClick?: () => void;
      accent: 'crimson' | 'cyan' | 'neutral';
    };

    const cards: ActionCard[] = [];

    if (entry.verdict !== 'Safe') {
      if (scamId === 'upi_phishing_bank_fraud' || scamId === 'fake_ecommerce_crypto_task' || entry.riskScore >= 75) {
        cards.push({
          id: 'call-1930',
          title: t('scanner.cardCall1930Title'),
          instruction: t('scanner.cardCall1930Desc'),
          ctaLabel: t('scanner.cardCall1930Cta'),
          kind: 'tel',
          href: 'tel:1930',
          accent: 'crimson',
        });
      }

      if (scamId === 'voice_clone_digital_arrest') {
        cards.push({
          id: 'report-chakshu',
          title: t('scanner.cardChakshuTitle'),
          instruction: t('scanner.cardChakshuDesc'),
          ctaLabel: t('scanner.cardChakshuCta'),
          kind: 'url',
          href: 'https://sancharsaathi.gov.in/sfc/',
          accent: 'cyan',
        });
        cards.push({
          id: 'panic-guide',
          title: t('scanner.cardPanicTitle'),
          instruction: t('scanner.cardPanicDesc'),
          ctaLabel: t('scanner.cardPanicCta'),
          kind: 'fn',
          onClick: onOpenPanicMode,
          accent: 'crimson',
        });
      } else if (scamId === 'upi_phishing_bank_fraud') {
        cards.push({
          id: 'bank-freeze',
          title: t('scanner.cardBankFreezeTitle'),
          instruction: t('scanner.cardBankFreezeDesc'),
          ctaLabel: t('scanner.cardBankFreezeCta'),
          kind: 'fn',
          onClick: onJumpToLinkKiller,
          accent: 'cyan',
        });
      } else if (scamId === 'viral_whatsapp_referral') {
        cards.push({
          id: 'report-chakshu',
          title: t('scanner.cardChakshuTitle'),
          instruction: t('scanner.cardChakshuDesc'),
          ctaLabel: t('scanner.cardChakshuCta'),
          kind: 'url',
          href: 'https://sancharsaathi.gov.in/sfc/',
          accent: 'cyan',
        });
        cards.push({
          id: 'chain-breaker',
          title: t('scanner.cardChainBreakerTitle'),
          instruction: copiedChainBreaker
            ? t('scanner.cardChainBreakerCopied')
            : t('scanner.cardChainBreakerDesc'),
          ctaLabel: copiedChainBreaker ? t('scanner.cardCopiedWarning') : t('scanner.cardCopyWarning'),
          kind: 'copy',
          onClick: () => {
            navigator.clipboard.writeText(
              'WARNING: Do NOT click or forward this link. It is a viral phishing scam. Official offers never ask you to forward to 10 groups.\nಎಚ್ಚರಿಕೆ: ಈ ಲಿಂಕ್ ಅನ್ನು ಕ್ಲಿಕ್ ಅಥವಾ ಫಾರ್ವರ್ಡ್ ಮಾಡಬೇಡಿ. ಇದು ನಕಲಿ ಫಿಶಿಂಗ್ ಲಿಂಕ್ ಆಗಿದೆ.'
            );
            setCopiedChainBreaker(true);
            setTimeout(() => setCopiedChainBreaker(false), 1800);
          },
          accent: 'neutral',
        });
      } else if (scamId === 'social_impersonation_clone' || scamId === 'account_takeover_ghostpairing') {
        cards.push({
          id: 'official-recovery',
          title: t('scanner.cardSocialTitle'),
          instruction: t('scanner.cardSocialDesc'),
          ctaLabel: t('scanner.cardSocialCta'),
          kind: 'fn',
          onClick: onJumpToSocialShield,
          accent: 'cyan',
        });
      } else if (scamId === 'deepfake_sextortion') {
        cards.push({
          id: 'stopncii',
          title: t('scanner.cardStopNciiTitle'),
          instruction: t('scanner.cardStopNciiDesc'),
          ctaLabel: t('scanner.cardStopNciiCta'),
          kind: 'url',
          href: 'https://stopncii.org/',
          accent: 'cyan',
        });
      }
    }

    for (const act of blueprintActions) {
      if (cards.length >= 3) break;
      if (cards.some((c) => c.href === act.tool_url || c.title === act.action_name)) continue;
      cards.push({
        id: `bp-${act.step}`,
        title: act.action_name,
        instruction: act.description,
        ctaLabel: t('scanner.openTool'),
        kind: 'url',
        href: act.tool_url,
        accent: 'neutral',
      });
    }

    if (cards.length === 0) {
      cards.push({
        id: 'safe-check',
        title: t('scanner.cardSafeTitle'),
        instruction: t('scanner.cardSafeDesc'),
        ctaLabel: t('scanner.cardSafeCta'),
        kind: 'fn',
        onClick: () => setShowTechnicalDetails(true),
        accent: 'cyan',
      });
    }

    return cards.slice(0, 3);
  };

  const buildIncidentSummaryText = (entry: AnalyzedScanEntry) =>
    [
      `VERIDEX SHIELD INCIDENT REPORT (${entry.id})`,
      `Timestamp (UTC): ${entry.createdAt}`,
      `Verdict: ${entry.verdict} (${entry.riskScore}/100 · Urgency: ${entry.analysis.resolutionBlueprint.urgency_level})`,
      `Threat Category: ${entry.analysis.scamLabel}`,
      `Channel: ${entry.channel}`,
      `Evidence SHA-256: ${entry.sha256}`,
      `Reasons: ${entry.reasons.join(' | ')}`,
      `Recommended Portal: ${entry.analysis.resolutionBlueprint.govt_escalation.portal_name} (${entry.analysis.resolutionBlueprint.govt_escalation.portal_url})`,
      `Submitted Snippet: ${entry.inputPreview.slice(0, 320)}`,
    ].join('\n');

  const localizedSummary = activeResult
    ? getLocalizedVerdictSummary(activeResult.analysis, language, activeResult.aiSummary)
    : '';

  return (
    <div className="space-y-8">
      {/* Centered Hero Scanner Card (Zero Wall-of-Text) */}
      <section className="max-w-4xl mx-auto pt-2 sm:pt-4 space-y-3">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`hud-card-elevated rounded-2xl p-5 sm:p-8 space-y-5 transition-all ${
            isDragging ? 'border-[#00F0FF] shadow-[0_0_28px_rgba(0,240,255,0.2)]' : ''
          }`}
        >
          <div className="text-center space-y-2 max-w-2xl mx-auto">
            <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-white">
              {t('scanner.heroTitle')}
            </h1>
          </div>

          {/* Unified Smart Input Box */}
          <div className="space-y-3">
            {sharedNotice && (
              <div className="flex items-center justify-between gap-2 rounded-xl border border-[#00F0FF]/40 bg-[#00F0FF]/10 px-3.5 py-2 text-xs text-[#00F0FF]">
                <span>{t('scanner.waShareReady')}</span>
                <button
                  type="button"
                  onClick={() => setSharedNotice(false)}
                  aria-label="Dismiss shared text notice"
                  className="rounded p-0.5 hover:bg-white/10"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
            )}
            <div className="relative">
              <textarea
                id="veridex-input"
                rows={4}
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                placeholder={t('scanner.placeholder')}
                className="w-full rounded-xl hud-input px-4 py-3.5 text-sm text-slate-100 placeholder:text-slate-500 resize-y"
              />
            </div>

            {/* Drag & Drop / File Attachment Bar */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed border-white/15 bg-[#060B19]/60 px-4 py-2.5">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-2 text-xs font-medium text-slate-300 hover:text-[#00F0FF] transition-colors text-left"
              >
                <Upload className="w-4 h-4 text-[#00F0FF] shrink-0" aria-hidden="true" />
                <span>
                  {uploadedFileName
                    ? t('scanner.attachedFile', { name: uploadedFileName })
                    : t('scanner.attachDefault')}
                </span>
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*,audio/*,video/*,.apk"
                onChange={handleFileUpload}
                className="sr-only"
              />
              {uploadedFileName && (
                <button
                  type="button"
                  onClick={() => {
                    setUploadedFileName('');
                    setUploadedFileSize(undefined);
                    setUploadedMediaBase64('');
                    setUploadedMediaMime('');
                    setFileSha256('');
                    setRawFileSha256('');
                    setApkInspection(null);
                    setMediaMetadata(null);
                    setChannel('Auto');
                  }}
                  className="inline-flex min-h-[36px] items-center gap-1 text-xs text-slate-400 hover:text-[#FF2E63]"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{t('scanner.remove')}</span>
                </button>
              )}
            </div>

            {errorMsg && (
              <p role="alert" className="text-xs font-medium text-[#FF8AA8]">
                {errorMsg}
              </p>
            )}

            {/* 4 Compact One-Click Demo Chips + Bold Primary CTA */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-medium text-slate-400 mr-1">{t('scanner.testExample')}</span>
                {HERO_DEMO_CHIPS.map(({ id, key }) => {
                  const preset = SAMPLE_PRESETS.find((p) => p.id === id);
                  if (!preset) return null;
                  return (
                    <button
                      key={id}
                      type="button"
                      disabled={isAnalyzing}
                      onClick={() => {
                        const demoFile = preset.channel === 'Media / APK' ? 'Airtel_Gift.apk' : '';
                        setChannel(preset.channel);
                        setInputText(preset.content);
                        setUploadedFileName(demoFile);
                        setUploadedFileSize(undefined);
                        setUploadedMediaBase64('');
                        setUploadedMediaMime('');
                        setFileSha256('');
                        setRawFileSha256('');
                        setApkInspection(null);
                        setMediaMetadata(null);
                        handleAnalyze(preset.content, preset.channel, demoFile);
                      }}
                      className="rounded-full border border-white/12 bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-[#00F0FF]/50 hover:text-[#00F0FF] disabled:opacity-50 transition-colors whitespace-nowrap"
                    >
                      {t(key)}
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                disabled={isAnalyzing}
                onClick={() => handleAnalyze()}
                className={`inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl px-6 py-3 text-sm font-bold transition-all whitespace-nowrap shrink-0 ${
                  isAnalyzing
                    ? 'bg-[#00F0FF]/85 text-[#060B19] ring-2 ring-[#00F0FF]/50 shadow-[0_0_24px_rgba(0,240,255,0.4)] cursor-wait'
                    : 'bg-[#00F0FF] text-[#060B19] hover:bg-[#47f4ff] shadow-[0_0_20px_rgba(0,240,255,0.22)]'
                }`}
              >
                {isAnalyzing ? (
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                ) : (
                  <ScanSearch className="w-4 h-4" aria-hidden="true" />
                )}
                <span>{isAnalyzing ? t('scanner.checking') : t('scanner.checkNow')}</span>
              </button>
            </div>

            {/* Immediate In-Card 4-Stage Forensic Stepper (Always visible above mobile fold) */}
            {isAnalyzing ? (
              <div
                role="status"
                aria-live="polite"
                className="rounded-xl border border-[#00F0FF]/40 bg-[#061328]/90 px-3.5 py-2.5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="inline-flex items-center gap-2 font-semibold text-[#00F0FF]">
                    <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
                    <span>
                      {scanStage === 1
                        ? t('scanner.stage1Title')
                        : scanStage === 2
                          ? t('scanner.stage2Title')
                          : scanStage === 3
                            ? t('scanner.stage3Title')
                            : t('scanner.stage4Title')}
                    </span>
                  </span>
                  <span className="font-mono text-[11px] font-bold text-[#00F0FF] tabular-nums shrink-0">
                    {(scanElapsedMs / 1000).toFixed(1)}s
                  </span>
                </div>
                <div className="h-1.5 w-full rounded-full bg-white/10 overflow-hidden">
                  <div className="h-full w-2/5 rounded-full bg-gradient-to-r from-[#00F0FF]/20 via-[#00F0FF] to-emerald-400 animate-scan-sweep" />
                </div>
              </div>
            ) : scanPhase === 'complete' && activeResult ? (
              <div
                role="status"
                aria-live="polite"
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-400/40 bg-emerald-500/12 px-3.5 py-2 text-xs"
              >
                <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-300">
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>
                    {t('scanner.checkFinished')}
                    {scanDurationMs ? ` ${t('scanner.inSeconds', { sec: (scanDurationMs / 1000).toFixed(1) })}` : ''}
                  </span>
                </span>
                <span className="font-mono text-[11px] font-semibold text-emerald-200">
                  {activeResult.ledgerId} · {tVerdict(activeResult.verdict).toUpperCase()}
                </span>
              </div>
            ) : null}
          </div>
        </div>

        {/* Subtle Single Trust Line */}
        <p className="text-center text-xs text-slate-400">
          {t('scanner.trustLine')}
        </p>
      </section>

      {/* Detailed 4-Stage Real-Time Forensic Progress Stepper */}
      {isAnalyzing && (
        <section
          aria-label="Real-Time Forensic Scan Pipeline"
          className="max-w-5xl mx-auto hud-card-elevated rounded-2xl p-4 sm:p-5 border border-[#00F0FF]/45 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Loader2 className="w-5 h-5 text-[#00F0FF] animate-spin shrink-0" aria-hidden="true" />
              <div>
                <div className="text-sm font-bold text-white">{t('scanner.runningTitle')}</div>
                <div className="text-xs text-slate-300">
                  {scanStage === 1
                    ? t('scanner.stage1Title')
                    : scanStage === 2
                      ? t('scanner.stage2Title')
                      : scanStage === 3
                        ? t('scanner.stage3Title')
                        : t('scanner.stage4Title')}
                </div>
              </div>
            </div>
            <span className="rounded-full border border-[#00F0FF]/40 bg-[#00F0FF]/12 px-3 py-1 text-[11px] font-mono font-semibold text-[#00F0FF] tabular-nums animate-pulse">
              STAGE {scanStage}/4 · {(scanElapsedMs / 1000).toFixed(1)}s
            </span>
          </div>

          <div className="h-2 w-full rounded-full bg-white/10 overflow-hidden">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#00F0FF] to-emerald-400 transition-all duration-300"
              style={{ width: `${scanStage * 25}%` }}
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-[11px]">
            {(
              [
                { stage: 1, label: t('scanner.stage1Title') },
                { stage: 2, label: t('scanner.stage2Title') },
                { stage: 3, label: t('scanner.stage3Title') },
                { stage: 4, label: t('scanner.stage4Title') },
              ] as const
            ).map((stepItem) => {
              const done = scanStage > stepItem.stage;
              const active = scanStage === stepItem.stage;
              return (
                <div
                  key={stepItem.stage}
                  className={`flex items-center gap-2 rounded-lg border px-3 py-2 font-medium transition-colors ${
                    done
                      ? 'border-emerald-400/35 bg-emerald-500/10 text-emerald-300'
                      : active
                        ? 'border-[#00F0FF]/45 bg-[#00F0FF]/12 text-[#00F0FF]'
                        : 'border-white/10 bg-white/[0.03] text-slate-400'
                  }`}
                >
                  {done ? (
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-emerald-400" aria-hidden="true" />
                  ) : active ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0 text-[#00F0FF]" aria-hidden="true" />
                  ) : (
                    <span className="w-3.5 h-3.5 rounded-full border border-slate-600 shrink-0" aria-hidden="true" />
                  )}
                  <span className="truncate">{stepItem.label}</span>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Progressive 3-Card Results View (Shown After Scanning) */}
      {activeResult && (
        <div
          ref={resultsRef}
          className={`max-w-5xl mx-auto space-y-5 scroll-mt-32 sm:scroll-mt-24 transition-opacity duration-200 ${
            isAnalyzing ? 'opacity-60 pointer-events-none' : 'opacity-100'
          }`}
        >
          {!isAnalyzing && scanPhase === 'complete' && (
            <div
              role="status"
              aria-live="polite"
              className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-400/35 bg-emerald-500/10 px-4 py-2.5 text-xs"
            >
              <div className="flex items-center gap-2 font-semibold text-emerald-300">
                <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>
                  {t('scanner.allChecksFinished')}
                  {scanDurationMs ? ` ${t('scanner.inSeconds', { sec: (scanDurationMs / 1000).toFixed(1) })}` : ''}
                </span>
              </div>
              <span className="font-mono text-[11px] text-emerald-200/90">
                {t('scanner.donePrefix')} · {tVerdict(activeResult.verdict).toUpperCase()}
              </span>
            </div>
          )}
          {/* Card A: Clear Verdict Card */}
          <section
            aria-label="Scan Verdict"
            className={`hud-card rounded-2xl p-5 sm:p-6 space-y-5 ${
              activeResult.verdict === 'Potentially Fraudulent'
                ? 'border-[#FF2E63]/45 bg-[#1B0B1A]/75'
                : activeResult.verdict === 'Suspicious'
                  ? 'border-amber-400/40 bg-amber-950/20'
                  : 'border-[#00F0FF]/40 bg-[#071D2B]/70'
            }`}
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-5">
              <div className="flex items-center gap-4 sm:gap-5 min-w-0">
                <RiskGauge
                  score={activeResult.riskScore}
                  verdict={activeResult.verdict}
                  outOf100Label={t('scanner.outOf100')}
                />

                <div className="min-w-0 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span
                      className={`inline-flex items-center gap-1.5 font-bold uppercase tracking-wider ${
                        activeResult.verdict === 'Potentially Fraudulent'
                          ? 'text-[#FF2E63]'
                          : activeResult.verdict === 'Suspicious'
                            ? 'text-amber-400'
                            : 'text-[#00F0FF]'
                      }`}
                    >
                      {activeResult.verdict === 'Potentially Fraudulent' ? (
                        <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                      ) : activeResult.verdict === 'Suspicious' ? (
                        <AlertTriangle className="w-4 h-4" aria-hidden="true" />
                      ) : (
                        <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                      )}
                      {tVerdict(activeResult.verdict)}
                    </span>
                    <span className="text-slate-500">·</span>
                    <span className="text-slate-300 font-medium">{activeResult.analysis.scamLabel}</span>
                    {activeResult.detectedLanguage && (
                      <>
                        <span className="text-slate-500">·</span>
                        <span className="text-slate-400">{activeResult.detectedLanguage}</span>
                      </>
                    )}
                  </div>

                  <p className="text-sm sm:text-base text-slate-100 leading-relaxed max-w-2xl">
                    {localizedSummary}
                  </p>

                  {/* Scam DNA Pattern Match & Anonymized Hit Count */}
                  {(activeResult.verdict !== 'Safe' || (activeResult.scamDnaCount && activeResult.scamDnaCount > 0)) && (
                    <div className="inline-flex flex-wrap items-center gap-2 rounded-lg border border-white/12 bg-white/[0.04] px-3 py-1.5 text-xs text-slate-200">
                      <Dna className="w-3.5 h-3.5 text-[#00F0FF] shrink-0" aria-hidden="true" />
                      <span className="font-bold text-[#00F0FF]">{t('dna.label')}:</span>
                      <span>
                        {t('dna.matchesCampaign', { campaign: activeResult.analysis.scamLabel })}
                      </span>
                      {typeof activeResult.scamDnaCount === 'number' && activeResult.scamDnaCount > 0 && (
                        <>
                          <span className="text-slate-500">·</span>
                          <span className="font-mono text-[11px] text-slate-300 tabular-nums">
                            {t('dna.reportsLogged', { count: activeResult.scamDnaCount })}
                          </span>
                        </>
                      )}
                    </div>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap sm:flex-col items-stretch sm:items-end gap-2 shrink-0 self-start sm:self-center w-full sm:w-auto">
                {/* Big Elder-Friendly 1-Tap Speak Mode Button */}
                <button
                  type="button"
                  onClick={handleReadVerdictAloud}
                  title={t('speak.elderHint')}
                  className={`inline-flex min-h-[48px] items-center justify-center gap-2 rounded-xl border px-4 py-2.5 text-xs sm:text-sm font-bold transition-all whitespace-nowrap ${
                    isSpeaking
                      ? 'border-[#FF2E63] bg-[#FF2E63]/20 text-white shadow-[0_0_16px_rgba(255,46,99,0.3)]'
                      : 'border-[#00F0FF]/55 bg-[#00F0FF]/14 text-[#00F0FF] hover:bg-[#00F0FF]/24'
                  }`}
                >
                  {isSpeaking ? (
                    <VolumeX className="w-5 h-5 shrink-0" aria-hidden="true" />
                  ) : (
                    <Volume2 className="w-5 h-5 shrink-0" aria-hidden="true" />
                  )}
                  <span>
                    {isSpeaking
                      ? t('speak.stopSpeaking')
                      : t('speak.tapToListen', { lang: LANGUAGE_LABELS[language].name })}
                  </span>
                </button>

                {activeResult.verdict !== 'Safe' && (
                  <>
                    <a
                      href={`https://wa.me/?text=${encodeURIComponent(
                        `VERIDEX SHIELD ALERT (${activeResult.ledgerId}): "${tVerdict(
                          activeResult.verdict
                        )}" — ${activeResult.analysis.scamLabel} (Risk ${
                          activeResult.riskScore
                        }/100).\n\n${localizedSummary}\n\nDo NOT click the link, share any OTP, or send money.${
                          activeResult.verifyUrl ? `\nVerify report: ${activeResult.verifyUrl}` : ''
                        }`
                      )}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-xs font-bold text-white hover:bg-emerald-500 transition-colors shadow-[0_0_16px_rgba(16,185,129,0.28)] whitespace-nowrap"
                    >
                      <MessageCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
                      <span>{t('scanner.warnWhatsapp')}</span>
                    </a>
                    <button
                      type="button"
                      onClick={handleDownloadWhatsAppCard}
                      className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl border border-emerald-400/40 bg-emerald-500/10 px-3 py-2 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/20 transition-colors whitespace-nowrap"
                    >
                      <ImageDown className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>{t('scanner.downloadWarningCard')}</span>
                    </button>
                  </>
                )}
              </div>
            </div>

            {/* Link X-Ray Animated Destination Inspector */}
            <LinkXRayCard
              urlIndicators={activeResult.analysis.urlIndicators}
              upiParsed={activeResult.upiParsed}
            />

            {/* Compact 10s Visual Scam Rewind Playback */}
            {activeResult.verdict !== 'Safe' && (
              <ScamRewindPlayer scamId={activeResult.analysis.scamId} language={language} />
            )}

            {/* Highlighted Trigger Phrases */}
            <div className="rounded-xl border border-white/10 bg-[#060B19]/70 p-4 space-y-1.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                {t('scanner.redFlagsHeading')}
              </div>
              <HighlightedContent
                text={activeResult.inputPreview}
                spans={activeResult.analysis.highlightedPhrases}
              />
            </div>
          </section>

          {/* Card B: Immediate Self-Solve Actions ("Do This Now") */}
          <section aria-label="Immediate Self-Solve Actions" className="hud-card rounded-2xl p-5 sm:p-6 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
                <span>{t('scanner.doNowTitle')}</span>
              </h2>
              <span className="text-xs font-mono text-slate-400">
                {t('scanner.priority')} {activeResult.analysis.resolutionBlueprint.urgency_level}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
              {buildTapActionCards(activeResult).map((card) => {
                const borderStyle =
                  card.accent === 'crimson'
                    ? 'border-[#FF2E63]/40 bg-[#FF2E63]/10 hover:border-[#FF2E63]'
                    : card.accent === 'cyan'
                      ? 'border-[#00F0FF]/35 bg-[#00F0FF]/8 hover:border-[#00F0FF]'
                      : 'border-white/12 bg-white/5 hover:border-white/30';

                const buttonStyle =
                  card.accent === 'crimson'
                    ? 'bg-[#FF2E63] text-white hover:bg-[#e11d52]'
                    : card.accent === 'cyan'
                      ? 'bg-[#00F0FF] text-[#060B19] hover:bg-[#47f4ff]'
                      : 'bg-white/10 text-white hover:bg-white/20';

                return (
                  <div
                    key={card.id}
                    className={`rounded-xl border p-4 flex flex-col justify-between gap-4 transition-colors ${borderStyle}`}
                  >
                    <div className="space-y-1">
                      <div className="text-sm font-bold text-white">{card.title}</div>
                      <p className="text-xs text-slate-300 leading-relaxed">{card.instruction}</p>
                    </div>
                    {card.kind === 'tel' || card.kind === 'url' ? (
                      <a
                        href={sanitizeSafeHref(card.href)}
                        target={card.kind === 'url' ? '_blank' : undefined}
                        rel={card.kind === 'url' ? 'noopener noreferrer' : undefined}
                        className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3.5 py-2.5 text-xs font-bold transition-colors ${buttonStyle}`}
                      >
                        {card.kind === 'tel' && <PhoneCall className="w-3.5 h-3.5" aria-hidden="true" />}
                        <span>{card.ctaLabel}</span>
                        {card.kind === 'url' && <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />}
                      </a>
                    ) : (
                      <button
                        type="button"
                        onClick={card.onClick}
                        className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3.5 py-2.5 text-xs font-bold transition-colors ${buttonStyle}`}
                      >
                        <span>{card.ctaLabel}</span>
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          {/* Card C: Evidence & Govt Escalation Card */}
          <section aria-label="Evidence and Government Escalation" className="hud-card rounded-2xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-bold text-white">{t('scanner.saveProofTitle')}</h2>
                <p className="text-xs text-slate-400 mt-0.5">{t('scanner.saveProofSubtitle')}</p>
              </div>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(buildIncidentSummaryText(activeResult));
                  setCopiedSummary(true);
                  setTimeout(() => setCopiedSummary(false), 1800);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/50 hover:text-[#00F0FF] transition-colors whitespace-nowrap self-start sm:self-center"
              >
                {copiedSummary ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                ) : (
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>{copiedSummary ? t('scanner.copiedSummary') : t('scanner.copySummary')}</span>
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() =>
                  generateForensicPdf({
                    reportId: activeResult.id,
                    ledgerId: activeResult.ledgerId,
                    timestampIso: activeResult.createdAt,
                    istTimestamp: activeResult.istTimestamp,
                    inputPreview: activeResult.inputPreview,
                    sha256: activeResult.sha256,
                    rawFileSha256: activeResult.rawFileSha256,
                    fileName: activeResult.fileName || uploadedFileName || undefined,
                    fileSizeBytes: activeResult.fileSizeBytes,
                    analysis: activeResult.analysis,
                    aiSummary: localizedSummary || activeResult.aiSummary,
                    subsystems: activeResult.subsystems,
                    apkInspection: activeResult.apkInspection,
                    upiParsed: activeResult.upiParsed,
                    mediaMetadata: activeResult.mediaMetadata,
                    signatureB64u: activeResult.signatureB64u,
                    keyFingerprint: activeResult.keyFingerprint,
                    verifyUrl: activeResult.verifyUrl,
                    qrDataUrl: activeResult.qrDataUrl,
                  })
                }
                className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl bg-white/10 border border-white/15 px-4 py-3 text-xs sm:text-sm font-bold text-white hover:border-[#00F0FF]/60 hover:text-[#00F0FF] transition-colors"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
                <span>{t('scanner.savePdf')}</span>
              </button>

              <a
                href="https://cybercrime.gov.in/"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl bg-[#FF2E63] px-4 py-3 text-xs sm:text-sm font-bold text-white hover:bg-[#e11d52] transition-colors"
              >
                <span>{t('scanner.reportCybercrime')}</span>
                <ExternalLink className="w-4 h-4" aria-hidden="true" />
              </a>
            </div>

            {/* Deepfake Rapid Takedown Bar when applicable */}
            {activeResult.analysis.scamId === 'deepfake_sextortion' && (
              <div className="rounded-xl border border-[#FF2E63]/35 bg-[#FF2E63]/10 p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-bold text-[#FF8AA8]">
                    {t('scanner.takedownsHeading')}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(DEEPFAKE_WARNING_TEMPLATE);
                      setCopiedDeepfakeAlert(true);
                      setTimeout(() => setCopiedDeepfakeAlert(false), 1800);
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-[#FF2E63]/40 bg-[#060B19]/70 px-2.5 py-1 text-[11px] font-medium text-white"
                  >
                    <Copy className="w-3 h-3" aria-hidden="true" />
                    {copiedDeepfakeAlert ? t('scanner.copiedAlert') : t('scanner.copyContactWarning')}
                  </button>
                </div>
                <div className="flex flex-wrap gap-2">
                  {[
                    { label: 'StopNCII.org Hash Lock', url: 'https://stopncii.org/' },
                    { label: 'NCMEC Take It Down', url: 'https://takeitdown.ncmec.org/' },
                    { label: 'Instagram Takedown', url: 'https://help.instagram.com/contact/636276399721841' },
                    { label: 'YouTube Privacy Report', url: 'https://support.google.com/youtube/answer/2801895' },
                  ].map((link) => (
                    <a
                      key={link.label}
                      href={sanitizeSafeHref(link.url)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-[#060B19]/70 px-2.5 py-1 text-[11px] text-slate-200 hover:border-[#00F0FF]/50 hover:text-[#00F0FF]"
                    >
                      <span>{link.label}</span>
                      <ExternalLink className="w-3 h-3" aria-hidden="true" />
                    </a>
                  ))}
                </div>
              </div>
            )}
          </section>

          {/* Layer 2: Expandable Forensic Telemetry & Audit Dossier */}
          <section className="hud-card rounded-2xl overflow-hidden">
            <button
              type="button"
              onClick={() => setShowTechnicalDetails((v) => !v)}
              aria-expanded={showTechnicalDetails}
              className="w-full px-5 sm:px-6 py-4 flex items-center justify-between gap-3 text-left hover:bg-white/[0.02] transition-colors"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-white">
                  <span>{t('dossier.heading')}</span>
                  <span className="rounded-md border border-[#00F0FF]/35 bg-[#00F0FF]/10 px-2 py-0.5 font-mono text-[11px] font-bold text-[#00F0FF]">
                    {activeResult.ledgerId}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-slate-400 break-all mt-0.5">
                  SHA-256: {activeResult.sha256}
                </div>
              </div>
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#00F0FF] shrink-0">
                <span>{showTechnicalDetails ? t('scanner.hideDetails') : t('scanner.showBreakdown')}</span>
                {showTechnicalDetails ? (
                  <ChevronUp className="w-4 h-4" aria-hidden="true" />
                ) : (
                  <ChevronDown className="w-4 h-4" aria-hidden="true" />
                )}
              </span>
            </button>

            {showTechnicalDetails && (
              <div className="px-5 sm:px-6 pb-6 pt-4 border-t border-white/10 space-y-5">
                {/* Case Ledger Metadata Bar */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/70 p-3.5">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      {t('dossier.ledgerId')}
                    </div>
                    <div className="font-mono text-sm font-bold text-[#00F0FF] mt-1">
                      {activeResult.ledgerId}
                    </div>
                  </div>
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/70 p-3.5">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      {t('dossier.timestampIst')}
                    </div>
                    <div className="font-mono text-xs text-white mt-1">{activeResult.istTimestamp}</div>
                  </div>
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/70 p-3.5">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      {t('dossier.timestampIso')}
                    </div>
                    <div className="font-mono text-xs text-slate-300 mt-1">{activeResult.createdAt}</div>
                  </div>
                </div>

                {/* Full SHA-256 Digest + Print/PDF Dossier CTA */}
                <div className="rounded-xl border border-white/10 bg-[#060B19]/70 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      {t('dossier.sha256')}
                    </div>
                    <div className="font-mono text-xs text-slate-100 break-all mt-0.5">
                      {activeResult.sha256}
                    </div>
                    {activeResult.rawFileSha256 && activeResult.rawFileSha256 !== activeResult.sha256 && (
                      <div className="font-mono text-[11px] text-slate-400 break-all">
                        RAW FILE SHA-256: {activeResult.rawFileSha256}
                      </div>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(activeResult.sha256);
                        setCopiedSha(true);
                        setTimeout(() => setCopiedSha(false), 1600);
                      }}
                      className="inline-flex min-h-[44px] items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#00F0FF]/50"
                    >
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>{copiedSha ? t('scanner.copied') : 'Copy SHA-256'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setPrintModalOpen(true)}
                      className="inline-flex min-h-[44px] items-center gap-1.5 rounded-lg bg-[#00F0FF] px-3.5 py-2 text-xs font-bold text-[#060B19] hover:bg-[#47f4ff] transition-colors"
                    >
                      <Printer className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>{t('dossier.downloadReport')}</span>
                    </button>
                  </div>
                </div>

                {/* Ed25519 Signed Verdict Attestation & QR Code */}
                {(activeResult.signatureB64u || activeResult.qrDataUrl) && (
                  <div className="rounded-xl border border-emerald-400/30 bg-emerald-950/15 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                    <div className="min-w-0 space-y-1.5">
                      <div className="inline-flex items-center gap-1.5 text-xs font-bold text-emerald-300">
                        <KeyRound className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        <span>{t('verify.badge')}</span>
                        {activeResult.keyFingerprint && (
                          <span className="font-mono text-[10px] text-emerald-200/80">
                            · {activeResult.keyFingerprint}
                          </span>
                        )}
                      </div>
                      {activeResult.verifyUrl && (
                        <div className="font-mono text-[11px] text-slate-200 break-all">
                          {activeResult.verifyUrl}
                        </div>
                      )}
                      {activeResult.signatureB64u && (
                        <div className="font-mono text-[10px] text-slate-400 break-all">
                          Sig: {activeResult.signatureB64u}
                        </div>
                      )}
                      <div>
                        <button
                          type="button"
                          onClick={() => onOpenVerifyLedger?.(activeResult.ledgerId)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-400/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-bold text-emerald-200 hover:bg-emerald-500/25 transition-colors mt-1"
                        >
                          <span>{t('verify.openVerifier')}</span>
                          <ExternalLink className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {activeResult.qrDataUrl && (
                      <div className="rounded-xl bg-white p-2 shrink-0 self-start sm:self-center">
                        <img
                          src={activeResult.qrDataUrl}
                          alt={`QR Code for ${activeResult.ledgerId}`}
                          className="w-20 h-20 block"
                        />
                      </div>
                    )}
                  </div>
                )}

                {/* Deep Binary (.APK), Decoded UPI URI & EXIF/C2PA Media Forensics */}
                {(activeResult.upiParsed ||
                  activeResult.apkInspection?.isValidZip ||
                  activeResult.mediaMetadata) && (
                  <div className="rounded-xl border border-[#00F0FF]/25 bg-[#060B19]/70 p-4 space-y-3 text-xs">
                    <div className="font-semibold uppercase tracking-wider text-[11px] text-[#00F0FF]">
                      Deep Binary, UPI &amp; Media Forensics (Local On-Device Inspection)
                    </div>

                    {activeResult.upiParsed && (
                      <div className="space-y-1.5">
                        <div className="font-semibold text-white">Decoded UPI Payment URI</div>
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-[11px] font-mono">
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-2 break-all">
                            <span className="text-slate-400">VPA (pa):</span>{' '}
                            <span className="text-white">{activeResult.upiParsed.payeeVpa || '—'}</span>
                          </div>
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-2">
                            <span className="text-slate-400">Payee (pn):</span>{' '}
                            <span className="text-white">{activeResult.upiParsed.payeeName || '—'}</span>
                          </div>
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-2">
                            <span className="text-slate-400">Amount:</span>{' '}
                            <span className="text-white">
                              {activeResult.upiParsed.amountInr
                                ? `${activeResult.upiParsed.currency || 'INR'} ${activeResult.upiParsed.amountInr}`
                                : 'Dynamic / Open'}
                            </span>
                          </div>
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-2">
                            <span className="text-slate-400">Intent:</span>{' '}
                            <span className={activeResult.upiParsed.actionType !== 'pay' ? 'text-[#FF8AA8] font-bold' : 'text-white'}>
                              {activeResult.upiParsed.actionType.toUpperCase()}
                            </span>
                          </div>
                        </div>
                      </div>
                    )}

                    {activeResult.apkInspection?.isValidZip && (
                      <div className="space-y-1.5">
                        <div className="font-semibold text-white">
                          .APK Archive Manifest &amp; Permission Scan (
                          {activeResult.apkInspection.hasAndroidManifest ? 'Binary AXML Decoded' : 'Package Archive Inspected'})
                        </div>
                        <div className="font-mono text-[11px] text-slate-300">
                          {activeResult.apkInspection.summary}
                        </div>
                        {activeResult.apkInspection.dangerousPermissions.length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {activeResult.apkInspection.dangerousPermissions.map((perm) => (
                              <span
                                key={perm}
                                className="rounded-md border border-[#FF2E63]/45 bg-[#FF2E63]/15 px-2 py-0.5 font-mono text-[10px] font-bold text-[#FF8AA8]"
                              >
                                {perm}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <div className="text-[11px] text-slate-400">
                            No high-risk SMS, Accessibility, or Overlay permissions matched locally.
                          </div>
                        )}
                      </div>
                    )}

                    {activeResult.mediaMetadata && (
                      <div className="space-y-1.5">
                        <div className="font-semibold text-white">
                          Image / Media Header &amp; C2PA Provenance ({activeResult.mediaMetadata.format})
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-[11px] font-mono">
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-2">
                            <span className="text-slate-400">Dimensions:</span>{' '}
                            <span className="text-white">
                              {activeResult.mediaMetadata.width && activeResult.mediaMetadata.height
                                ? `${activeResult.mediaMetadata.width}×${activeResult.mediaMetadata.height}`
                                : '—'}
                            </span>
                          </div>
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-2">
                            <span className="text-slate-400">Camera/Make:</span>{' '}
                            <span className="text-white">
                              {[activeResult.mediaMetadata.make, activeResult.mediaMetadata.model].filter(Boolean).join(' ') || 'Stripped / None'}
                            </span>
                          </div>
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-2">
                            <span className="text-slate-400">Software Tag:</span>{' '}
                            <span className={activeResult.mediaMetadata.aiToolMarkers.length > 0 ? 'text-[#FF8AA8] font-bold' : 'text-white'}>
                              {activeResult.mediaMetadata.software ||
                                (activeResult.mediaMetadata.aiToolMarkers.length > 0
                                  ? activeResult.mediaMetadata.aiToolMarkers.join(', ')
                                  : 'None')}
                            </span>
                          </div>
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-2">
                            <span className="text-slate-400">C2PA / GPS:</span>{' '}
                            <span className="text-white">
                              {activeResult.mediaMetadata.c2paDetected ? 'C2PA Present' : 'No C2PA'} · {activeResult.mediaMetadata.hasGpsTag ? 'GPS EXIF' : 'No GPS'}
                            </span>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Proprietary Subsystem Confidence Matrix */}
                <div className="space-y-2.5">
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    {t('dossier.matrixTitle')}
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {activeResult.subsystems.map((sub) => (
                      <div
                        key={sub.id}
                        className="rounded-xl border border-white/10 bg-[#060B19]/65 p-3.5 space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="font-bold text-white">{sub.name}</span>
                          <span
                            className={`font-mono font-bold tabular-nums ${
                              sub.confidence >= 70
                                ? 'text-[#FF8AA8]'
                                : sub.confidence >= 35
                                  ? 'text-amber-300'
                                  : 'text-[#00F0FF]'
                            }`}
                          >
                            {sub.confidence}% · {sub.state}
                          </span>
                        </div>
                        <div className="h-1.5 w-full rounded-full bg-white/10 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              sub.confidence >= 70
                                ? 'bg-[#FF2E63]'
                                : sub.confidence >= 35
                                  ? 'bg-amber-400'
                                  : 'bg-[#00F0FF]'
                            }`}
                            style={{ width: `${sub.confidence}%` }}
                          />
                        </div>
                        <p className="text-[11px] text-slate-400 leading-relaxed">
                          {sanitizeSubsystemText(sub.summary)}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Score Breakdown */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-3.5">
                    <div className="text-slate-400">{t('scanner.scoreText')}</div>
                    <div className="font-mono text-lg font-bold text-white tabular-nums mt-1">
                      {activeResult.analysis.breakdown.textScore} / 60
                    </div>
                  </div>
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-3.5">
                    <div className="text-slate-400">{t('scanner.scoreUrl')}</div>
                    <div className="font-mono text-lg font-bold text-white tabular-nums mt-1">
                      {activeResult.analysis.breakdown.urlScore} / 35
                    </div>
                  </div>
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-3.5">
                    <div className="text-slate-400">{t('scanner.scoreBehavior')}</div>
                    <div className="font-mono text-lg font-bold text-white tabular-nums mt-1">
                      {activeResult.analysis.breakdown.behaviorScore} / 25
                    </div>
                  </div>
                </div>

                {/* Itemized Reasons */}
                {activeResult.reasons.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-slate-300">{t('scanner.whyFlagged')}</div>
                    <ul className="space-y-1.5 text-xs text-slate-300">
                      {activeResult.reasons.map((reason, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <CheckCircle2 className="w-3.5 h-3.5 text-[#00F0FF] mt-0.5 shrink-0" aria-hidden="true" />
                          <span>{sanitizeSubsystemText(reason)}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Subsystem Check Breakdown */}
                {activeResult.diagnostics && (
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-4 space-y-2.5 text-xs">
                    <div className="font-semibold text-white">{t('scanner.checkBreakdown')}</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-slate-300">
                      <div>
                        <span className="text-slate-400">Neural Semantic Triage:</span>{' '}
                        {sanitizeSubsystemText(activeResult.aiStatusNote)}
                      </div>
                      <div>
                        <span className="text-slate-400">Scam Radar Cache:</span>{' '}
                        {activeResult.diagnostics.scamRadarCacheHit
                          ? `Verified Cache Hit (${activeResult.diagnostics.scamRadarMatches.join(', ')})`
                          : 'No verified cache match'}
                      </div>
                      <div>
                        <span className="text-slate-400">Web &amp; Sandbox Telemetry:</span>{' '}
                        {sanitizeSubsystemText(activeResult.diagnostics.safeBrowsingStatus)}
                      </div>
                      <div>
                        <span className="text-slate-400">Binary &amp; APK Sandbox Core:</span>{' '}
                        {sanitizeSubsystemText(activeResult.diagnostics.virusTotalStatus)}
                      </div>
                      <div>
                        <span className="text-slate-400">Domain Intelligence Radar:</span>{' '}
                        {sanitizeSubsystemText(activeResult.diagnostics.whoisStatus)}
                      </div>
                      {(activeResult.diagnostics.whoisDomain ||
                        typeof activeResult.diagnostics.whoisDomainAgeDays === 'number' ||
                        activeResult.diagnostics.whoisRegistrarName) && (
                        <div className="sm:col-span-2 rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 font-mono text-[11px] text-slate-200 flex flex-wrap gap-x-4 gap-y-1">
                          {activeResult.diagnostics.whoisDomain && (
                            <span>Root: {activeResult.diagnostics.whoisDomain}</span>
                          )}
                          {typeof activeResult.diagnostics.whoisDomainAgeDays === 'number' && (
                            <span
                              className={
                                activeResult.diagnostics.whoisDomainAgeDays < 30
                                  ? 'text-[#FF8AA8] font-bold'
                                  : 'text-emerald-300'
                              }
                            >
                              Age: {activeResult.diagnostics.whoisDomainAgeDays}d
                            </span>
                          )}
                          {activeResult.diagnostics.whoisCreatedDate && (
                            <span>Created: {activeResult.diagnostics.whoisCreatedDate.slice(0, 10)}</span>
                          )}
                          {activeResult.diagnostics.whoisRegistrarName && (
                            <span>Registrar: {activeResult.diagnostics.whoisRegistrarName}</span>
                          )}
                          {activeResult.diagnostics.whoisAbuseEmail && (
                            <span>Abuse: {activeResult.diagnostics.whoisAbuseEmail}</span>
                          )}
                        </div>
                      )}
                      <div>
                        <span className="text-slate-400">Visual Artifact Core:</span>{' '}
                        {sanitizeSubsystemText(activeResult.diagnostics.hiveAiStatus)}
                      </div>
                      <div>
                        <span className="text-slate-400">Acoustic Frequency Guard:</span>{' '}
                        {sanitizeSubsystemText(activeResult.diagnostics.realityDefenderStatus)}
                      </div>
                    </div>
                  </div>
                )}

                {/* Parsed URLs */}
                {activeResult.analysis.urlIndicators.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-slate-300">{t('scanner.urlIndicators')}</div>
                    <div className="overflow-x-auto rounded-xl border border-white/10">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-white/5 text-slate-400">
                          <tr>
                            <th className="px-3 py-2 font-medium">{t('scanner.domainCol')} / Registrable Root</th>
                            <th className="px-3 py-2 font-medium">Suffix</th>
                            <th className="px-3 py-2 font-medium">{t('scanner.flagsCol')}</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/10">
                          {activeResult.analysis.urlIndicators.map((u, idx) => (
                            <tr key={idx}>
                              <td className="px-3 py-2 font-mono text-white">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span>{u.registrableDomain || u.domain}</span>
                                  {u.isCriticalSpoof && (
                                    <span className="rounded bg-[#FF2E63]/20 border border-[#FF2E63]/45 px-1.5 py-0.5 text-[10px] font-bold text-[#FF8AA8]">
                                      CRITICAL BRAND SPOOF
                                    </span>
                                  )}
                                </div>
                                {u.subdomain && (
                                  <div className="text-[11px] text-slate-400">
                                    Full Host: {u.domain}
                                  </div>
                                )}
                                {u.decodedDomain && u.decodedDomain !== u.domain && (
                                  <div className="text-[11px] text-amber-300">
                                    Decoded IDN: {u.decodedDomain}
                                  </div>
                                )}
                              </td>
                              <td className="px-3 py-2 font-mono text-slate-400">
                                {u.publicSuffix ? `.${u.publicSuffix}` : u.tld ? `.${u.tld}` : '—'}
                              </td>
                              <td className="px-3 py-2 text-slate-300">
                                {u.flags.length ? u.flags.join(' · ') : t('scanner.noAnomalies')}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Resolution JSON Schema */}
                <div className="pt-2 border-t border-white/10">
                  <div className="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => setShowJsonSchema((v) => !v)}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#00F0FF] hover:underline"
                    >
                      <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                      {showJsonSchema ? t('scanner.hideJson') : t('scanner.inspectJson')}
                    </button>
                    {showJsonSchema && (
                      <button
                        type="button"
                        onClick={() => {
                          navigator.clipboard.writeText(
                            JSON.stringify(activeResult.analysis.resolutionBlueprint, null, 2)
                          );
                          setCopiedJson(true);
                          setTimeout(() => setCopiedJson(false), 1800);
                        }}
                        className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-white"
                      >
                        <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        {copiedJson ? t('scanner.copied') : t('scanner.copyJson')}
                      </button>
                    )}
                  </div>
                  {showJsonSchema && (
                    <pre className="mt-3 overflow-x-auto rounded-xl border border-white/10 bg-[#040711] p-4 font-mono text-xs text-slate-200">
                      {JSON.stringify(activeResult.analysis.resolutionBlueprint, null, 2)}
                    </pre>
                  )}
                </div>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Interactive Sample Case Dossier & Who Veridex Protects */}
      <SampleAuditAndSolutions
        sampleOpen={sampleOpen}
        onToggleSample={onToggleSample}
        sampleSectionRef={sampleSectionRef}
        onRunLiveSample={(payload, demoFile) => {
          setChannel('Media / APK');
          setInputText(payload);
          setUploadedFileName(demoFile);
          setUploadedFileSize(undefined);
          setUploadedMediaBase64('');
          setUploadedMediaMime('');
          setFileSha256('');
          setRawFileSha256('');
          setApkInspection(null);
          setMediaMetadata(null);
          void handleAnalyze(payload, 'Media / APK', demoFile);
        }}
      />

      <ForensicPrintModal
        open={printModalOpen}
        onClose={() => setPrintModalOpen(false)}
        data={
          activeResult
            ? ({
                reportId: activeResult.id,
                ledgerId: activeResult.ledgerId,
                timestampIso: activeResult.createdAt,
                istTimestamp: activeResult.istTimestamp,
                sha256: activeResult.sha256,
                rawFileSha256: activeResult.rawFileSha256,
                inputPreview: activeResult.inputPreview,
                fileName: activeResult.fileName || uploadedFileName || undefined,
                fileSizeBytes: activeResult.fileSizeBytes,
                channel: activeResult.channel,
                analysis: activeResult.analysis,
                aiSummary: localizedSummary || activeResult.aiSummary,
                subsystems: activeResult.subsystems,
                reasons: activeResult.reasons,
                diagnostics: activeResult.diagnostics
                  ? {
                      whoisDomain: activeResult.diagnostics.whoisDomain,
                      whoisDomainAgeDays: activeResult.diagnostics.whoisDomainAgeDays,
                      whoisCreatedDate: activeResult.diagnostics.whoisCreatedDate,
                      whoisRegistrarName: activeResult.diagnostics.whoisRegistrarName,
                      whoisAbuseEmail: activeResult.diagnostics.whoisAbuseEmail,
                      safeBrowsingStatus: activeResult.diagnostics.safeBrowsingStatus,
                      virusTotalStatus: activeResult.diagnostics.virusTotalStatus,
                    }
                  : undefined,
                apkInspection: activeResult.apkInspection,
                upiParsed: activeResult.upiParsed,
                mediaMetadata: activeResult.mediaMetadata,
                signatureB64u: activeResult.signatureB64u,
                keyFingerprint: activeResult.keyFingerprint,
                verifyUrl: activeResult.verifyUrl,
                qrDataUrl: activeResult.qrDataUrl,
              } satisfies ForensicDossierPrintData)
            : null
        }
      />
    </div>
  );
};
