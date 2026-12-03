import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Loader2,
  PhoneCall,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  Volume2,
  X,
} from 'lucide-react';
import { SAMPLE_PRESETS, LANGUAGE_LABELS, type SupportedLanguage } from '../data/veridexData';
import {
  analyzeThreatDeterministic,
  RESOLUTION_BLUEPRINTS,
  type AnalysisChannel,
  type DeterministicAnalysisResult,
  type HighlightedPhrase,
  type ScamTaxonomyId,
  type ThreatVerdict,
} from '../utils/scamEngine';
import { getLocalizedVerdictSummary } from '../utils/chatSupport';
import { computeSha256File, computeSha256Text, generateForensicPdf } from '../utils/forensics';
import { sanitizeSafeHref } from '../utils/urlSanitizer';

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
  whoisDomainAgeDays?: number | null;
  whoisProvider?: string;
  whoisAbuseEmail?: string | null;
  hiveAiStatus: string;
  realityDefenderStatus: string;
}

export interface AnalyzedScanEntry {
  id: string;
  channel: AnalysisChannel;
  inputPreview: string;
  verdict: ThreatVerdict;
  riskScore: number;
  scamCategory: string;
  sha256: string;
  reasons: string[];
  feedbackStatus: 'unreviewed' | 'correct' | 'incorrect';
  groundTruth: ThreatVerdict | '';
  adminNote: string;
  devicePlatform: 'web' | 'android';
  createdAt: string;
  analysis: DeterministicAnalysisResult;
  aiStatusNote: string;
  safeBrowsingStatus: string;
  aiSummary?: string;
  detectedLanguage?: string;
  diagnostics?: ExternalDiagnostics;
}

interface AnalyzerWorkbenchProps {
  radarIndicators: string[];
  language: SupportedLanguage;
  onScanComplete: (entry: AnalyzedScanEntry) => void;
  onJumpToSocialShield: () => void;
  onJumpToLinkKiller: () => void;
  onOpenPanicMode: () => void;
}

const MAX_MEDIA_BYTES = 10 * 1024 * 1024;

const HERO_DEMO_CHIPS: Array<{ id: string; chipLabel: string }> = [
  { id: 'digital-arrest', chipLabel: 'Digital Arrest' },
  { id: 'kanglish-airtel', chipLabel: 'Kanglish Referral' },
  { id: 'upi-kyc-phish', chipLabel: 'SBI KYC Phishing' },
  { id: 'loan-apk', chipLabel: 'Fake Loan APK' },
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

function RiskGauge({ score, verdict }: { score: number; verdict: ThreatVerdict }) {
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
          out of 100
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
}) => {
  const [channel, setChannel] = useState<AnalysisChannel>('Auto');
  const [inputText, setInputText] = useState<string>('');
  const [uploadedFileName, setUploadedFileName] = useState<string>('');
  const [uploadedMediaBase64, setUploadedMediaBase64] = useState<string>('');
  const [uploadedMediaMime, setUploadedMediaMime] = useState<string>('');
  const [fileSha256, setFileSha256] = useState<string>('');
  const [isDragging, setIsDragging] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [scanPhase, setScanPhase] = useState<'idle' | 'hashing' | 'triage' | 'complete'>('idle');
  const [scanDurationMs, setScanDurationMs] = useState<number | null>(null);
  const [scanElapsedMs, setScanElapsedMs] = useState<number>(0);
  const [errorMsg, setErrorMsg] = useState('');
  const [activeResult, setActiveResult] = useState<AnalyzedScanEntry | null>(null);
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);
  const [showJsonSchema, setShowJsonSchema] = useState(false);
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [copiedJson, setCopiedJson] = useState(false);
  const [copiedDeepfakeAlert, setCopiedDeepfakeAlert] = useState(false);
  const [copiedChainBreaker, setCopiedChainBreaker] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const resultsRef = useRef<HTMLDivElement | null>(null);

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

  const processSelectedFile = async (file: File) => {
    setErrorMsg('');
    setUploadedFileName(file.name);
    const hash = await computeSha256File(file);
    setFileSha256(hash);

    if (
      file.type.startsWith('image/') ||
      file.type.startsWith('audio/') ||
      file.type.startsWith('video/')
    ) {
      if (file.size > MAX_MEDIA_BYTES) {
        setUploadedMediaBase64('');
        setUploadedMediaMime('');
        setErrorMsg(
          'This file is over 10 MB, so it cannot be uploaded to live checks—we still created a local SHA-256 fingerprint on your device.'
        );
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
      setUploadedMediaBase64('');
      setUploadedMediaMime('');
    }
    if (!inputText.trim()) {
      setInputText(`Inspecting uploaded file: ${file.name} (${Math.round(file.size / 1024)} KB)`);
    }
    if (file.name.toLowerCase().endsWith('.apk')) {
      setChannel('Media / APK');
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
    const textToAnalyze = (overrideText ?? inputText).trim();
    const chosenChannel = overrideChannel ?? channel;
    const activeFileName = overrideFileName !== undefined ? overrideFileName : uploadedFileName;

    if (!textToAnalyze && !uploadedMediaBase64 && !fileSha256) {
      setErrorMsg('Paste a suspicious message, URL, or attach an image/audio/video/.APK file first.');
      return;
    }

    setErrorMsg('');
    setIsAnalyzing(true);
    setScanPhase('hashing');
    setScanDurationMs(null);
    const startedAt = performance.now();

    try {
      const deterministic = analyzeThreatDeterministic(textToAnalyze, chosenChannel, {
        fileName: activeFileName,
        radarIndicators,
      });

      const computedHash = fileSha256 || (await computeSha256Text(textToAnalyze));
      setScanPhase('triage');
      const urls = deterministic.urlIndicators.map((u) => u.url);
      const scanId = `scan_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
      const createdAt = new Date().toISOString();

      let aiStatusNote = 'Language check finished · Verifying links and file safety...';
      let safeBrowsingStatus = 'Checking link safety...';
      let aiSummary: string | undefined;
      let detectedLanguage: string | undefined;
      let finalResult = deterministic;
      let diagnostics: ExternalDiagnostics = {
        scamRadarCacheHit: false,
        scamRadarMatches: deterministic.radarMatches,
        safeBrowsingStatus: 'Checking link safety...',
        virusTotalStatus: 'Scanning link or file...',
        whoisStatus: 'Looking up domain age...',
        hiveAiStatus: uploadedMediaBase64 ? 'Checking image or video for AI manipulation...' : 'No media attached',
        realityDefenderStatus: uploadedMediaBase64
          ? 'Checking audio for voice cloning...'
          : 'No media attached',
      };

      const instantEntry: AnalyzedScanEntry = {
        id: scanId,
        channel: deterministic.channelDetected,
        inputPreview: textToAnalyze.slice(0, 1200) || `File: ${activeFileName}`,
        verdict: deterministic.verdict,
        riskScore: deterministic.breakdown.totalScore,
        scamCategory: deterministic.scamId,
        sha256: computedHash,
        reasons: deterministic.reasonsDetected,
        feedbackStatus: 'unreviewed',
        groundTruth: '',
        adminNote: '',
        devicePlatform: 'web',
        createdAt,
        analysis: deterministic,
        aiStatusNote,
        safeBrowsingStatus,
        diagnostics,
      };
      setActiveResult(instantEntry);

      aiStatusNote = 'Language & link pattern checks finished.';
      safeBrowsingStatus = 'Basic link safety check complete.';

      try {
        const resp = await fetch('/api/analyze', {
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
            fileSha256: fileSha256 || undefined,
            uiLanguage: language,
          }),
        });
        if (resp.ok) {
          const data = (await resp.json()) as {
            scamRadarCacheHit?: boolean;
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
          };

          aiStatusNote = data.aiStatusNote || aiStatusNote;
          safeBrowsingStatus = data.safeBrowsing?.status || safeBrowsingStatus;

          diagnostics = {
            scamRadarCacheHit: Boolean(data.scamRadarCacheHit),
            scamRadarMatches: data.scamRadarMatches || deterministic.radarMatches,
            safeBrowsingStatus: data.safeBrowsing?.status || 'Heuristic URL check',
            virusTotalStatus: data.virusTotal?.status || 'Deterministic APK rules active',
            whoisStatus: data.whois?.status || 'WHOIS heuristic active',
            whoisDomainAgeDays: data.whois?.domainAgeDays,
            whoisProvider: data.whois?.provider,
            whoisAbuseEmail: data.whois?.abuseEmail,
            hiveAiStatus: data.hiveAi?.status || 'No media attached',
            realityDefenderStatus: data.realityDefender?.status || 'No media attached',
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
            const msg = `Scam Radar verified cache match: ${data.scamRadarMatches.join(', ')}`;
            if (!finalResult.reasonsDetected.some((r) => r.includes(data.scamRadarMatches![0]))) {
              extraReasons.push(msg);
            }
          }

          if (data.safeBrowsing?.flaggedUrls?.length) {
            boostedUrlScore = 35;
            boostedTotal = Math.max(boostedTotal, 88);
            nextVerdict = 'Potentially Fraudulent';
            extraReasons.push(
              `Web Phish Shield flagged malicious URL(s): ${data.safeBrowsing.flaggedUrls.join(', ')}`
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
              `APK & File Sandbox flagged ${data.virusTotal.maliciousCount} malicious / ${data.virusTotal.suspiciousCount} suspicious detection(s).`
            );
          }

          if (data.whois?.isFreshDomain) {
            boostedUrlScore = Math.max(boostedUrlScore, 28);
            boostedTotal = Math.max(boostedTotal, 68);
            if (nextVerdict === 'Safe') nextVerdict = 'Suspicious';
            extraReasons.push(
              `Live ${data.whois.provider} check flagged freshly registered domain (${data.whois.domainAgeDays} days old${data.whois.abuseEmail ? `; abuse contact ${data.whois.abuseEmail}` : ''}).`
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
              `Deepfake Vision Core synthetic/deepfake media score ${data.hiveAi.deepfakeScore}% (${data.hiveAi.matchedClasses.join(', ') || 'AI manipulated'}).`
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
              `Voice & Audio Guard flagged media as ${data.realityDefender.verdictStatus || 'MANIPULATED'}${data.realityDefender.deepfakeScore !== null ? ` (${data.realityDefender.deepfakeScore}%)` : ''}.`
            );
          }

          let nextBlueprint = RESOLUTION_BLUEPRINTS[nextScamId] || finalResult.resolutionBlueprint;
          const mergedHighlights: HighlightedPhrase[] = [...finalResult.highlightedPhrases];
          const mergedReasons = [...extraReasons, ...finalResult.reasonsDetected];

          if (data.aiAssessment) {
            const ai = data.aiAssessment;
            if (ai.detectedLanguage) {
              detectedLanguage = ai.detectedLanguage;
            }

            if (ai.summary) {
              aiSummary = ai.summary;
              if (
                typeof ai.deepfakeProbability === 'number' &&
                ai.deepfakeProbability >= 75 &&
                uploadedMediaBase64
              ) {
                aiSummary = `${aiSummary} (Synthetic media probability: ${ai.deepfakeProbability}%)`;
              }
            }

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
                    category: 'AI Multilingual Risk Phrase',
                    weight: 25,
                    start,
                    end,
                  });
                }
              }
            }

            if (Array.isArray(ai.detectedSignals)) {
              for (const sig of ai.detectedSignals) {
                if (typeof sig === 'string' && sig.trim() && !mergedReasons.includes(sig.trim())) {
                  mergedReasons.push(sig.trim());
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

            if (boostedTotal >= 58 || ai.verdict === 'Potentially Fraudulent') {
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

          const nextUrgency =
            nextVerdict === 'Safe'
              ? 'LOW'
              : nextBlueprint.urgency_level === 'CRITICAL' || boostedTotal >= 85
                ? 'CRITICAL'
                : boostedTotal >= 58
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
          aiStatusNote = `Threat API returned HTTP ${resp.status}; deterministic engine fallback active.`;
        }
      } catch {
        aiStatusNote = 'Threat API unreachable; deterministic offline engine completed assessment.';
      }

      const entry: AnalyzedScanEntry = {
        id: scanId,
        channel: finalResult.channelDetected,
        inputPreview: textToAnalyze.slice(0, 1200) || `File: ${activeFileName}`,
        verdict: finalResult.verdict,
        riskScore: finalResult.breakdown.totalScore,
        scamCategory: finalResult.scamId,
        sha256: computedHash,
        reasons: finalResult.reasonsDetected,
        feedbackStatus: 'unreviewed',
        groundTruth: '',
        adminNote: '',
        devicePlatform: 'web',
        createdAt,
        analysis: finalResult,
        aiStatusNote,
        safeBrowsingStatus,
        aiSummary,
        detectedLanguage,
        diagnostics,
      };

      setActiveResult(entry);
      onScanComplete(entry);
      setScanDurationMs(Math.max(120, Math.round(performance.now() - startedAt)));
      setScanPhase('complete');
      setTimeout(() => {
        resultsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 60);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleReadVerdictAloud = () => {
    if (!activeResult || !('speechSynthesis' in window)) return;
    window.speechSynthesis.cancel();
    const localizedSummary = getLocalizedVerdictSummary(
      activeResult.analysis,
      language,
      activeResult.aiSummary
    );
    const firstAction = activeResult.analysis.resolutionBlueprint.self_solve_actions[0]?.action_name || '';
    const msg = `${activeResult.verdict}. Risk score ${activeResult.riskScore} out of 100. ${localizedSummary} First step: ${firstAction}.`;
    const utter = new SpeechSynthesisUtterance(msg);
    utter.lang = LANGUAGE_LABELS[language].speechLang;
    window.speechSynthesis.speak(utter);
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
          title: 'Call 1930 Right Away',
          instruction: 'Report fast within the first 1–2 hours to help freeze the scammer’s account.',
          ctaLabel: 'Dial 1930',
          kind: 'tel',
          href: 'tel:1930',
          accent: 'crimson',
        });
      }

      if (scamId === 'voice_clone_digital_arrest') {
        cards.push({
          id: 'report-chakshu',
          title: 'Report on Chakshu',
          instruction: 'Hang up immediately and report this fake police or customs caller.',
          ctaLabel: 'Open Chakshu',
          kind: 'url',
          href: 'https://sancharsaathi.gov.in/sfc/',
          accent: 'cyan',
        });
        cards.push({
          id: 'panic-guide',
          title: 'Calm Step-by-Step Mode',
          instruction: 'See simple voice-guided steps in your language to stay calm and act fast.',
          ctaLabel: 'Open Panic Mode',
          kind: 'fn',
          onClick: onOpenPanicMode,
          accent: 'crimson',
        });
      } else if (scamId === 'upi_phishing_bank_fraud') {
        cards.push({
          id: 'bank-freeze',
          title: 'Draft a Bank Freeze Email',
          instruction: 'Auto-fill a freeze request for your bank’s nodal officer and check UPI AutoPay.',
          ctaLabel: 'Open Link Killer',
          kind: 'fn',
          onClick: onJumpToLinkKiller,
          accent: 'cyan',
        });
      } else if (scamId === 'viral_whatsapp_referral') {
        cards.push({
          id: 'report-chakshu',
          title: 'Report on Chakshu',
          instruction: 'Flag the sender spreading this fake forward on Sanchar Saathi.',
          ctaLabel: 'Open Chakshu',
          kind: 'url',
          href: 'https://sancharsaathi.gov.in/sfc/',
          accent: 'cyan',
        });
        cards.push({
          id: 'chain-breaker',
          title: 'Share Chain-Breaker Warning',
          instruction: copiedChainBreaker
            ? 'Copied bilingual warning for WhatsApp groups.'
            : 'Copy English + Kannada group warning so contacts do not click.',
          ctaLabel: copiedChainBreaker ? 'Copied Warning' : 'Copy Warning',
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
          title: 'Open Official Account Recovery',
          instruction: 'Launch verified Instagram/FB recovery & kick out WhatsApp GhostPairing.',
          ctaLabel: 'Open Social Shield',
          kind: 'fn',
          onClick: onJumpToSocialShield,
          accent: 'cyan',
        });
      } else if (scamId === 'deepfake_sextortion') {
        cards.push({
          id: 'stopncii',
          title: 'Lock Hash on StopNCII',
          instruction: 'Generate a local photo/video hash so platforms auto-block uploads.',
          ctaLabel: 'Open StopNCII',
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
        ctaLabel: 'Open Tool',
        kind: 'url',
        href: act.tool_url,
        accent: 'neutral',
      });
    }

    if (cards.length === 0) {
      cards.push({
        id: 'safe-check',
        title: 'Looks Safe — Still Stay Careful',
        instruction: 'Nothing suspicious jumped out, but never share OTPs, PINs, or send money under pressure.',
        ctaLabel: 'See Breakdown',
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
              Check any suspicious message, link, screenshot, or APK in seconds.
            </h1>
          </div>

          {/* Unified Smart Input Box */}
          <div className="space-y-3">
            <div className="relative">
              <textarea
                id="veridex-input"
                rows={4}
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                placeholder="Paste a suspicious SMS, WhatsApp forward (English, Kanglish, Hindi, or regional), payment message, or link — or drop an image, audio, video, or .APK file..."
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
                    ? `Attached: ${uploadedFileName} (Fingerprint Ready)`
                    : 'Attach or drop a screenshot, voice note, video, or .APK'}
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
                    setUploadedMediaBase64('');
                    setUploadedMediaMime('');
                    setFileSha256('');
                    setChannel('Auto');
                  }}
                  className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-[#FF2E63]"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Remove</span>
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
                <span className="text-[11px] font-medium text-slate-400 mr-1">Test an example:</span>
                {HERO_DEMO_CHIPS.map(({ id, chipLabel }) => {
                  const preset = SAMPLE_PRESETS.find((p) => p.id === id);
                  if (!preset) return null;
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => {
                        const demoFile = preset.channel === 'Media / APK' ? 'Airtel_Gift.apk' : '';
                        setChannel(preset.channel);
                        setInputText(preset.content);
                        setUploadedFileName(demoFile);
                        setUploadedMediaBase64('');
                        setUploadedMediaMime('');
                        setFileSha256('');
                        handleAnalyze(preset.content, preset.channel, demoFile);
                      }}
                      className="rounded-full border border-white/12 bg-white/5 px-3 py-1 text-xs font-medium text-slate-300 hover:border-[#00F0FF]/50 hover:text-[#00F0FF] transition-colors whitespace-nowrap"
                    >
                      {chipLabel}
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                disabled={isAnalyzing}
                onClick={() => handleAnalyze()}
                className={`inline-flex items-center justify-center gap-2 rounded-xl px-6 py-3 text-sm font-bold transition-all whitespace-nowrap shrink-0 ${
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
                <span>{isAnalyzing ? 'Checking...' : 'Check Now'}</span>
              </button>
            </div>

            {/* Immediate In-Card Live Scanning / Done Feedback (Always visible above mobile fold) */}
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
                      {scanPhase === 'hashing'
                        ? 'Checking · Creating local file fingerprint...'
                        : 'Checking · Inspecting links, domain age & language patterns...'}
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
                    Check Finished{scanDurationMs ? ` in ${(scanDurationMs / 1000).toFixed(1)}s` : ''}
                  </span>
                </span>
                <span className="font-mono text-[11px] font-semibold text-emerald-200">
                  DONE · {activeResult.verdict.toUpperCase()}
                </span>
              </div>
            ) : null}
          </div>
        </div>

        {/* Subtle Single Trust Line */}
        <p className="text-center text-xs text-slate-400">
          🔒 Everything stays in temporary memory — nothing you paste or upload is saved on our servers.
        </p>
      </section>

      {/* Detailed 3-Step Live Progress Tracker OR Anchored Results + Scan Complete Strip */}
      {isAnalyzing && (
        <section
          aria-label="Detailed Threat Scan Progress"
          className="max-w-5xl mx-auto hud-card-elevated rounded-2xl p-4 sm:p-5 border border-[#00F0FF]/45 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Loader2 className="w-5 h-5 text-[#00F0FF] animate-spin shrink-0" aria-hidden="true" />
              <div>
                <div className="text-sm font-bold text-white">
                  Running Your Safety Check…
                </div>
                <div className="text-xs text-slate-300">
                  {scanPhase === 'hashing'
                    ? 'Step 1 of 3 · Creating a private SHA-256 fingerprint on your device...'
                    : 'Step 2 of 3 · Checking known scams, link age, file safety & AI clues...'}
                </div>
              </div>
            </div>
            <span className="rounded-full border border-[#00F0FF]/40 bg-[#00F0FF]/12 px-3 py-1 text-[11px] font-mono font-semibold text-[#00F0FF] animate-pulse">
              CHECKING · {(scanElapsedMs / 1000).toFixed(1)}s
            </span>
          </div>

          <div className="h-2 w-full rounded-full bg-white/10 overflow-hidden">
            <div className="h-full w-2/5 rounded-full bg-gradient-to-r from-[#00F0FF]/20 via-[#00F0FF] to-emerald-400 animate-scan-sweep" />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
            <div className="flex items-center gap-2 rounded-lg border border-emerald-400/30 bg-emerald-500/10 px-3 py-1.5 text-emerald-300 font-medium">
              {scanPhase === 'hashing' ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>1. Private File Fingerprint</span>
            </div>
            <div className="flex items-center gap-2 rounded-lg border border-[#00F0FF]/30 bg-[#00F0FF]/10 px-3 py-1.5 text-[#00F0FF] font-medium">
              <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
              <span>2. Links, Domain &amp; File Check</span>
            </div>
            <div className="flex items-center gap-2 rounded-lg border border-[#00F0FF]/30 bg-[#00F0FF]/10 px-3 py-1.5 text-[#00F0FF] font-medium">
              <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
              <span>3. Language &amp; Media Check</span>
            </div>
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
                  All checks finished
                  {scanDurationMs ? ` in ${(scanDurationMs / 1000).toFixed(1)}s` : ''}
                </span>
              </div>
              <span className="font-mono text-[11px] text-emerald-200/90">
                DONE · {activeResult.verdict.toUpperCase()}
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
                <RiskGauge score={activeResult.riskScore} verdict={activeResult.verdict} />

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
                      {activeResult.verdict}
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
                </div>
              </div>

              <button
                type="button"
                onClick={handleReadVerdictAloud}
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-white/15 bg-white/5 px-4 py-2.5 text-xs font-semibold text-white hover:border-[#00F0FF]/50 hover:text-[#00F0FF] transition-colors whitespace-nowrap shrink-0 self-start sm:self-center"
              >
                <Volume2 className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
                <span>🔊 Read Aloud</span>
              </button>
            </div>

            {/* Highlighted Trigger Phrases */}
            <div className="rounded-xl border border-white/10 bg-[#060B19]/70 p-4 space-y-1.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Phrases that raised red flags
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
                <span>What You Can Do Right Now</span>
              </h2>
              <span className="text-xs font-mono text-slate-400">
                Priority: {activeResult.analysis.resolutionBlueprint.urgency_level}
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
                <h2 className="text-base font-bold text-white">Save Your Proof &amp; Report Officially</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Download your timestamped PDF proof first, then attach it if you file a cybercrime report.
                </p>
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
                <span>{copiedSummary ? 'Copied Summary' : 'Copy Incident Summary'}</span>
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() =>
                  generateForensicPdf({
                    reportId: activeResult.id,
                    timestampIso: activeResult.createdAt,
                    inputPreview: activeResult.inputPreview,
                    sha256: activeResult.sha256,
                    fileName: uploadedFileName || undefined,
                    analysis: activeResult.analysis,
                    aiSummary: activeResult.aiSummary,
                  })
                }
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-white/10 border border-white/15 px-4 py-3 text-xs sm:text-sm font-bold text-white hover:border-[#00F0FF]/60 hover:text-[#00F0FF] transition-colors"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
                <span>Save Evidence PDF</span>
              </button>

              <a
                href="https://cybercrime.gov.in/"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#FF2E63] px-4 py-3 text-xs sm:text-sm font-bold text-white hover:bg-[#e11d52] transition-colors"
              >
                <span>Report on Cybercrime.gov.in</span>
                <ExternalLink className="w-4 h-4" aria-hidden="true" />
              </a>
            </div>

            {/* Deepfake Rapid Takedown Bar when applicable */}
            {activeResult.analysis.scamId === 'deepfake_sextortion' && (
              <div className="rounded-xl border border-[#FF2E63]/35 bg-[#FF2E63]/10 p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-bold text-[#FF8AA8]">
                    Deepfake &amp; Sextortion Platform Takedowns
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
                    {copiedDeepfakeAlert ? 'Copied Alert' : 'Copy Contact Warning'}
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

          {/* Collapsible Technical Forensics & API Breakdown Accordion (Collapsed by default) */}
          <section className="hud-card rounded-2xl overflow-hidden">
            <button
              type="button"
              onClick={() => setShowTechnicalDetails((v) => !v)}
              aria-expanded={showTechnicalDetails}
              className="w-full px-5 sm:px-6 py-4 flex items-center justify-between gap-3 text-left hover:bg-white/[0.02] transition-colors"
            >
              <div className="min-w-0">
                <div className="text-sm font-semibold text-white">
                  How We Reached This Result (Technical Details)
                </div>
                <div className="font-mono text-xs text-slate-400 truncate mt-0.5">
                  SHA-256: {activeResult.sha256}
                </div>
              </div>
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#00F0FF] shrink-0">
                <span>{showTechnicalDetails ? 'Hide Details' : 'Show Breakdown'}</span>
                {showTechnicalDetails ? (
                  <ChevronUp className="w-4 h-4" aria-hidden="true" />
                ) : (
                  <ChevronDown className="w-4 h-4" aria-hidden="true" />
                )}
              </span>
            </button>

            {showTechnicalDetails && (
              <div className="px-5 sm:px-6 pb-6 pt-2 border-t border-white/10 space-y-5">
                {/* Score Breakdown */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-3.5">
                    <div className="text-slate-400">Message &amp; Text Clues</div>
                    <div className="font-mono text-lg font-bold text-white tabular-nums mt-1">
                      {activeResult.analysis.breakdown.textScore} / 60
                    </div>
                  </div>
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-3.5">
                    <div className="text-slate-400">Link &amp; Domain Clues</div>
                    <div className="font-mono text-lg font-bold text-white tabular-nums mt-1">
                      {activeResult.analysis.breakdown.urlScore} / 35
                    </div>
                  </div>
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-3.5">
                    <div className="text-slate-400">Behavior &amp; Media Clues</div>
                    <div className="font-mono text-lg font-bold text-white tabular-nums mt-1">
                      {activeResult.analysis.breakdown.behaviorScore} / 25
                    </div>
                  </div>
                </div>

                {/* Itemized Reasons */}
                {activeResult.reasons.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-slate-300">Why this was flagged</div>
                    <ul className="space-y-1.5 text-xs text-slate-300">
                      {activeResult.reasons.map((reason, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <CheckCircle2 className="w-3.5 h-3.5 text-[#00F0FF] mt-0.5 shrink-0" aria-hidden="true" />
                          <span>{reason}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Individual Engine Outputs */}
                {activeResult.diagnostics && (
                  <div className="rounded-xl border border-white/10 bg-[#060B19]/60 p-4 space-y-2.5 text-xs">
                    <div className="font-semibold text-white">Check-by-Check Breakdown</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-slate-300">
                      <div>
                        <span className="text-slate-400">Language &amp; AI Check:</span> {activeResult.aiStatusNote}
                      </div>
                      <div>
                        <span className="text-slate-400">Scam Radar Cache:</span>{' '}
                        {activeResult.diagnostics.scamRadarCacheHit
                          ? `Cache Hit (${activeResult.diagnostics.scamRadarMatches.join(', ')})`
                          : 'No verified cache match'}
                      </div>
                      <div>
                        <span className="text-slate-400">Web Phish Shield:</span>{' '}
                        {activeResult.diagnostics.safeBrowsingStatus}
                      </div>
                      <div>
                        <span className="text-slate-400">APK &amp; File Sandbox:</span>{' '}
                        {activeResult.diagnostics.virusTotalStatus}
                      </div>
                      <div>
                        <span className="text-slate-400">Domain / WHOIS:</span>{' '}
                        {activeResult.diagnostics.whoisStatus}
                      </div>
                      <div>
                        <span className="text-slate-400">Deepfake Vision Core:</span>{' '}
                        {activeResult.diagnostics.hiveAiStatus}
                      </div>
                      <div>
                        <span className="text-slate-400">Voice &amp; Audio Guard:</span>{' '}
                        {activeResult.diagnostics.realityDefenderStatus}
                      </div>
                    </div>
                  </div>
                )}

                {/* Parsed URLs */}
                {activeResult.analysis.urlIndicators.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-slate-300">Parsed URL Indicators</div>
                    <div className="overflow-x-auto rounded-xl border border-white/10">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-white/5 text-slate-400">
                          <tr>
                            <th className="px-3 py-2 font-medium">Domain</th>
                            <th className="px-3 py-2 font-medium">TLD</th>
                            <th className="px-3 py-2 font-medium">Flags</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/10">
                          {activeResult.analysis.urlIndicators.map((u, idx) => (
                            <tr key={idx}>
                              <td className="px-3 py-2 font-mono text-white">{u.domain}</td>
                              <td className="px-3 py-2 font-mono text-slate-400">.{u.tld || '—'}</td>
                              <td className="px-3 py-2 text-slate-300">
                                {u.flags.length ? u.flags.join(' · ') : 'No anomalies'}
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
                      {showJsonSchema ? 'Hide Resolution JSON Schema' : 'Inspect Resolution JSON Schema'}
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
                        {copiedJson ? 'Copied' : 'Copy JSON'}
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
    </div>
  );
};
