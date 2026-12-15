import type { ThreatVerdict } from '../utils/scamEngine';

export const ENGINE_SEGMENT_ORDER = [
  'visual_artifact_core',
  'acoustic_frequency_guard',
  'web_sandbox_telemetry',
  'binary_apk_sandbox',
  'domain_intelligence_radar',
  'registrar_fallback_core',
  'neural_semantic_triage',
  'veridex_local_rules',
] as const;

export type EngineSegmentId = (typeof ENGINE_SEGMENT_ORDER)[number];
export type ShieldScanPhase = 'idle' | 'hashing' | 'triage' | 'complete';

export interface EngineStatusLike {
  id: string;
  configured: boolean;
}

export function resolveVerdictSealColor(
  scanPhase: ShieldScanPhase,
  isAnalyzing: boolean,
  activeVerdict?: ThreatVerdict | null,
  activeRiskScore?: number | null,
  activeUrgency?: 'LOW' | 'MODERATE' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | null
): string {
  if (!isAnalyzing && scanPhase === 'complete' && activeVerdict) {
    if (activeVerdict === 'Safe') return '#34D399';
    if (activeVerdict === 'Suspicious') return '#FBBF24';
    if (activeVerdict === 'Potentially Fraudulent') {
      if (
        activeUrgency === 'CRITICAL' ||
        (typeof activeRiskScore === 'number' && activeRiskScore >= 85)
      ) {
        return '#F43F5E';
      }
      return '#FB923C';
    }
  }
  return '#7DB2FF';
}

export function isEngineSegmentActive(
  segmentIndex: number,
  isAnalyzing: boolean,
  scanPhase: ShieldScanPhase,
  scanStage: 1 | 2 | 3 | 4,
  threatEngines?: EngineStatusLike[]
): boolean {
  if (segmentIndex < 0 || segmentIndex >= ENGINE_SEGMENT_ORDER.length) {
    return false;
  }
  if (isAnalyzing || scanPhase === 'hashing' || scanPhase === 'triage') {
    const litCount = Math.min(8, scanStage * 2);
    return segmentIndex < litCount;
  }
  if (scanPhase === 'complete') {
    return true;
  }
  if (threatEngines && threatEngines.length > 0) {
    const engineId = ENGINE_SEGMENT_ORDER[segmentIndex];
    const found = threatEngines.find((e) => e.id === engineId);
    return Boolean(found?.configured);
  }
  return segmentIndex === 7; // veridex_local_rules always ready
}
