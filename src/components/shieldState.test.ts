import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ENGINE_SEGMENT_ORDER,
  isEngineSegmentActive,
  resolveVerdictSealColor,
} from './shieldState';

test('ENGINE_SEGMENT_ORDER maps all 8 real Veridex engines in exact order', () => {
  assert.equal(ENGINE_SEGMENT_ORDER.length, 8);
  assert.deepEqual([...ENGINE_SEGMENT_ORDER], [
    'visual_artifact_core',
    'acoustic_frequency_guard',
    'web_sandbox_telemetry',
    'binary_apk_sandbox',
    'domain_intelligence_radar',
    'registrar_fallback_core',
    'neural_semantic_triage',
    'veridex_local_rules',
  ]);
});

test('resolveVerdictSealColor returns lens-blue while idle or analyzing and exact verdict seal tints on completion', () => {
  assert.equal(resolveVerdictSealColor('idle', false, null, null, null), '#7DB2FF');
  assert.equal(resolveVerdictSealColor('triage', true, 'Safe', 0, 'LOW'), '#7DB2FF');
  assert.equal(resolveVerdictSealColor('complete', false, 'Safe', 4, 'LOW'), '#34D399');
  assert.equal(resolveVerdictSealColor('complete', false, 'Suspicious', 52, 'MEDIUM'), '#FBBF24');
  assert.equal(resolveVerdictSealColor('complete', false, 'Potentially Fraudulent', 78, 'HIGH'), '#FB923C');
  assert.equal(resolveVerdictSealColor('complete', false, 'Potentially Fraudulent', 95, 'CRITICAL'), '#F43F5E');
  assert.equal(resolveVerdictSealColor('complete', false, 'Potentially Fraudulent', 86, 'HIGH'), '#F43F5E');
});

test('isEngineSegmentActive illuminates sequentially during scan stages and mirrors live engines when idle', () => {
  const engines = ENGINE_SEGMENT_ORDER.map((id) => ({
    id,
    configured: id === 'veridex_local_rules' || id === 'neural_semantic_triage',
  }));

  // Idle mirrors configured status
  assert.equal(isEngineSegmentActive(0, false, 'idle', 1, engines), false);
  assert.equal(isEngineSegmentActive(6, false, 'idle', 1, engines), true);
  assert.equal(isEngineSegmentActive(7, false, 'idle', 1, engines), true);

  // Scanning illuminates sequentially across stages 1..4
  assert.equal(isEngineSegmentActive(1, true, 'hashing', 1, engines), true);
  assert.equal(isEngineSegmentActive(2, true, 'hashing', 1, engines), false);
  assert.equal(isEngineSegmentActive(3, true, 'triage', 2, engines), true);
  assert.equal(isEngineSegmentActive(4, true, 'triage', 2, engines), false);
  assert.equal(isEngineSegmentActive(7, true, 'triage', 4, engines), true);

  // Verdict seal illuminates all 8 segments
  assert.equal(isEngineSegmentActive(0, false, 'complete', 4, engines), true);
  assert.equal(isEngineSegmentActive(7, false, 'complete', 4, engines), true);
});
