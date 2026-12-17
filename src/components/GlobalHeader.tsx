import React from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
  X,
} from 'lucide-react';
import type { User } from 'firebase/auth';
import { type SupportedLanguage } from '../data/veridexData';
import { useLanguage } from '../contexts/LanguageContext';
import type { ThreatEngineStatusItem } from './AnalyzerWorkbench';
import { PWAInstallButton } from './PWAInstallButton';
import { getRecoveryLocalePack } from '../v2/recoveryContent';

export type PrimaryTab =
  | 'analyzer'
  | 'social'
  | 'matrix'
  | 'pipeline3d'
  | 'history'
  | 'recovery'
  | 'profile'
  | 'privacy'
  | 'verify';

const COMPACT_LANG_OPTIONS: Array<{ code: SupportedLanguage; label: string }> = [
  { code: 'en', label: 'EN' },
  { code: 'kn', label: 'ಕನ್ನಡ' },
  { code: 'hi', label: 'हिन्दी' },
  { code: 'ta', label: 'தமிழ்' },
  { code: 'te', label: 'తెలుగు' },
  { code: 'mr', label: 'मराठी' },
  { code: 'bn', label: 'বাংলা' },
];

const FALLBACK_ENGINES: ThreatEngineStatusItem[] = [
  {
    id: 'visual_artifact_core',
    name: 'Visual Artifact Core',
    role: 'Deepfake & Synthetic Frame Inspection',
    configured: false,
  },
  {
    id: 'acoustic_frequency_guard',
    name: 'Acoustic Frequency Guard',
    role: 'Voice Clone & Spectral Media Forensics',
    configured: false,
  },
  {
    id: 'web_sandbox_telemetry',
    name: 'Web & Sandbox Telemetry',
    role: 'Live Phishing & Malicious URL Triage',
    configured: false,
  },
  {
    id: 'binary_apk_sandbox',
    name: 'Binary & APK Sandbox Core',
    role: '.APK Payload & Hash Detonation',
    configured: false,
  },
  {
    id: 'domain_intelligence_radar',
    name: 'Domain Intelligence Radar',
    role: 'Domain Age & Abuse Attribution',
    configured: false,
  },
  {
    id: 'registrar_fallback_core',
    name: 'DNS & Registrar Fallback Core',
    role: 'Secondary Domain & RDAP Inspection',
    configured: false,
  },
  {
    id: 'neural_semantic_triage',
    name: 'Neural Semantic Triage',
    role: '7-Language Contextual Intent Engine',
    configured: false,
  },
  {
    id: 'veridex_local_rules',
    name: 'Veridex Local Rules Core',
    role: 'Zero-Latency Offline Heuristics & Radar',
    configured: true,
  },
];

interface GlobalHeaderProps {
  activeTab: PrimaryTab;
  navigateTab: (tab: PrimaryTab, options?: { linkStep?: 1 | 2 | 3; ledgerId?: string }) => void;
  isOnline: boolean;
  threatEngines: ThreatEngineStatusItem[];
  enginesOpen: boolean;
  setEnginesOpen: React.Dispatch<React.SetStateAction<boolean>>;
  enginesPopoverRef: React.RefObject<HTMLDivElement | null>;
  firebaseUser: User | null;
  onGoogleSignIn: () => void;
  onOpenPanicMode: () => void;
}

const VeridexGeometricEmblem: React.FC = () => (
  <svg
    viewBox="0 0 24 24"
    fill="none"
    className="w-4 h-4 text-[#7DB2FF] shrink-0"
    aria-hidden="true"
  >
    <path
      d="M12 2.5L4.5 5.6V11.4C4.5 16.3 7.7 20.6 12 22C16.3 20.6 19.5 16.3 19.5 11.4V5.6L12 2.5Z"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinejoin="round"
    />
    <path
      d="M8.8 11.8L11.1 14.1L15.4 9.5"
      stroke="#E8EEF7"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

export const GlobalHeader: React.FC<GlobalHeaderProps> = ({
  activeTab,
  navigateTab,
  isOnline,
  threatEngines,
  enginesOpen,
  setEnginesOpen,
  enginesPopoverRef,
  firebaseUser,
  onGoogleSignIn,
  onOpenPanicMode,
}) => {
  const { language, setLanguage, t } = useLanguage();

  const enginesList = threatEngines.length > 0 ? threatEngines : FALLBACK_ENGINES;
  const totalEnginesCount = enginesList.length;
  const activeLiveCount = enginesList.filter((e) => e.configured).length;

  const recoveryPack = getRecoveryLocalePack(language);

  const navItems = [
    ['analyzer', t('nav.scanner')],
    ['social', t('nav.social')],
    ['matrix', t('nav.matrix')],
    ['pipeline3d', t('nav.pipeline3d')],
    ['history', t('nav.history')],
    ['recovery', recoveryPack.entryLabel],
  ] as const;

  return (
    <header className="no-print sticky top-0 z-40 border-b border-[rgba(148,163,184,0.16)] bg-[#05080F]/95 backdrop-blur-md">
      <div className="mx-auto flex h-14 md:h-16 max-w-7xl items-center justify-between gap-2 px-2 sm:px-3 lg:px-5">
        {/* Left Zone: Geometric Emblem + Wordmark + v0.2 + Primary Tabs (>= 768px) */}
        <div className="flex items-center gap-1 lg:gap-2.5 min-w-0 flex-1 overflow-hidden">
          <button
            type="button"
            title={t('brand.titleTip')}
            aria-current={activeTab === 'profile' ? 'page' : undefined}
            onClick={() => navigateTab('profile')}
            className={`flex items-center gap-1 lg:gap-1.5 text-[#E8EEF7] font-semibold text-[13px] md:text-[12px] lg:text-[14px] tracking-tight whitespace-nowrap shrink-0 min-h-[44px] md:min-h-0 rounded-[8px] px-1 lg:px-1.5 py-1 -ml-1 transition-colors duration-150 ${
              activeTab === 'profile'
                ? 'bg-[#111A2E] ring-1 ring-[#7DB2FF]/45'
                : 'hover:bg-[#0B1120]'
            }`}
          >
            <span className="w-7 h-7 md:w-6 md:h-6 lg:w-7 lg:h-7 rounded-[8px] bg-[#0B1120] border border-[rgba(148,163,184,0.16)] flex items-center justify-center shrink-0">
              <VeridexGeometricEmblem />
            </span>
            <span>{t('brand.name')}</span>
            <span className="hidden 2xl:inline-flex rounded-[4px] border border-[rgba(148,163,184,0.16)] bg-[#0B1120] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#8A94A6] leading-none">
              v0.2
            </span>
          </button>

          <span
            aria-hidden="true"
            className="hidden xl:block h-5 w-px bg-[rgba(148,163,184,0.16)] shrink-0"
          />

          <nav
            aria-label="Primary Modules"
            className="hidden md:flex items-center gap-0.5 lg:gap-1 min-w-0 overflow-x-auto no-scrollbar"
          >
            {navItems.map(([tabId, label]) => {
              const isActive = activeTab === tabId;
              return (
                <button
                  key={tabId}
                  type="button"
                  data-testid={tabId === 'recovery' ? 'menu-recovery-entry' : undefined}
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => navigateTab(tabId)}
                  className={`relative px-1.5 lg:px-2 py-1.5 rounded-[8px] text-[10.5px] lg:text-[11.5px] font-medium transition-colors duration-150 whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'bg-[#111A2E] text-[#E8EEF7] border border-[rgba(125,178,255,0.35)]'
                      : 'text-[#8A94A6] hover:bg-[#0B1120] hover:text-[#E8EEF7] border border-transparent'
                  }`}
                >
                  <span>{label}</span>
                  {isActive && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-1.5 lg:inset-x-2 bottom-0 h-[2px] rounded-full bg-[#7DB2FF]"
                    />
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Right Zone (Ordered by Calm Hierarchy): Engine Status -> Language -> Install & Auth -> Panic Mode */}
        <div className="flex items-center gap-1 lg:gap-1.5 shrink-0">
          {!isOnline && (
            <span
              title="Offline Deterministic Mode Active"
              className="inline-flex items-center gap-1 rounded-[8px] border border-[#FBBF24]/35 bg-[#0B1120] px-2 py-1 text-[11px] font-medium text-[#FBBF24] whitespace-nowrap shrink-0"
            >
              <WifiOff className="w-3 h-3" aria-hidden="true" />
              <span className="hidden xl:inline">{t('header.offline')}</span>
            </span>
          )}

          {/* 1. Live Engine Status Pill + Subsystems Popover */}
          <div ref={enginesPopoverRef} className="sm:relative">
            <button
              type="button"
              onClick={() => setEnginesOpen((v) => !v)}
              aria-expanded={enginesOpen}
              aria-label={t('header.liveSafetyChecks')}
              className="inline-flex items-center justify-center gap-1 lg:gap-1.5 rounded-full border border-[rgba(148,163,184,0.16)] bg-[#0B1120] px-1.5 lg:px-2.5 py-1.5 min-h-[44px] md:min-h-0 font-mono text-[10px] lg:text-[11px] font-medium text-[#E8EEF7] hover:border-[rgba(125,178,255,0.45)] transition-colors duration-150 whitespace-nowrap shrink-0 tabular-nums"
            >
              <span
                className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                  isOnline && activeLiveCount > 0 ? 'bg-[#34D399]' : 'bg-[#FBBF24]'
                }`}
                aria-hidden="true"
              />
              <span className="hidden xl:inline">
                {isOnline
                  ? t('header.checksLiveShort', {
                      live: activeLiveCount,
                      total: totalEnginesCount,
                    })
                  : t('header.checksReadyShort', { total: totalEnginesCount })}
              </span>
              <span className="xl:hidden">
                {isOnline ? `${activeLiveCount}/${totalEnginesCount}` : `${totalEnginesCount}`}
              </span>
              <ChevronDown className="hidden lg:block w-3 h-3 text-[#8A94A6]" aria-hidden="true" />
            </button>

            {enginesOpen && (
              <div className="fixed inset-x-3 top-14 sm:inset-x-auto sm:top-auto sm:absolute sm:right-0 sm:mt-2 sm:w-84 vx-bench-panel p-3.5 shadow-2xl shadow-black/80 z-50 space-y-2.5">
                <div className="flex items-center justify-between gap-2 border-b border-[rgba(148,163,184,0.16)] pb-2">
                  <span className="text-xs font-semibold text-[#E8EEF7]">
                    {t('header.liveSafetyChecks')}
                  </span>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-[11px] font-mono tabular-nums text-[#7DB2FF]">
                      {t('header.checksLiveShort', {
                        live: activeLiveCount,
                        total: totalEnginesCount,
                      })}
                    </span>
                    <button
                      type="button"
                      onClick={() => setEnginesOpen(false)}
                      aria-label="Close safety checks panel"
                      className="rounded-[6px] p-1 text-[#8A94A6] hover:bg-[#111A2E] hover:text-[#E8EEF7] transition-colors duration-150"
                    >
                      <X className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </div>
                </div>
                <ul className="space-y-1.5 max-h-[65vh] sm:max-h-[75vh] overflow-y-auto">
                  {enginesList.map((eng) => (
                    <li
                      key={eng.id}
                      className="flex items-center justify-between gap-2 text-xs rounded-[8px] border border-[rgba(148,163,184,0.1)] bg-[#111A2E]/65 px-2.5 py-1.5"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-[#E8EEF7] truncate">{eng.name}</div>
                        <div className="text-[11px] text-[#8A94A6] truncate">{eng.role}</div>
                      </div>
                      <span
                        className={`inline-flex items-center gap-1 text-[11px] font-medium shrink-0 ${
                          eng.configured ? 'text-[#34D399]' : 'text-[#7DB2FF]'
                        }`}
                      >
                        {eng.configured ? (
                          <>
                            <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
                            {t('header.online')}
                          </>
                        ) : (
                          <>
                            <ShieldCheck className="w-3 h-3" aria-hidden="true" />
                            {t('header.offlineReady')}
                          </>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* 2. Compact 7-Language Switcher */}
          <select
            aria-label={t('header.interfaceLanguage')}
            value={language}
            onChange={(e) => setLanguage(e.target.value as SupportedLanguage)}
            className="rounded-[8px] border border-[rgba(148,163,184,0.16)] bg-[#0B1120] px-1 lg:px-2 py-1.5 min-h-[44px] md:min-h-0 max-w-[48px] lg:max-w-none text-[10.5px] lg:text-xs font-medium text-[#E8EEF7] hover:border-[rgba(148,163,184,0.32)] focus:border-[#7DB2FF] focus:outline-none transition-colors duration-150"
          >
            {COMPACT_LANG_OPTIONS.map((opt) => (
              <option key={opt.code} value={opt.code}>
                {opt.label}
              </option>
            ))}
          </select>

          {/* 3. Secondary Utilities: Install App + Sign In / Account Pill */}
          <span className="hidden md:inline-flex [&>button]:rounded-[8px] [&>button]:border-[rgba(148,163,184,0.16)] [&>button]:bg-[#0B1120] [&>button]:text-[#E8EEF7] [&>button]:hover:border-[rgba(125,178,255,0.45)] [&>button]:hover:bg-[#111A2E] [&>button]:px-1.5 lg:[&>button]:px-2.5 [&>button>span]:hidden lg:[&>button>span]:inline [&>button_svg]:text-[#7DB2FF]">
            <PWAInstallButton variant="header" />
          </span>

          {!firebaseUser ? (
            <button
              type="button"
              onClick={onGoogleSignIn}
              className="inline-flex items-center justify-center gap-1 rounded-[8px] border border-[rgba(125,178,255,0.35)] bg-[#111A2E] px-1.5 lg:px-2.5 py-1.5 min-h-[44px] md:min-h-0 text-[10.5px] lg:text-xs font-semibold text-[#7DB2FF] hover:bg-[#17233D] hover:text-[#E8EEF7] transition-colors duration-150 whitespace-nowrap shrink-0"
            >
              <span>{t('header.signIn')}</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => navigateTab('profile')}
              className="hidden sm:inline-flex items-center justify-center gap-1 rounded-[8px] border border-[rgba(52,211,153,0.35)] bg-[#0B1120] px-1.5 lg:px-2.5 py-1.5 min-h-[44px] md:min-h-0 text-[10.5px] lg:text-xs font-medium text-[#34D399] hover:bg-[#111A2E] transition-colors duration-150 whitespace-nowrap shrink-0"
            >
              <span>{firebaseUser.displayName?.split(' ')[0] || t('header.account')}</span>
            </button>
          )}

          {/* 4. High-Contrast Emergency Panic Mode CTA (Zero Neon Glare) */}
          <button
            type="button"
            onClick={onOpenPanicMode}
            className="inline-flex items-center justify-center gap-1 sm:gap-1.5 rounded-[8px] border border-[#F43F5E]/40 bg-[#B3122F] px-1.5 lg:px-3 py-1.5 min-h-[44px] md:min-h-0 text-[10.5px] lg:text-xs font-semibold text-white hover:bg-[#990F28] transition-colors duration-150 whitespace-nowrap shrink-0"
          >
            <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden lg:inline">{t('header.panicMode')}</span>
            <span className="hidden min-[430px]:inline lg:hidden">{t('header.panicShort')}</span>
            <span className="min-[430px]:hidden">{t('header.panicShort')}</span>
          </button>
        </div>
      </div>

      {/* Mobile Horizontally Scrollable 5-Tab Navigation Bar (< 768px) */}
      <nav
        aria-label="Primary Modules Mobile"
        className="md:hidden border-t border-[rgba(148,163,184,0.16)] bg-[#05080F]/95 px-3 py-1.5 flex items-center gap-1.5 overflow-x-auto whitespace-nowrap no-scrollbar"
      >
        {navItems.map(([tabId, label]) => {
          const isActive = activeTab === tabId;
          return (
            <button
              key={tabId}
              type="button"
              aria-current={isActive ? 'page' : undefined}
              onClick={() => navigateTab(tabId)}
              className={`relative inline-flex items-center justify-center px-3 py-2 min-h-[44px] rounded-[8px] text-xs font-medium transition-colors duration-150 whitespace-nowrap shrink-0 ${
                isActive
                  ? 'bg-[#111A2E] text-[#E8EEF7] border border-[rgba(125,178,255,0.35)]'
                  : 'text-[#8A94A6] hover:bg-[#0B1120] hover:text-[#E8EEF7] border border-transparent'
              }`}
            >
              <span>{label}</span>
              {isActive && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-2.5 bottom-0 h-[2px] rounded-full bg-[#7DB2FF]"
                />
              )}
            </button>
          );
        })}
        <span className="shrink-0 ml-auto pl-2">
          <PWAInstallButton variant="header" alwaysShowLabel />
        </span>
      </nav>
    </header>
  );
};
