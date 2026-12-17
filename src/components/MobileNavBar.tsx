import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Box,
  CheckCircle2,
  History,
  Link2Off,
  LogIn,
  Menu,
  ScanSearch,
  Shield,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  WifiOff,
  X,
} from 'lucide-react';
import type { User } from 'firebase/auth';
import { type SupportedLanguage } from '../data/veridexData';
import { useLanguage } from '../contexts/LanguageContext';
import type { ThreatEngineStatusItem } from './AnalyzerWorkbench';
import type { PrimaryTab } from './GlobalHeader';
import { PWAInstallButton } from './PWAInstallButton';
import { getRecoveryLocalePack } from '../v2/recoveryContent';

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

interface MobileNavBarProps {
  activeTab: PrimaryTab;
  navigateTab: (tab: PrimaryTab, options?: { linkStep?: 1 | 2 | 3; ledgerId?: string }) => void;
  isOnline: boolean;
  threatEngines: ThreatEngineStatusItem[];
  firebaseUser: User | null;
  onGoogleSignIn: () => void;
  onOpenPanicMode: () => void;
}

const VeridexMobileEmblem: React.FC = () => (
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

export const MobileNavBar: React.FC<MobileNavBarProps> = ({
  activeTab,
  navigateTab,
  isOnline,
  threatEngines,
  firebaseUser,
  onGoogleSignIn,
  onOpenPanicMode,
}) => {
  const { language, setLanguage, t } = useLanguage();
  const recoveryPack = getRecoveryLocalePack(language);
  const [menuOpen, setMenuOpen] = useState(false);

  const enginesList = threatEngines.length > 0 ? threatEngines : FALLBACK_ENGINES;
  const totalEnginesCount = enginesList.length;
  const activeLiveCount = enginesList.filter((e) => e.configured).length;

  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [menuOpen]);

  const bottomItems = [
    { tabId: 'analyzer' as const, label: t('nav.scanner'), Icon: ScanSearch },
    { tabId: 'social' as const, label: t('nav.social'), Icon: Shield },
    { tabId: 'matrix' as const, label: t('nav.matrix'), Icon: Link2Off },
    { tabId: 'pipeline3d' as const, label: t('nav.pipeline3d'), Icon: Box },
    { tabId: 'history' as const, label: t('nav.history'), Icon: History },
  ];

  const moreSheet =
    menuOpen && typeof document !== 'undefined'
      ? createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Mobile menu and safety checks"
            onClick={() => setMenuOpen(false)}
            className="fixed inset-0 z-50 md:hidden flex items-end bg-black/70 backdrop-blur-sm"
          >
            <div
              onClick={(e) => e.stopPropagation()}
              className="w-full rounded-t-2xl border-t border-[rgba(148,163,184,0.16)] bg-[#0B1120] p-4 pb-[calc(1rem+env(safe-area-inset-bottom))] shadow-2xl shadow-black/90 max-h-[85vh] flex flex-col gap-3.5"
            >
              <div
                aria-hidden="true"
                className="w-10 h-1 rounded-full bg-[rgba(148,163,184,0.3)] mx-auto shrink-0"
              />

              <div className="flex items-center justify-between gap-2 border-b border-[rgba(148,163,184,0.16)] pb-2.5 shrink-0">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="text-sm font-semibold text-[#E8EEF7] truncate">
                    {t('brand.name')}
                  </span>
                  <span className="rounded-[4px] border border-[rgba(148,163,184,0.16)] bg-[#111A2E] px-1.5 py-0.5 font-mono text-[10px] text-[#8A94A6] leading-none">
                    v0.2
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setMenuOpen(false)}
                  aria-label="Close mobile menu"
                  className="inline-flex items-center justify-center min-w-[44px] min-h-[44px] -mr-2 rounded-[8px] text-[#8A94A6] hover:bg-[#111A2E] hover:text-[#E8EEF7]"
                >
                  <X className="w-4 h-4" aria-hidden="true" />
                </button>
              </div>

              {/* Account + PWA Install Controls */}
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {!firebaseUser ? (
                  <button
                    type="button"
                    onClick={() => {
                      setMenuOpen(false);
                      onGoogleSignIn();
                    }}
                    className="flex-1 min-w-[130px] inline-flex items-center justify-center gap-1.5 rounded-[8px] border border-[rgba(125,178,255,0.38)] bg-[#111A2E] px-3 min-h-[44px] text-xs font-semibold text-[#7DB2FF] hover:bg-[#17233D] transition-colors duration-150"
                  >
                    <LogIn className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>{t('header.signIn')}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => {
                      setMenuOpen(false);
                      navigateTab('profile');
                    }}
                    className="flex-1 min-w-[130px] inline-flex items-center justify-center gap-1.5 rounded-[8px] border border-[rgba(52,211,153,0.35)] bg-[#05080F] px-3 min-h-[44px] text-xs font-medium text-[#34D399] hover:bg-[#111A2E] transition-colors duration-150"
                  >
                    <UserCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span className="truncate">
                      {firebaseUser.displayName?.split(' ')[0] || t('header.account')}
                    </span>
                  </button>
                )}

                <span className="flex-1 min-w-[130px] [&>button]:w-full [&>button]:justify-center [&>button]:min-h-[44px] [&>button]:rounded-[8px] [&>button]:border-[rgba(148,163,184,0.16)] [&>button]:bg-[#05080F] [&>button]:text-[#E8EEF7]">
                  <PWAInstallButton variant="header" alwaysShowLabel />
                </span>
              </div>

              {/* Recovery Playbook Entry ("I already lost money") */}
              <button
                type="button"
                data-testid="mobile-menu-recovery-entry"
                onClick={() => {
                  setMenuOpen(false);
                  navigateTab('recovery');
                }}
                className="w-full inline-flex items-center justify-between gap-2 rounded-[8px] border border-[rgba(125,178,255,0.38)] bg-[#111A2E] px-3.5 min-h-[44px] text-xs font-semibold text-[#E8EEF7] hover:border-[#7DB2FF] hover:text-[#7DB2FF] transition-colors shrink-0"
              >
                <span>{recoveryPack.entryLabel}</span>
                <span className="font-mono text-[10px] text-[#7DB2FF]">10 STEPS →</span>
              </button>

              {!isOnline && (
                <div className="flex items-center gap-2 rounded-[8px] border border-[#FBBF24]/35 bg-[#05080F] px-3 py-2 text-xs text-[#FBBF24] shrink-0">
                  <WifiOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>{t('header.offline')}</span>
                </div>
              )}

              {/* Live Safety Checks (8/8 Engine Status) */}
              <div className="flex flex-col min-h-0 gap-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[#E8EEF7]">
                    {t('header.liveSafetyChecks')}
                  </span>
                  <span className="inline-flex items-center gap-1.5 font-mono text-[11px] tabular-nums text-[#7DB2FF]">
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        isOnline && activeLiveCount > 0 ? 'bg-[#34D399]' : 'bg-[#FBBF24]'
                      }`}
                      aria-hidden="true"
                    />
                    {t('header.checksLiveShort', {
                      live: activeLiveCount,
                      total: totalEnginesCount,
                    })}
                  </span>
                </div>

                <ul className="space-y-1.5 overflow-y-auto pr-0.5 max-h-[38vh]">
                  {enginesList.map((eng) => (
                    <li
                      key={eng.id}
                      className="flex items-center justify-between gap-2 text-xs rounded-[8px] border border-[rgba(148,163,184,0.12)] bg-[#111A2E]/65 px-2.5 py-2"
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
            </div>
          </div>,
          document.body
        )
      : null;

  return (
    <>
      {/* Compact Mobile Top Bar (< 768px): 3 crisp items on 1 row */}
      <header className="no-print md:hidden sticky top-0 z-40 h-14 border-b border-[rgba(148,163,184,0.16)] bg-[#05080F]/95 backdrop-blur-md">
        <div className="mx-auto flex h-full items-center justify-between gap-1.5 px-2.5">
          {/* Item 1 (Left): Emblem + Compact Brand Name */}
          <button
            type="button"
            title={t('brand.titleTip')}
            onClick={() => navigateTab('analyzer')}
            className="flex items-center gap-1.5 min-h-[44px] min-w-0 rounded-[8px] px-1 -ml-1 text-[#E8EEF7] hover:bg-[#0B1120] transition-colors duration-150"
          >
            <span className="w-7 h-7 rounded-[8px] bg-[#0B1120] border border-[rgba(148,163,184,0.16)] flex items-center justify-center shrink-0">
              <VeridexMobileEmblem />
            </span>
            <span className="text-[13px] font-semibold tracking-tight whitespace-nowrap">
              Veridex<span className="hidden min-[390px]:inline"> Shield</span>
            </span>
          </button>

          {/* Items 2 & 3 + More Drawer Trigger (Right) */}
          <div className="flex items-center gap-1 shrink-0">
            <select
              aria-label={t('header.interfaceLanguage')}
              value={language}
              onChange={(e) => setLanguage(e.target.value as SupportedLanguage)}
              className="rounded-[8px] border border-[rgba(148,163,184,0.16)] bg-[#0B1120] px-1.5 py-1.5 min-h-[44px] max-w-[66px] text-[11px] font-medium text-[#E8EEF7] focus:border-[#7DB2FF] focus:outline-none transition-colors duration-150"
            >
              {COMPACT_LANG_OPTIONS.map((opt) => (
                <option key={opt.code} value={opt.code}>
                  {opt.label}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => setMenuOpen(true)}
              aria-expanded={menuOpen}
              aria-label="More options & safety checks"
              className="relative inline-flex items-center justify-center min-w-[44px] min-h-[44px] rounded-[8px] border border-[rgba(148,163,184,0.16)] bg-[#0B1120] text-[#E8EEF7] hover:border-[rgba(125,178,255,0.45)] transition-colors duration-150 shrink-0"
            >
              <Menu className="w-4 h-4 text-[#8A94A6]" aria-hidden="true" />
              {!isOnline && (
                <span
                  aria-hidden="true"
                  className="absolute top-2 right-2 w-1.5 h-1.5 rounded-full bg-[#FBBF24]"
                />
              )}
            </button>

            <button
              type="button"
              onClick={onOpenPanicMode}
              className="inline-flex items-center justify-center gap-1 rounded-[8px] border border-[#F43F5E]/40 bg-[#B3122F] px-2 min-[390px]:px-2.5 min-h-[44px] text-[11px] font-semibold text-white hover:bg-[#990F28] transition-colors duration-150 whitespace-nowrap shrink-0"
            >
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{t('header.panicShort')}</span>
            </button>
          </div>
        </div>
      </header>

      {/* Fixed Thumb-Zone 5-Tab Bottom Navigation Bar (< 768px) */}
      <nav
        aria-label="Primary Modules Mobile"
        className="no-print md:hidden fixed bottom-0 inset-x-0 z-40 border-t border-[rgba(148,163,184,0.16)] bg-[#05080F]/95 backdrop-blur-md pb-[env(safe-area-inset-bottom)]"
      >
        <div className="grid grid-cols-5 items-stretch min-h-[56px] px-0.5">
          {bottomItems.map(({ tabId, label, Icon }) => {
            const isActive = activeTab === tabId;
            return (
              <button
                key={tabId}
                type="button"
                aria-current={isActive ? 'page' : undefined}
                aria-label={label}
                title={label}
                onClick={() => navigateTab(tabId)}
                className={`relative flex flex-col items-center justify-center gap-0.5 min-h-[48px] min-w-0 px-0.5 py-1 rounded-[8px] transition-colors duration-150 ${
                  isActive ? 'text-[#7DB2FF]' : 'text-[#8A94A6] active:text-[#E8EEF7]'
                }`}
              >
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute top-0 inset-x-2.5 h-[2px] rounded-full bg-[#7DB2FF]"
                  />
                )}
                <Icon className="w-[17px] h-[17px] shrink-0" aria-hidden="true" />
                <span className="w-full line-clamp-2 text-center text-[9.5px] font-medium !leading-[1.2] break-words">
                  {label}
                </span>
              </button>
            );
          })}
        </div>
      </nav>

      {moreSheet}
    </>
  );
};
