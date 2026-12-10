import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowRight,
  ExternalLink,
  MessageCircle,
  PhoneCall,
  Send,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import { LANGUAGE_LABELS, type SupportedLanguage } from '../data/veridexData';
import {
  buildDeterministicChatReply,
  extractChatActionPills,
  type ChatActionPill,
  type LatestScanContext,
} from '../utils/chatSupport';
import { sanitizePlainInput, sanitizeSafeHref } from '../utils/urlSanitizer';
import { useLanguage } from '../contexts/LanguageContext';

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  actionPills?: ChatActionPill[];
}

interface SupportChatDrawerProps {
  uiLanguage: SupportedLanguage;
  onChangeLanguage: (lang: SupportedLanguage) => void;
  activeTab: string;
  latestScan: LatestScanContext | null;
  onNavigateTab: (tab: 'social' | 'matrix') => void;
}

const QUICK_STARTERS = [
  'How do I use this app?',
  "I'm on a suspicious police/CBI call",
  'I clicked a scam link / lost money',
];

const INITIAL_GREETING: Record<SupportedLanguage, string> = {
  en: 'Hi — I am your Veridex Shield Support Guide. Ask me how to use any tool here, or tell me what happened if you need urgent scam recovery steps.',
  kn: 'ನಮಸ್ಕಾರ — ನಾನು Veridex Shield ಸಹಾಯ ಮಾರ್ಗದರ್ಶಿ. ಆ್ಯಪ್ ಬಳಸುವ ವಿಧಾನ ಅಥವಾ ಸೈಬರ್ ವಂಚನೆಯಿಂದ ತಕ್ಷಣದ ರಕ್ಷಣಾ ಕ್ರಮಗಳ ಬಗ್ಗೆ ಕೇಳಿ.',
  hi: 'नमस्ते — मैं Veridex Shield सपोर्ट गाइड हूँ। ऐप का उपयोग कैसे करें या किसी साइबर ठगी से तुरंत बचाव के कदम पूछें।',
  ta: 'வணக்கம் — நான் Veridex Shield உதவி வழிகாட்டி. ஆப் பயன்பாடு அல்லது சைபர் மோசடி மீட்பு படிகளைக் கேளுங்கள்.',
  te: 'నమస్కారం — నేను Veridex Shield సపోర్ట్ గైడ్. యాప్ వాడకం లేదా సైబర్ మోసం రికవరీ దశల గురించి అడగండి.',
  mr: 'नमस्कार — मी Veridex Shield सपोर्ट गाईड आहे. अ‍ॅप कसे वापरावे किंवा सायबर फसवणुकीपासून बचावाचे टप्पे विचारा.',
  bn: 'নমস্কার — আমি Veridex Shield সাপোর্ট গাইড। অ্যাপ ব্যবহার বা সাইবার প্রতারণা থেকে উদ্ধারের ধাপ সম্পর্কে জিজ্ঞাসা করুন।',
};

export const SupportChatDrawer: React.FC<SupportChatDrawerProps> = ({
  uiLanguage,
  onChangeLanguage,
  activeTab,
  latestScan,
  onNavigateTab,
}) => {
  const { t, tVerdict } = useLanguage();
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      text: INITIAL_GREETING[uiLanguage] || INITIAL_GREETING.en,
    },
  ]);

  const scrollRef = useRef<HTMLDivElement | null>(null);

  // Keep welcome message synced when no user turns have happened yet
  useEffect(() => {
    setMessages((prev) => {
      if (prev.length === 1 && prev[0].id === 'welcome') {
        return [
          {
            id: 'welcome',
            role: 'assistant',
            text: INITIAL_GREETING[uiLanguage] || INITIAL_GREETING.en,
          },
        ];
      }
      return prev;
    });
  }, [uiLanguage]);

  useEffect(() => {
    if (open && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, open, loading]);

  const sendMessage = async (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed || loading) return;

    const userMsg: ChatMessage = {
      id: `u_${Date.now()}`,
      role: 'user',
      text: trimmed,
    };

    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput('');
    setLoading(true);

    try {
      const resp = await fetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: trimmed,
          language: uiLanguage,
          uiLanguage,
          activeTab,
          latestScan,
          history: nextHistory.slice(-6).map((m) => ({ role: m.role, text: m.text })),
        }),
      });

      if (resp.ok) {
        const data = (await resp.json()) as {
          reply?: string;
          actionPills?: ChatActionPill[];
        };
        const replyText =
          data.reply?.trim() ||
          buildDeterministicChatReply({ message: trimmed, uiLanguage, latestScan });
        const pills = Array.isArray(data.actionPills)
          ? data.actionPills
          : extractChatActionPills(replyText);

        setMessages((prev) => [
          ...prev,
          {
            id: `a_${Date.now()}`,
            role: 'assistant',
            text: replyText,
            actionPills: pills,
          },
        ]);
      } else {
        throw new Error(`HTTP ${resp.status}`);
      }
    } catch {
      const fallbackText = buildDeterministicChatReply({
        message: trimmed,
        uiLanguage,
        latestScan,
      });
      setMessages((prev) => [
        ...prev,
        {
          id: `a_${Date.now()}`,
          role: 'assistant',
          text: fallbackText,
          actionPills: extractChatActionPills(fallbackText),
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const renderPill = (pill: ChatActionPill) => {
    if (pill.kind === 'tel') {
      return (
        <a
          key={pill.id}
          href={sanitizeSafeHref(pill.target)}
          className="inline-flex items-center gap-1.5 rounded-full bg-[#FF2E63]/20 border border-[#FF2E63]/45 px-2.5 py-1 text-[11px] font-semibold text-[#FF85A6] hover:bg-[#FF2E63]/30 transition-colors"
        >
          <PhoneCall className="w-3 h-3 shrink-0" aria-hidden="true" />
          <span>{pill.label}</span>
        </a>
      );
    }
    if (pill.kind === 'tab') {
      return (
        <button
          key={pill.id}
          type="button"
          onClick={() => {
            onNavigateTab(pill.target as 'social' | 'matrix');
          }}
          className="inline-flex items-center gap-1.5 rounded-full bg-[#00F0FF]/15 border border-[#00F0FF]/40 px-2.5 py-1 text-[11px] font-semibold text-[#00F0FF] hover:bg-[#00F0FF]/25 transition-colors"
        >
          <span>{pill.label}</span>
          <ArrowRight className="w-3 h-3 shrink-0" aria-hidden="true" />
        </button>
      );
    }
    return (
      <a
        key={pill.id}
        href={sanitizeSafeHref(pill.target)}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex items-center gap-1.5 rounded-full bg-white/5 border border-white/15 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-[#00F0FF]/40 hover:text-[#00F0FF] transition-colors"
      >
        <span>{pill.label}</span>
        <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
      </a>
    );
  };

  return (
    <div className="fixed bottom-4 right-4 z-50 flex flex-col items-end">
      {open && (
        <section
          aria-label="Veridex Victim-Support and App Guide Chat"
          className="mb-3 w-[min(400px,calc(100vw-2rem))] h-[min(560px,78vh)] rounded-2xl border border-[#00F0FF]/25 bg-[#080F24]/95 backdrop-blur-2xl shadow-2xl shadow-black/70 flex flex-col overflow-hidden"
        >
          {/* Drawer Header */}
          <div className="flex items-center justify-between gap-2 px-4 py-3 border-b border-white/10 bg-[#0B1430]/90">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-lg bg-[#00F0FF]/15 border border-[#00F0FF]/35 flex items-center justify-center shrink-0">
                <ShieldCheck className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <div className="text-xs font-bold text-white truncate">
                  {t('chat.title')}
                </div>
                <div className="text-[11px] text-slate-400 truncate">
                  {t('chat.subtitle')}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <select
                aria-label="Chat Language"
                value={uiLanguage}
                onChange={(e) => onChangeLanguage(e.target.value as SupportedLanguage)}
                className="rounded-md border border-white/15 bg-[#060B19] px-1.5 py-1 text-[11px] text-slate-200 focus:border-[#00F0FF] focus:outline-none"
              >
                {(Object.keys(LANGUAGE_LABELS) as SupportedLanguage[]).map((code) => (
                  <option key={code} value={code}>
                    {code.toUpperCase()}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close support chat"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white transition-colors"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          {/* Scan-Aware Context Indicator */}
          {latestScan && (
            <div className="px-4 py-1.5 border-b border-white/10 bg-[#00F0FF]/5 flex items-center justify-between gap-2 text-[11px]">
              <span className="inline-flex items-center gap-1.5 text-[#00F0FF] truncate">
                <Sparkles className="w-3 h-3 shrink-0" aria-hidden="true" />
                <span className="truncate">
                  Scan Context: {latestScan.scamLabel} ({latestScan.riskScore}/100)
                </span>
              </span>
              <span
                className={`font-semibold shrink-0 ${
                  latestScan.verdict === 'Potentially Fraudulent'
                    ? 'text-[#FF2E63]'
                    : latestScan.verdict === 'Suspicious'
                      ? 'text-amber-400'
                      : 'text-emerald-400'
                }`}
              >
                {tVerdict(latestScan.verdict)}
              </span>
            </div>
          )}

          {/* Message Feed */}
          <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 space-y-3">
            {messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}
              >
                  <div
                    className={`max-w-[88%] rounded-2xl px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-line ${
                      msg.role === 'user'
                        ? 'bg-[#00F0FF]/15 border border-[#00F0FF]/35 text-slate-100 rounded-br-sm'
                        : 'bg-[#0E1838]/90 border border-white/10 text-slate-200 rounded-bl-sm'
                    }`}
                  >
                    {msg.text.split(/(\*\*[^*]+\*\*)/g).map((part, idx) =>
                      part.startsWith('**') && part.endsWith('**') && part.length > 4 ? (
                        <strong key={idx} className="font-semibold text-white">
                          {part.slice(2, -2)}
                        </strong>
                      ) : (
                        <React.Fragment key={idx}>{part}</React.Fragment>
                      )
                    )}
                  </div>
                {msg.role === 'assistant' && msg.actionPills && msg.actionPills.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5 max-w-[92%]">
                    {msg.actionPills.map(renderPill)}
                  </div>
                )}
              </div>
            ))}

            {loading && (
              <div className="flex items-start">
                <div className="rounded-2xl rounded-bl-sm bg-[#0E1838]/90 border border-white/10 px-3.5 py-2.5 text-xs text-slate-400">
                  {t('chat.thinking')}
                </div>
              </div>
            )}
          </div>

          {/* Quick-Starter Chips */}
          <div className="px-3 pb-2 flex flex-wrap gap-1.5 border-t border-white/5 pt-2 bg-[#070D1F]">
            {([
              t('chat.starter1'),
              t('chat.starter2'),
              t('chat.starter3'),
            ]).map((q) => (
              <button
                key={q}
                type="button"
                disabled={loading}
                onClick={() => sendMessage(q)}
                className="rounded-full border border-white/12 bg-white/5 px-2.5 py-1 text-[11px] text-slate-300 hover:border-[#00F0FF]/45 hover:text-[#00F0FF] transition-colors text-left"
              >
                {q}
              </button>
            ))}
          </div>

          {/* Input Composer */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage(input);
            }}
            className="p-3 border-t border-white/10 bg-[#0B1430]/90 flex items-center gap-2"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(sanitizePlainInput(e.target.value, 600))}
              placeholder={t('chat.placeholder')}
              className="flex-1 min-w-0 rounded-xl hud-input px-3 py-2 text-xs placeholder:text-slate-500"
            />
            <button
              type="submit"
              disabled={loading || !input.trim()}
              aria-label="Send message"
              className="rounded-xl bg-[#00F0FF] p-2 text-[#060B19] hover:bg-[#33f3ff] disabled:opacity-40 transition-colors shrink-0"
            >
              <Send className="w-4 h-4" aria-hidden="true" />
            </button>
          </form>
        </section>
      )}

      {/* Floating Launcher Pill */}
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="inline-flex items-center gap-2 rounded-full border border-[#00F0FF]/45 bg-[#0B1430]/95 backdrop-blur-xl px-4 py-2.5 text-xs font-bold text-white shadow-lg shadow-black/60 hover:border-[#00F0FF] hover:shadow-[0_0_20px_rgba(0,240,255,0.25)] transition-all"
      >
        <MessageCircle className="w-4 h-4 text-[#00F0FF]" aria-hidden="true" />
        <span>{t('chat.launcher')}</span>
        {latestScan && latestScan.riskScore >= 75 && (
          <span className="w-2 h-2 rounded-full bg-[#FF2E63]" aria-hidden="true" />
        )}
      </button>
    </div>
  );
};
