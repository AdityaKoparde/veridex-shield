import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import type { SupportedLanguage } from '../data/veridexData';
import type { ThreatVerdict } from '../utils/scamEngine';
import type { ReviewCategory } from '../utils/reviews';
import {
  translateKey,
  translateReviewCategory,
  translateVerdict,
  type TranslationKey,
} from '../i18n/translations';

const STORAGE_KEY = 'veridex_ui_language';
const VALID_LANGUAGES: readonly SupportedLanguage[] = ['en', 'kn', 'hi', 'ta', 'te', 'mr', 'bn'];

export function isSupportedLanguage(val: unknown): val is SupportedLanguage {
  return typeof val === 'string' && (VALID_LANGUAGES as readonly string[]).includes(val);
}

interface LanguageContextValue {
  language: SupportedLanguage;
  setLanguage: (lang: SupportedLanguage) => void;
  t: (key: TranslationKey, vars?: Record<string, string | number>) => string;
  tVerdict: (verdict: ThreatVerdict | string) => string;
  tCategory: (category: ReviewCategory) => string;
}

const LanguageContext = createContext<LanguageContextValue>({
  language: 'en',
  setLanguage: () => {},
  t: (key, vars) => translateKey('en', key, vars),
  tVerdict: (v) => String(v),
  tCategory: (c) => c,
});

export const LanguageProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [language, setLanguageState] = useState<SupportedLanguage>(() => {
    if (typeof window === 'undefined') return 'en';
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      return isSupportedLanguage(saved) ? saved : 'en';
    } catch {
      return 'en';
    }
  });

  const setLanguage = useCallback((lang: SupportedLanguage) => {
    const safe = isSupportedLanguage(lang) ? lang : 'en';
    setLanguageState(safe);
    if (typeof window !== 'undefined') {
      try {
        window.localStorage.setItem(STORAGE_KEY, safe);
      } catch {
        // ignore storage quota errors
      }
    }
  }, []);

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = language;
    }
  }, [language]);

  const t = useCallback(
    (key: TranslationKey, vars?: Record<string, string | number>) =>
      translateKey(language, key, vars),
    [language]
  );

  const tVerdict = useCallback(
    (verdict: ThreatVerdict | string) => translateVerdict(language, verdict),
    [language]
  );

  const tCategory = useCallback(
    (category: ReviewCategory) => translateReviewCategory(language, category),
    [language]
  );

  return (
    <LanguageContext.Provider value={{ language, setLanguage, t, tVerdict, tCategory }}>
      {children}
    </LanguageContext.Provider>
  );
};

export function useLanguage(): LanguageContextValue {
  return useContext(LanguageContext);
}
