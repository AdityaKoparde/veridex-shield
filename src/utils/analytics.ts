// Optional privacy-safe Google Analytics 4 (GA4) tracker.
// Initializes only when VITE_GA_MEASUREMENT_ID is explicitly configured.

declare global {
  interface Window {
    dataLayer?: unknown[];
    gtag?: (...args: unknown[]) => void;
  }
}

let analyticsInitialized = false;

function getMeasurementId(): string | null {
  const raw =
    typeof import.meta !== 'undefined' &&
    import.meta.env &&
    typeof import.meta.env.VITE_GA_MEASUREMENT_ID === 'string'
      ? import.meta.env.VITE_GA_MEASUREMENT_ID.trim()
      : '';
  if (!raw || !/^G-[A-Z0-9]{4,20}$/i.test(raw)) {
    return null;
  }
  return raw;
}

export function initTrafficAnalytics(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') return false;
  if (analyticsInitialized) return true;
  const measurementId = getMeasurementId();
  if (!measurementId) return false;

  analyticsInitialized = true;
  window.dataLayer = window.dataLayer || [];
  window.gtag = function gtag(...args: unknown[]) {
    window.dataLayer?.push(args);
  };
  window.gtag('js', new Date());
  window.gtag('config', measurementId, {
    anonymize_ip: true,
    send_page_view: true,
  });

  if (!document.querySelector(`script[data-veridex-ga="${measurementId}"]`)) {
    const script = document.createElement('script');
    script.async = true;
    script.src = `https://www.googletagmanager.com/gtag/js?id=${encodeURIComponent(measurementId)}`;
    script.setAttribute('data-veridex-ga', measurementId);
    document.head.appendChild(script);
  }
  return true;
}

export function trackPageView(tabName: string): void {
  if (typeof window === 'undefined' || !window.gtag) return;
  const measurementId = getMeasurementId();
  if (!measurementId) return;
  window.gtag('event', 'page_view', {
    page_title: `Veridex Shield - ${tabName}`,
    page_path: tabName === 'privacy' ? '/privacy' : `/#${tabName}`,
  });
}

export function trackScanEvent(params: {
  channel: string;
  verdict: string;
  cached?: boolean;
}): void {
  if (typeof window === 'undefined' || !window.gtag) return;
  const measurementId = getMeasurementId();
  if (!measurementId) return;
  window.gtag('event', 'veridex_scan_complete', {
    scan_channel: params.channel,
    scan_verdict: params.verdict,
    cache_hit: Boolean(params.cached),
  });
}
