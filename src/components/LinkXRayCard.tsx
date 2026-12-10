import React from 'react';
import { ArrowRight, CheckCircle2, Eye, ShieldAlert, Skull } from 'lucide-react';
import type { ParsedUrlIndicator } from '../utils/scamEngine';
import type { ParsedUpiUri } from '../utils/binaryForensics';
import { useLanguage } from '../contexts/LanguageContext';

interface LinkXRayCardProps {
  urlIndicators: ParsedUrlIndicator[];
  upiParsed?: ParsedUpiUri | null;
}

export const LinkXRayCard: React.FC<LinkXRayCardProps> = ({ urlIndicators, upiParsed }) => {
  const { t } = useLanguage();

  if (urlIndicators.length === 0 && !upiParsed) return null;

  const primary = urlIndicators[0];

  const getVisualClaimAndDestination = (ind: ParsedUrlIndicator) => {
    const destRoot = ind.registrableDomain || ind.domain;
    const hasIdnDecode = Boolean(ind.decodedDomain && ind.decodedDomain !== ind.domain);

    if (ind.hasCredentialSpoofing) {
      return {
        youSee: ind.credentialUserHint ? `${ind.credentialUserHint}@` : 'sbi.co.in@',
        youGoTo: destRoot,
        fullHost: ind.domain,
        decodedHost: hasIdnDecode ? ind.decodedDomain : null,
        badge: 'CREDENTIAL TRAP',
        reason: t('xray.spoofAlert'),
        danger: true,
        verified: false,
      };
    }
    if (ind.hasOpenRedirect && ind.redirectTargetHost) {
      return {
        youSee: ind.domain,
        youGoTo: ind.redirectTargetHost,
        fullHost: ind.domain,
        decodedHost: hasIdnDecode ? ind.decodedDomain : null,
        badge: 'OPEN REDIRECT',
        reason: t('xray.redirectAlert'),
        danger: true,
        verified: false,
      };
    }
    if (ind.isHyphenatedOfficialTldSpoof || ind.isEmbeddedOfficialSubdomainSpoof) {
      return {
        youSee: ind.isEmbeddedOfficialSubdomainSpoof && ind.subdomain ? `${ind.subdomain}.*` : ind.domain,
        youGoTo: destRoot,
        fullHost: ind.domain,
        decodedHost: hasIdnDecode ? ind.decodedDomain : null,
        badge: 'CRITICAL BRAND SPOOF',
        reason: ind.flags[0] || t('xray.cloneAlert'),
        danger: true,
        verified: false,
      };
    }
    if (ind.hasPunycodeOrHomoglyph) {
      return {
        youSee: ind.decodedDomain || ind.domain,
        youGoTo: destRoot,
        fullHost: ind.domain,
        decodedHost: hasIdnDecode ? ind.decodedDomain : null,
        badge: 'HOMOGRAPH / IDN SPOOF',
        reason: ind.flags[0] || t('xray.cloneAlert'),
        danger: true,
        verified: false,
      };
    }
    if (ind.brandSimilarityMatch || ind.brandImpersonation || ind.isCriticalSpoof || ind.isIpHost || ind.suspiciousTld || ind.isShortener) {
      const lookalikeLabel = ind.brandImpersonation || ind.brandSimilarityMatch;
      return {
        youSee: lookalikeLabel ? `${lookalikeLabel} (Lookalike)` : ind.url.slice(0, 42),
        youGoTo: destRoot,
        fullHost: ind.domain,
        decodedHost: hasIdnDecode ? ind.decodedDomain : null,
        badge: ind.isCriticalSpoof ? 'CRITICAL BRAND SPOOF' : ind.isShortener ? 'MASKED SHORTENER' : 'SUSPICIOUS DESTINATION',
        reason: ind.flags[0] || t('xray.cloneAlert'),
        danger: true,
        verified: false,
      };
    }
    if (ind.flags.some((f) => f.includes('Allowlist'))) {
      return {
        youSee: ind.domain,
        youGoTo: destRoot,
        fullHost: ind.domain,
        decodedHost: null,
        badge: 'VERIFIED OFFICIAL ROOT',
        reason: t('xray.officialSafe'),
        danger: false,
        verified: true,
      };
    }
    return {
      youSee: ind.domain,
      youGoTo: destRoot,
      fullHost: ind.domain,
      decodedHost: hasIdnDecode ? ind.decodedDomain : null,
      badge: null,
      reason: ind.flags[0] || t('xray.officialSafe'),
      danger: false,
      verified: false,
    };
  };

  const xray = primary ? getVisualClaimAndDestination(primary) : null;

  return (
    <div className="rounded-xl border border-[#00F0FF]/25 bg-[#060B19]/85 p-4 space-y-3 overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="inline-flex items-center gap-1.5 font-bold uppercase tracking-wider text-[#00F0FF]">
          <Eye className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>{t('xray.title')}</span>
        </span>
        <div className="flex items-center gap-2">
          {xray?.badge && (
            <span
              className={`rounded-md px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider ${
                xray.danger
                  ? 'border border-[#FF2E63]/50 bg-[#FF2E63]/15 text-[#FF8AA8]'
                  : xray.verified
                    ? 'border border-emerald-400/40 bg-emerald-500/15 text-emerald-300'
                    : 'border border-white/15 bg-white/5 text-slate-300'
              }`}
            >
              {xray.badge}
            </span>
          )}
          {urlIndicators.length > 1 && (
            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
              +{urlIndicators.length - 1} more URL(s)
            </span>
          )}
        </div>
      </div>

      {xray && (
        <div className="space-y-2.5">
          <div className="grid grid-cols-1 sm:grid-cols-[1fr_auto_1fr] items-center gap-2.5">
            {/* What you see */}
            <div className="rounded-xl border border-white/12 bg-white/[0.04] p-3 min-w-0">
              <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                {t('xray.youSee')}
              </div>
              <div className="font-mono text-xs sm:text-sm font-bold text-white break-all mt-1">
                {xray.youSee}
              </div>
              {xray.fullHost && xray.fullHost !== xray.youSee && (
                <div className="font-mono text-[10px] text-slate-400 break-all mt-1">
                  Host: {xray.fullHost}
                </div>
              )}
            </div>

            {/* Animated X-Ray Beam */}
            <div className="flex sm:flex-col items-center justify-center gap-1 px-1">
              <div className="relative h-1.5 w-16 sm:w-20 rounded-full bg-white/10 overflow-hidden">
                <div
                  className={`h-full w-1/2 rounded-full animate-scan-sweep ${
                    xray.danger ? 'bg-[#FF2E63]' : 'bg-[#00F0FF]'
                  }`}
                />
              </div>
              <ArrowRight
                className={`w-4 h-4 ${
                  xray.danger ? 'text-[#FF2E63]' : xray.verified ? 'text-emerald-400' : 'text-[#00F0FF]'
                }`}
                aria-hidden="true"
              />
            </div>

            {/* Where you actually go */}
            <div
              className={`rounded-xl border p-3 min-w-0 ${
                xray.danger
                  ? 'border-[#FF2E63]/55 bg-[#FF2E63]/12 shadow-[0_0_20px_rgba(255,46,99,0.16)]'
                  : xray.verified
                    ? 'border-emerald-400/45 bg-emerald-500/10'
                    : 'border-[#00F0FF]/35 bg-[#00F0FF]/8'
              }`}
            >
              <div
                className={`text-[10px] font-bold uppercase tracking-wider flex items-center gap-1 ${
                  xray.danger ? 'text-[#FF8AA8]' : xray.verified ? 'text-emerald-300' : 'text-[#00F0FF]'
                }`}
              >
                {xray.danger ? (
                  <Skull className="w-3 h-3 shrink-0" aria-hidden="true" />
                ) : (
                  <CheckCircle2 className="w-3 h-3 shrink-0" aria-hidden="true" />
                )}
                <span>{t('xray.youGoTo')} (Registrable Root)</span>
              </div>
              <div
                className={`font-mono text-xs sm:text-sm font-extrabold break-all mt-1 ${
                  xray.danger ? 'text-white' : xray.verified ? 'text-emerald-200' : 'text-white'
                }`}
              >
                {xray.youGoTo}
              </div>
              {xray.decodedHost && (
                <div className="font-mono text-[10px] text-amber-300 break-all mt-1">
                  Decoded Punycode Host: {xray.decodedHost}
                </div>
              )}
            </div>
          </div>

          <div
            className={`text-xs flex items-start gap-1.5 ${
              xray.danger ? 'text-[#FF8AA8]' : xray.verified ? 'text-emerald-300' : 'text-slate-300'
            }`}
          >
            {xray.danger ? (
              <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
            )}
            <span>{xray.reason}</span>
          </div>
        </div>
      )}

      {upiParsed && (
        <div className="rounded-lg border border-amber-400/35 bg-amber-950/20 px-3 py-2 text-xs text-amber-200 font-mono break-all">
          {t('xray.upiPay', {
            vpa: upiParsed.payeeVpa || 'Unknown VPA',
          })}{' '}
          {upiParsed.amountInr ? `(INR ${upiParsed.amountInr})` : ''}
        </div>
      )}
    </div>
  );
};
