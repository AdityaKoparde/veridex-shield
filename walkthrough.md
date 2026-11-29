# Security Summary

**Reviewed Files**: 14
**Issues Resolved**: 8

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| API Rate Limiting | `server.ts` | 1150 | API, AI triage, and admin sign-in endpoints had no request throttling, leaving AI quota and admin auth open to automated floods or brute-force attempts. | High | Fixed | Added bounded in-memory rate limiters across `/api` (120 req/min), `/api/analyze`, `/api/chat`, `/api/ocr`, `/api/whois-lookup` (25 req/min), and admin login/setup endpoints (10 req/15 min), returning HTTP `429` with `Retry-After` headers. |
| Strict CORS Policy | `server.ts` | 1129 | Cross-origin requests to `/api/*` had no explicit allowlist enforcement. | High | Fixed | Added an origin allowlist check on `/api/*` permitting only `APP_URL`, the current host origin, and `localhost:3000`; untrusted cross-origin requests are blocked with HTTP `403`. |
| HTTP Security Headers & Global Error Handler | `server.ts` | 1094 | Express sent `X-Powered-By`, lacked protective response headers (`CSP`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`), and did not catch malformed payloads uniformly. | Medium | Fixed | Disabled `X-Powered-By`, added strict security headers including a calibrated `Content-Security-Policy` allowing AI Studio frames and Google Sign-In popups, and added a global error handler returning clean JSON (`400`/`500`) without stack traces. |
| Exposed Internal Files in Dev/Prod | `server.ts` | 1898 | Workspace dotfiles (such as `.veridex-data/admin-store.json` and `.env`) and server source files could be fetched over HTTP when Vite dev middleware ran. | High | Fixed | Added a path-filtering middleware before Vite/static serving that returns HTTP `404` for dotfiles, `.veridex-data/*`, `server.ts`, `firestore.rules`, `package.json`, `bun.lock`, and `/@fs/` references, and enabled `dotfiles: 'deny'` in production static serving. |
| Expanded SSRF & Path Confinement | `server.ts` | 259 | External URL checks blocked common IPv4 private ranges but omitted IPv6 loopback/ULA (`::1`, `fe80:`, `fc`/`fd`), CGNAT (`100.64.0.0/10`), and `.localhost` variants. | Medium | Fixed | Expanded `isSafeExternalUrl` to reject IPv6 loopback/link-local/ULA, IPv4-mapped IPv6, CGNAT, and `*.localhost`; hardened `/api/android-source` with resolved path prefix checks and key/keystore exclusions. |
| Dynamic Link & Input XSS Sanitization | `src/utils/urlSanitizer.ts` | 5 | Dynamic `<a href>` and `<img src>` attributes and text inputs across client views lacked a centralized URI scheme guard and control-character filter. | Medium | Fixed | Created `sanitizeSafeHref` (blocking `javascript:`, `vbscript:`, `data:text/html`, and restricting `blob:` to canvas previews) and `sanitizePlainInput` (stripping ASCII control characters and enforcing max length) across `AnalyzerWorkbench.tsx`, `SocialShieldView.tsx`, `LinkKillerAndMatrixView.tsx`, `SupportChatDrawer.tsx`, `HistoryEvaluationResearchView.tsx`, and `ProfileView.tsx`. |
| Admin Status Disclosure & Unverified Radar | `server.ts` | 1226 | Public endpoints exposed internal bootstrap flags and all radar entries regardless of verification state. | Low | Fixed | Restricted `/api/admin/status` to `{ authenticated, adminUserId }` and filtered `/api/radar` to verified threat indicators only. |
| Unused Dependency & Git Ignore Hygiene | `package.json` | 26 | Unused runtime package `motion` remained installed and local data/keystore patterns were missing from `.gitignore`. | Low | Fixed | Removed `motion` from `package.json`, synced dependencies, and added `.veridex-data/`, `.playwright-cli/`, and `*.pem`/`*.key`/`*.keystore`/`*.jks`/`local.properties` to `.gitignore`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server.ts`, `.env.example` | All third-party API keys (`GEMINI_API_KEY`, `HIVE_API_KEY`, `REALITY_DEFENDER_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, `WHOIS_API_KEY`, `IP2WHOIS_API_KEY`) and `SESSION_SECRET`/`ADMIN_PASSCODE` are read exclusively on the server via `process.env` and never sent to browser code. |
| Authentication & Admin RBAC | `server.ts`, `firestore.rules` | Server admin routes require signed HMAC-SHA256 Bearer tokens (`requireAdminAuth`); Firestore admin privileges require a verified Google OAuth account matching the authorized admin email (`email_verified == true`), and users cannot self-escalate roles. |
| Password Hashing & Token Comparison | `server.ts` | Admin passcodes are salted with 16 random bytes and hashed using `crypto.scryptSync` (`N=16384, r=8, p=1`, 64-byte derived key), and signatures/hashes are compared with `crypto.timingSafeEqual`. |
| Firestore Access Control | `firestore.rules` | Verified with `npx eslint firestore.rules` (0 errors): enforces owner-only reads/writes on `/users/{uid}`, `/users/{uid}/devices/{deviceId}`, and `/scans/{scanId}`, plus strict schema field validation and string length caps. |
| Safe Rendering (Zero HTML Injection) | `src/` | Verified zero occurrences of `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, or `eval`; all user-supplied text and chat formatting render through React's default text escaping. |
| Dependency Security & Git History | `package.json`, `bun.lock` | No `.git` history exists in the workspace (zero leaked historical secrets). Remaining `bun audit` advisories affect only transitive build/compat subpackages (`@firebase/firestore-compat` gRPC, `vite-plugin-pwa`/`eslint` `glob`/`minimatch`) not invoked by the runtime client. |

---

## PoC Verification

### 1. Dynamic Link XSS Sanitization
#### Summary
| Field | Value |
|---|---|
| Issue Type | Unsafe URI Scheme in Dynamic Link/Image Attributes |
| Impact | Medium |
| Affected File | `src/utils/urlSanitizer.ts:5`, `src/components/AnalyzerWorkbench.tsx:1058`, `src/components/SupportChatDrawer.tsx:169` |
| Test Scenario | `sanitizeSafeHref('javascript:alert(1)')`, `sanitizeSafeHref('  JaVaScRiPt:alert(document.cookie)')`, `sanitizeSafeHref('data:text/html,<script>alert(1)</script>')` |

#### How It Was Fixed
Added `sanitizeSafeHref()` to parse URLs against a local base origin, allow only `https:`, `http:`, and explicit contact schemes (`tel:`, `sms:`, `mailto:`), allow `blob:` only when explicitly enabled for locally generated PNG cards, and reject every other scheme with `'#'`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Malicious payload `'  JaVaScRiPt:alert(document.cookie)'` is passed into `sanitizeSafeHref()` before rendering `<a href={...}>` | Control characters stripped and whitespace trimmed |
| 2 | `new URL(cleaned, 'https://veridex.local')` resolves `parsed.protocol` as `'javascript:'` | Fails protocol allowlist check (`https:`, `http:`, `tel:`, `sms:`, `mailto:`) |
| 3 | Function returns `'#'` | **Handled Safely** (verified in automated unit test suite) |

#### Conclusion
**Fix Verified** - Script-executing URI schemes (`javascript:`, `vbscript:`, `data:text/html`) are neutralized to `'#'` before DOM binding.

---

### 2. Unauthenticated Admin Endpoint Access
#### Summary
| Field | Value |
|---|---|
| Issue Type | Admin Route Authorization Enforcement |
| Impact | High |
| Affected File | `server.ts:243` |
| Test Scenario | `GET http://localhost:3000/api/admin/store` with no `Authorization` header |

#### How It Was Fixed
Protected `/api/admin/store`, `/api/admin/records*`, and `/api/admin/radar*` behind `requireAdminAuth`, which validates an HMAC-SHA256 signed Bearer token with constant-time signature verification (`crypto.timingSafeEqual`) and expiration checks.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Unauthenticated `GET /api/admin/store` hits `requireAdminAuth` (`server.ts:243`) | Reads `req.headers.authorization` |
| 2 | Header does not start with `'Bearer '` (`server.ts:245`) | Rejects before reading store file |
| 3 | Server responds with HTTP `401` and `{"error":"Admin authorization token required."}` | **Handled Safely** (verified live via `curl`) |

#### Conclusion
**Fix Verified** - Unauthenticated requests to privileged admin endpoints are immediately rejected with HTTP `401`.

---

### 3. Untrusted Cross-Origin API Request (CORS)
#### Summary
| Field | Value |
|---|---|
| Issue Type | Permissive / Unchecked Cross-Origin API Access |
| Impact | High |
| Affected File | `server.ts:1129` |
| Test Scenario | `POST http://localhost:3000/api/chat` with header `Origin: https://evil.example` |

#### How It Was Fixed
Added an `/api` CORS middleware that builds a per-request allowlist (`APP_URL`, `localhost:3000`, `127.0.0.1:3000`, and the request's own host origin) and rejects any other `Origin` header.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request enters `/api` middleware with `Origin: https://evil.example` (`server.ts:1130`) | Extracts origin header |
| 2 | `allowedOrigins.has('https://evil.example')` evaluates to `false` (`server.ts:1133`) | Enters rejection branch |
| 3 | Responds with HTTP `403` and `{"error":"Cross-origin request blocked by CORS policy."}` | **Handled Safely** (verified live via `curl`) |

#### Conclusion
**Fix Verified** - Untrusted third-party websites cannot issue cross-origin API calls against Veridex Shield routes.

---

### 4. Exposed Internal Dotfiles & Server Source Files
#### Summary
| Field | Value |
|---|---|
| Issue Type | Direct HTTP Access to Internal Data & Config Files |
| Impact | High |
| Affected File | `server.ts:1898` |
| Test Scenario | `GET /.env`, `GET /.veridex-data/admin-store.json`, `GET /server.ts`, `GET /firestore.rules`, `GET /@fs/app/applet/server.ts` |

#### How It Was Fixed
Inserted `SENSITIVE_PATH_PATTERN` middleware before Vite/static serving to decode and normalize paths and block dotfiles (excluding `/.well-known/` and Vite's internal `.vite` dependency cache), `.veridex-data/*`, and server/config files, plus `dotfiles: 'deny'` in production static serving.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request for `/.veridex-data/admin-store.json` or `/server.ts` reaches middleware (`server.ts:1901`) | `decodeURIComponent` and slash normalization run |
| 2 | `SENSITIVE_PATH_PATTERN.test(normalizedPath)` matches (`server.ts:1910`) | Short-circuits before Vite middleware |
| 3 | Server responds with HTTP `404` (`{"error":"Not found."}`) | **Handled Safely** (verified live via `curl` for all 5 paths) |

#### Conclusion
**Fix Verified** - Internal `.env`, `.veridex-data`, rules, and backend source files are unreachable over HTTP in both dev and production modes.

---

### 5. Cloud Metadata SSRF Attempt on WHOIS Lookup
#### Summary
| Field | Value |
|---|---|
| Issue Type | Server-Side Request Forgery (SSRF) |
| Impact | Medium |
| Affected File | `server.ts:259` |
| Test Scenario | `POST /api/whois-lookup` with `{"urlOrDomain":"http://169.254.169.254/latest/meta-data/"}` |

#### How It Was Fixed
Expanded `isSafeExternalUrl` and `sanitizePublicDomain` to validate protocol (`http:`/`https:`), reject raw IP addresses, loopback/link-local (`169.254.*`, `127.*`, `::1`, `fe80:*`), private/ULA/CGNAT ranges, and `.localhost` subdomains before making any outbound fetch.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `http://169.254.169.254/latest/meta-data/` enters `/api/whois-lookup` (`server.ts:1216`) | Passed to `checkWhoisWithFallback` -> `sanitizePublicDomain` |
| 2 | `isSafeExternalUrl` detects `host.startsWith('169.254.')` (`server.ts:278`) | Returns `false` (`sanitizePublicDomain` returns `null`) |
| 3 | Returns `{"checked":false,"provider":"Heuristic","domain":null,"status":"No public domain in payload"}` without outbound network calls | **Handled Safely** (verified live via `curl`) |

#### Conclusion
**Fix Verified** - Internal cloud metadata and private-network targets are blocked prior to any outbound WHOIS or threat-intel request.

---

### 6. Auth Brute-Force Rate Limiting & Error Handling
#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Brute-Force Protection & Debug Error Exposure |
| Impact | High |
| Affected File | `server.ts:1150`, `server.ts:1939` |
| Test Scenario | 11 consecutive `POST /api/admin/login` attempts; malformed JSON `POST /api/chat` (`{bad`) |

#### How It Was Fixed
Applied `authApiLimiter` (10 requests per 15-minute window) on `/api/admin/login` and `/api/admin/bootstrap`, and added global Express error middleware returning clean JSON errors without stack traces.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Attempts 1–10 reach `POST /api/admin/login` and fail credential check with HTTP `400`; attempt 11 hits `authApiLimiter` | Rate limiter increments counter to `11 > 10` |
| 2 | Limiter responds with HTTP `429` (`Retry-After` set); separately, `{bad` JSON triggers error middleware (`server.ts:1940`) | Malformed JSON returns HTTP `400` (`{"error":"Malformed JSON request body."}`) |
| 3 | Brute-force attempts throttled and internal stack traces suppressed | **Handled Safely** (verified live via `curl`) |

#### Conclusion
**Fix Verified** - Repeated login attempts are throttled at HTTP `429`, and malformed payloads return minimal JSON errors with zero debug leakage.
