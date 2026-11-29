# Veridex Shield Firestore Security Specification

## 1. Data Invariants
1. User profile documents (`/users/{userId}`) are strictly private PII and may only be read or created by the matching verified owner (`request.auth.uid == userId`) or an admin (`isAdmin()`). Users cannot self-assign `role: 'admin'`.
2. Scan records (`/scans/{scanId}`) must carry an immutable `ownerId == request.auth.uid`, validated verdict/channel enums, bounded string lengths, SHA-256 hex length `64`, and server-enforced `request.time` timestamps. Only admins may modify `feedbackStatus`, `groundTruth`, and `adminNote`.
3. Scam Radar entries (`/scam_radar/{entryId}`) require `reportedByUid == request.auth.uid` on creation with `verified == false` (unless created by an admin). `list` queries enforce `resource.data.verified == true || resource.data.reportedByUid == request.auth.uid || isAdmin()`.
4. Synced devices (`/users/{userId}/devices/{deviceId}`) enforce parent ownership via `get(/databases/$(database)/documents/users/$(userId)).data.uid == request.auth.uid` and `ownerId == userId`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. Unauthenticated read/write to `/scans/{scanId}` -> PERMISSION_DENIED
2. Self-elevation on `/users/{userId}` create with `role: "admin"` by non-admin -> PERMISSION_DENIED
3. Unverified email (`email_verified: false`) attempting to write `/scans/{scanId}` -> PERMISSION_DENIED
4. Identity spoofing on `/scans/{scanId}` create (`ownerId` != `request.auth.uid`) -> PERMISSION_DENIED
5. Ghost field injection (`isVerified: true`) on `/scans/{scanId}` create -> PERMISSION_DENIED
6. Oversized ID poisoning (> 128 chars or invalid regex characters) on `/scans/{scanId}` -> PERMISSION_DENIED
7. Oversized `inputPreview` (> 1200 chars) Denial-of-Wallet payload -> PERMISSION_DENIED
8. Client-forged timestamp (`createdAt != request.time`) on `/scans/{scanId}` -> PERMISSION_DENIED
9. Non-owner reading another user's `/users/{otherId}` PII profile -> PERMISSION_DENIED
10. Non-admin updating `feedbackStatus` or `groundTruth` on `/scans/{scanId}` -> PERMISSION_DENIED
11. Non-admin creating a pre-verified `/scam_radar/{entryId}` (`verified: true`) -> PERMISSION_DENIED
12. Blanket un-scoped list query on `/users` or `/scans` by non-admin without owner filter -> PERMISSION_DENIED
