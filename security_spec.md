# Aegis AI Security Specification (Firestore Rules)

## 1. Data Invariants
1. Every user profile under `/users/{userId}` is private PII; only the owning UID or a verified admin may read it.
2. Users cannot self-assign `role: "admin"` or modify their own `role` field on update.
3. Every `scans`, `incidents`, `reports`, `auditLogs`, and `settings` document must have `ownerId == request.auth.uid` on create and keep `ownerId` immutable on update.
4. All document IDs must match `^[a-zA-Z0-9_\-]+$` and be `<= 128` chars.
5. Every string and list enforces explicit size bounds; timestamps (`createdAt`, `updatedAt`) require server `request.time`.
6. Once an `Incident` reaches `status == "closed"`, non-admin users cannot reopen or mutate it (terminal state lock).
7. `auditLogs` are append-only (`allow update, delete: if false`).
8. All `list` queries enforce `resource.data.ownerId == request.auth.uid || isAdmin()` at the rule layer.
9. All write operations require `request.auth.token.email_verified == true`.
10. `/admins/{userId}` is never writable from client SDKs.

## 2. Adversarial Payloads ("Dirty Dozen")
1. **Self-assigned Admin Role:** `POST /users/{uid}` with `{ "role": "admin" }` -> DENIED.
2. **Shadow Field Injection:** `POST /scans/{id}` with extra field `{ "isVerified": true }` -> DENIED (`hasOnly`).
3. **Owner Spoofing:** `POST /scans/{id}` with `{ "ownerId": "victim_uid" }` -> DENIED.
4. **Unverified Admin Email Spoof:** Auth token email matches admin with `email_verified: false` -> DENIED.
5. **Cross-User PII Read:** `GET /users/{otherUid}` as non-admin -> DENIED.
6. **Blanket List Scraping:** `LIST /scans` without `where("ownerId", "==", uid)` -> DENIED.
7. **ID Poisoning:** `PUT /scans/{1500-char-id}` -> DENIED (`isValidId`).
8. **Value Poisoning:** `PATCH /incidents/{id}` with `{ "riskScore": 99999 }` or non-string `notes` -> DENIED.
9. **Client Timestamp Forgery:** `POST /scans/{id}` with `createdAt: "2020-01-01T00:00:00Z"` -> DENIED (`request.time`).
10. **Audit Log Tampering:** `DELETE /auditLogs/{id}` or `UPDATE /auditLogs/{id}` -> DENIED.
11. **Closed Incident Reopen (Non-Admin):** `PATCH /incidents/{id}` from `status: "closed"` to `status: "open"` -> DENIED.
12. **Array Exhaustion:** `POST /scans/{id}` with 500 elements in `indicators` -> DENIED (`size() <= 15`).
