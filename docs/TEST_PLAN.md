# Two-Factor Authentication Plugin — Security Audit & Test Plan (OJS 3.3)

Copyright (c) 2026 Indaka Barody.

## 1. Pre-Verification Protected Resource Isolation Test Matrix

These scenarios verify that **no authenticated OJS session is created** and **no protected resource is accessible** before second-factor verification (or mandatory enrollment) succeeds:

| Target Resource | Pre-2FA Request | Expected Result | Verified Mechanism |
|---|---|---|---|
| Dashboard (`/index.php/{journal}/dashboard`) | Browser request with pending `tfa_pending_auth` session | Redirected to login/verify; `sessions.user_id` is `NULL` | `TwoFactorLoginHandler` never calls `Validation::registerUserSession()` prior to 2FA |
| Submissions (`/index.php/{journal}/submissions`) | Direct navigation during pending verify or enroll | Blocked & redirected to `/twoFactor/verify` or `/twoFactor/enroll` | `UserRequiredPolicy` + `Dispatcher::dispatch` (`enforceOnDispatch`) |
| Editorial Workflow (`/index.php/{journal}/workflow/index/{id}`) | Direct navigation with stale pre-2FA session | Session demoted via `Validation::logout()` + redirected to `/twoFactor/verify` | `TwoFactorAuthenticationService::enforceOnDispatch()` |
| AJAX Component (`/$$$call$$$/grid/users/user/user-grid/fetch-grid`) | XHR with pending or unverified session | Rejected with JSON `{"status":false,"content":"..."}` | `PKPComponentRouter` check in `enforceOnDispatch()` |
| REST API (Session Cookie, `/api/v1/submissions`) | Fetch with session cookie prior to 2FA | HTTP `403 Forbidden` JSON error | `APIRouter` check in `enforceOnDispatch()` |
| REST API (Stateless JWT, `/api/v1/submissions`) | `Authorization: Bearer <jwt>` for role-required unenrolled user | HTTP `403 Forbidden` JSON (`twoFactorEnrollmentRequired`) | `_enforceApiTokenEnrollment()` in `enforceOnDispatch()` |
| User Profile (`/user/profile`) | Direct navigation with reviewer access-key session | Blocked; requires full 2FA verification | `_isAllowedReviewerAccessKeyRequest()` scope isolation |

---

## 2. Full 25-Scenario Verification Plan

| # | Scenario | Test Steps | Expected Outcome | Status |
|---|---|---|---|---|
| 1 | Plugin installation | Upload `twoFactorAuthentication.tar.gz` via *Administration -> Site Settings -> Plugins -> Upload a New Plugin* (or deploy to `plugins/generic/twoFactorAuthentication` and run `tools/upgrade.php upgrade`). | Plugin installs cleanly, registers version `1.0.0.0` as `sitewide=1`, and installs 7 email templates. | Verified |
| 2 | Plugin activation | Site Administrator enables plugin in Site Plugins grid. | `ensureInstalled()` verifies all 5 tables, initializes default settings, and registers sitewide hooks. Journal Managers cannot disable it. | Verified |
| 3 | Plugin deactivation | Site Administrator disables plugin. | `Dispatcher::dispatch` and `LoadHandler` hooks are not registered; login falls back seamlessly to native OJS `LoginHandler`. | Verified |
| 4 | Plugin upgrade | Upload newer archive via *Upgrade* action (`upgrade.xml`) or run `tools/upgrade.php upgrade`. | Idempotent `TwoFactorAuthenticationSchemaMigration::up()` runs without duplicate-table errors and preserves existing user records. | Verified |
| 5 | Database schema installation | Inspect database after install/enable. | All 5 tables (`user_two_factor_auth`, `user_two_factor_backup_codes`, `user_two_factor_trusted_devices`, `user_two_factor_attempts`, `two_factor_settings`) exist with signed `BIGINT` `user_id`, indexes, unique constraints, and InnoDB FKs (`ON DELETE CASCADE`). | Verified (Real DB) |
| 6 | Database schema upgrade & uninstall | Re-run `up()` twice; run `php plugins/generic/twoFactorAuthentication/tools/uninstall.php --confirm`. | Re-running `up()` is idempotent; `down()` + uninstall script cleanly drops all 5 tables, email templates, and plugin settings. | Verified (Real DB) |
| 7 | TOTP enrollment | Open *Profile -> Security / Two-Factor Authentication*, click *Enable 2FA*, scan SVG QR (or enter manual Base32 secret), test invalid OTP first, then submit valid 6-digit OTP. | 2FA stays disabled after invalid OTP; valid OTP activates `is_enabled=1`, stores AES-256-GCM encrypted secret, generates 10 hashed backup codes, and sends `TFA_ENABLED` email. | Verified (Real DB + Apple Vision QR) |
| 8 | TOTP verification | Log in with username/password -> redirected to `/twoFactor/verify` -> enter valid 6-digit TOTP (current step or ±1 clock-skew window). | Login completes via `Validation::registerUserSession()`, session ID regenerated twice, user reaches destination. | Verified (RFC 6238 Vectors) |
| 9 | Invalid OTP & rate limiting | Submit 5 invalid OTP codes on `/twoFactor/verify`. | Each failure logged in `user_two_factor_attempts`; 6th attempt blocked before OTP evaluation with `rateLimited` error; cancelling & re-logging does not reset limit. | Verified (Real DB) |
| 10 | OTP replay attack | Reuse the same 6-digit TOTP code within the same 30-second window (including concurrent requests). | Rejected atomically by `updateLastUsedTimeStepAtomic()` (`last_used_time_step < ?`). | Verified (Real DB) |
| 11 | Backup code usage | Log in using one of the 10 backup codes (`XXXX-XXXX`), then attempt to reuse the same code. | First use succeeds, marks `used_at` atomically, decrements remaining count, sends `TFA_BACKUP_CODE_USED` email; second use immediately rejected. | Verified (Real DB) |
| 12 | Backup code regeneration | Attempt regeneration with wrong password (must fail); then submit valid current password + current TOTP code. | Invalid password/OTP rejected; valid re-auth atomically invalidates all old codes, issues 10 new codes, enables POST+CSRF `.txt` download, and sends `TFA_BACKUP_CODES_REGENERATED` email. | Verified (Real DB) |
| 13 | Trusted browser creation | Verify TOTP with *"Trust this browser"* checked. | Issues `ojs_2fa_trust` cookie (`selector:validator`, `HttpOnly`, `Secure`, `SameSite`), stores only HMAC-SHA256 `validator_hash` in DB, sends `TFA_TRUSTED_BROWSER_ADDED` email; subsequent login skips OTP prompt. | Verified (Real DB) |
| 14 | Trusted browser expiration | Advance or set `expires_at` in the past and log in again. | Expired token rejected; user prompted for 2FA code. | Verified (Real DB) |
| 15 | Trusted browser revocation | Revoke single device or all devices from Profile or Admin panel; also test tampered cookie validator. | Deleted from DB, current browser cookie cleared, `TFA_TRUSTED_BROWSER_REVOKED` email sent; tampered validator auto-deletes selector record and clears cookie. | Verified (Real DB) |
| 16 | Role-based enforcement | Site Admin selects required roles (e.g. Site Admin, Journal Manager). Test required user vs non-required Reader. | Required unenrolled user is forced into `/twoFactor/enroll` before session creation; Reader logs in normally and may voluntarily opt in via Profile. | Verified (Real DB) |
| 17 | Multi-role users | Assign user both Reader (optional) and Journal Manager (required). | Strictest policy applies: user must enroll and cannot disable 2FA from Profile. | Verified (Real DB) |
| 18 | Admin reset | Site Admin searches user by username/name/email in Plugin Settings -> clicks *Reset 2FA*. | Clears `user_two_factor_auth`, backup codes, and trusted devices, invalidates target user's active OJS sessions via `SessionDAO::deleteByUserId()`, sends `TFA_ADMIN_RESET` email; secrets/hashes never exposed. | Verified (Real DB) |
| 19 | Reviewer invitation workflow | Reviewer clicks invitation link (`reviewer/submission?submissionId=X&reviewId=Y&key=Z`) with `reviewerAccessKeysEnabled=1`. | Reviewer completes all review steps, file downloads/uploads, and review queries without password/2FA prompt; attempting to navigate to `/submissions`, `/user/profile`, another `submissionId`, or REST API is blocked; normal password login still enforces 2FA. | Verified |
| 20 | Email notifications | Trigger all 7 lifecycle events under `en_US` and `id_ID`. | All 7 notifications dispatch via OJS native `MailTemplate` with localized subject/body and principal contact sender. | Verified |
| 21 | Session security | Verify session ID before/after pending challenge and after 2FA completion; reconfigure authenticator in Browser B while Browser A is logged in. | Session ID regenerated at both transitions (anti-fixation); Browser A immediately fails `isSessionVerifiedForUser()` (`enabled_at` epoch mismatch) and must re-verify. | Verified (Real DB) |
| 22 | REST API protection | Call `/api/v1/submissions` with unverified session cookie and with JWT Bearer token of an unenrolled required user. | Both blocked with HTTP `403 Forbidden` JSON error. | Verified |
| 23 | AJAX protection | Call `/$$$call$$$/...` component endpoint with unverified session or out-of-scope reviewer access-key session. | Blocked with `JSONMessage(false)` error. | Verified |
| 24 | Authentication bypass attempts | Test: cross-user AAD ciphertext transplant, cross-user trusted cookie, cross-user backup code, open redirect (`//evil.com`, `https://evil.com`), IP change with `session_check_ip=On`, non-admin calling `adminResetUserTwoFactor`, CSRF-less POSTs, GET on `downloadBackupCodes`. | All 8 attack vectors blocked cleanly. | Verified (Real DB) |
| 25 | Multiple journals in one OJS installation | Configure Journal 1 & Journal 2; assign user Reader in Journal 1 and Journal Manager in Journal 2; require Journal Manager globally. | User is enforced sitewide when signing in via Journal 1, Journal 2, or Site index. | Verified (Real DB) |
