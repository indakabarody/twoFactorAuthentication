# Changelog

All notable changes to the **Two-Factor Authentication (`twoFactorAuthentication`)** plugin for OJS 3.3 are documented in this file.

Copyright (c) 2026 Indaka Barody.

## [1.2.0.0] - 2026-12-09

### Added
- **Explicit REST API JWT Security Policy** (`allow_api_token_for_2fa_users`): Site Administrators can now explicitly allow or block stateless REST API JWT tokens for 2FA-protected/required users (default: **disabled**).
- **Plugin Deactivation Protection** (`TwoFactorAuthenticationPlugin::getCanDisable()`): Prevents accidental deactivation of the plugin via OJS's Plugin Grid while one or more roles are required to use 2FA.
- **Server-Side CLI Emergency Recovery Tool** (`tools/emergencyDisable.php`): CLI-only recovery script requiring `--confirm` that disables the plugin safely, logs the action via `error_log()`, and preserves all 2FA database tables.

### Fixed
- Resolved empty `siteTitle`/`siteName` in security notification emails on installations without a localized Site Title by adding a fallback chain (Journal Name → Site Title → Primary Locale Site Title → Server Host → `OJS`).
- Fixed Email OTP login flow when logging out and back in within 60 seconds by bypassing resend cooldown on fresh primary logins while keeping the hourly cap and button cooldown intact.
- Refined Profile Security tab UX: contextual Email OTP verification bar inside each re-authentication panel, dynamic labels (`Switch to Authenticator App (TOTP)`, `6-Digit Email Verification Code`, `Active Method`), and preserved `openPanel` state after AJAX code dispatch.
- Updated `README.md` to accurately reflect all 6 database tables and 8 email templates.

## [1.1.0.0] - 2026-12-09

### Added
- **6-Digit Email OTP Authentication** (`EmailOtpService`):
  - Single-use 6-digit verification codes generated via CSPRNG `random_int()`, stored strictly as keyed HMAC-SHA256 digests bound to `user_id` in the new `user_two_factor_email_codes` table.
  - 10-minute expiration window, atomic single-use consumption, 60-second resend cooldown, and hourly dispatch cap (6/hour) to prevent email flooding.
  - Automatic code dispatch on login for Email OTP users, POST+CSRF resend endpoint (`resendEmailCode`), mandatory enrollment option (`enableEmailOtp`), and profile tab support (`enableEmailOtp`, `sendReauthEmailCode`).
  - New localized email template `TFA_EMAIL_OTP_CODE` (`en_US` and `id_ID`).
  - Site Administrator policy controls to enable/disable Email OTP globally (`enable_email_otp`) and require TOTP for Site Administrators (`require_totp_for_admins`).
- **Trusted Browser Hardening**:
  - Added `Disabled` (`0` days) option to globally disable "Remember This Browser".
  - Added **Disable Trusted Browser for Site Administrators** (`disable_trusted_browser_for_admins`) policy option.
- **Automated Security Unit Tests** (`tests/SecurityUnitTest.php`): 26 standalone unit tests covering RFC 6238 TOTP vectors, AES-256-GCM + AAD binding, fail-closed HMAC, Trusted Browser policies, and Email OTP lifecycle.

### Changed
- `EncryptionService::hashTrustedDeviceValidator()` now fails closed (throws `RuntimeException`) when no server encryption key is configured instead of falling back to unkeyed SHA-256.
- `TwoFactorAuthenticationService` now opportunistically purges `user_two_factor_attempts` records older than 30 days upon successful verification.
- Idempotent schema migration (`TwoFactorAuthenticationSchemaMigration`) adds `preferred_method` column to `user_two_factor_auth` and creates `user_two_factor_email_codes` on upgrade.

## [1.0.0.0] - 2026-12-09

### Added
- Sitewide Generic Plugin architecture for OJS 3.3 and OMP 3.3 (`isSitePlugin() === true`, `<sitewide>1</sitewide>`, `<lazy-load>1</lazy-load>`).
- RFC 6238 TOTP authentication (6-digit, 30-second step, HMAC-SHA1, RFC 4648 Base32 secret, ±1 clock-skew window, constant-time validation, and atomic anti-replay protection via `last_used_time_step`).
- Automatic authenticator issuer formatting (`OJS-<Journal Acronym>` / `OJS-<Path>`) with optional Site Administrator override in Plugin Settings.
- Self-contained pure-PHP ISO/IEC 18004 QR Code SVG generator (Error Correction Level M, Versions 1–12) with zero external Composer dependencies.
- Server-managed authenticated encryption (`EncryptionService`) using AES-256-GCM + HKDF-SHA256 + `user_id` AAD binding (with AES-256-CBC + HMAC-SHA256 fallback), supporting `OJS_TWO_FACTOR_SECRET` env, `config.inc.php [security] two_factor_secret`, and one-click server-side key file generation (`<files_dir>/twoFactorAuthentication/.encryption.key`, `0600` + `.htaccess`) directly from Plugin Settings without storing keys in the database.
- Two-stage pre-authenticated login interception (`TwoFactorLoginHandler` & `TwoFactorAuthenticationHandler`) ensuring no OJS user session is created prior to 2FA verification or mandatory enrollment, redirecting verified editorial/author/reviewer users cleanly to `submissions`.
- Defense-in-depth enforcement on `Dispatcher::dispatch` protecting Page, Component/AJAX, and REST API routes (including stateless JWT API key enrollment check for required roles).
- Global role-based enforcement using official OJS 3.3 `Application::getRoleNames()` constants with multi-role and multi-journal strictest-policy evaluation.
- Smart Reviewer Access-Key handling preserving reviewer invitation workflows while restricting access-key sessions strictly to the invited review workflow.
- One-time backup codes (10 bcrypt-hashed codes, atomic single-use consumption, POST+CSRF `.txt` download via `ROUTE_PAGE`, and re-authenticated regeneration).
- Trusted Browsers ("Remember This Browser") using selector-validator HMAC-SHA256 tokens, secure cookies (`HttpOnly`, `Secure`, `SameSite`), configurable preset (`1, 7, 14, 30, 60, 90` days) and custom (`1–365` days) lifetimes, tamper auto-revocation, and user/admin revocation controls.
- Brute-force protection and sliding-window rate limiting per user and per IP address via `user_two_factor_attempts`.
- Native OJS `MailTemplate` integration with 7 localized security email notifications (`en_US` and `id_ID`).
- Non-destructive User Profile tab (*Security (2FA)* / *Keamanan (2FA)*) injected via scoped Smarty output filter and `TwoFactorProfileTabHandler`.
- Site Administrator settings modal and user management panel (`TwoFactorAdminHandler`) with adoption statistics, search/filter/pagination, 2FA reset (with active session invalidation), trusted browser revocation, and one-click encryption key generation.
- Idempotent `Illuminate\Database\Migrations\Migration` schema installation/upgrade (`TwoFactorAuthenticationSchemaMigration`), `upgrade.xml`, and CLI uninstall tool (`tools/uninstall.php`).
- Full English (`en_US`) and Indonesian (`id_ID`) localization catalogs and scoped responsive CSS (`styles/twoFactorAuthentication.css`).
- Security audit & 25-scenario test plan (`docs/TEST_PLAN.md`).
