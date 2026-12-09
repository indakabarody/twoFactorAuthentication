# Two-Factor Authentication Plugin for OJS & OMP 3.3

Copyright (c) 2026 Indaka Barody.
Distributed under the GNU GPL v3. See [LICENSE](LICENSE) for full terms.

A native, sitewide Generic Plugin for **Open Journal Systems (OJS) 3.3** and **Open Monograph Press (OMP) 3.3** providing RFC 6238 TOTP and 6-digit Email OTP Two-Factor Authentication, global role-based enforcement, one-time backup codes, trusted browsers, email security notifications, smart reviewer access-key handling, and Site Administrator user management — with **zero core PKP/OJS modifications** and **zero external Composer dependencies**.

---

## Requirements

- **OJS / OMP**: 3.3.0-x (verified on OJS 3.3.0-17, OJS 3.3.0-25, and OMP 3.3.0-25)
- **PHP**: 7.3+ (compatible with PHP 7.3 through PHP 8.3) with `openssl`, `hash`, `json`, and `pdo_mysql` / `mysqli` extensions
- **Database**: MySQL 5.7+ / MariaDB 10.3+ (or PostgreSQL supported by OJS 3.3)
- **HTTPS**: Strongly recommended (`force_ssl = On` or `force_login_ssl = On` in `config.inc.php`) so session and trusted-browser cookies carry the `Secure` attribute.

---

## Features

- **RFC 6238 TOTP Authentication**: 6-digit codes, 30-second period, HMAC-SHA1, Base32 secret, compatible with Google Authenticator, Microsoft Authenticator, Authy, 1Password, and all standard TOTP apps.
- **6-Digit Email OTP Authentication**: Optional single-use 6-digit verification codes dispatched via OJS's native `MailTemplate`, stored exclusively as keyed HMAC-SHA256 digests (`user_two_factor_email_codes`), with 10-minute TTL, atomic single-use consumption, 60-second resend cooldown, hourly dispatch cap, and an admin policy option to require TOTP for Site Administrators.
- **Local SVG QR Code Generation**: Pure PHP ISO/IEC 18004 QR encoder generates crisp inline SVG QR codes locally on your server — TOTP secrets are never transmitted to third-party QR APIs.
- **Server-Managed Authenticated Encryption**: TOTP secrets are encrypted with **AES-256-GCM** (HKDF-SHA256 derived key + `user_id` AAD binding, with AES-256-CBC + HMAC-SHA256 fallback). Encryption keys are managed strictly through server configuration and never stored in the database.
- **Zero-Premature-Session Two-Stage Login**: Full OJS authenticated sessions (`sessions.user_id`) are never created until second-factor verification (or mandatory enrollment) succeeds. Unverified requests to Dashboard, Submissions, Editorial Workflow, AJAX (`PKPComponentRouter`), and REST API (`APIRouter`) are blocked.
- **Role-Based Sitewide Enforcement**: Site Administrators can require 2FA for any combination of official OJS roles (`ROLE_ID_*`). Users with multiple roles follow the strictest policy across all journals in the installation.
- **Trusted Browsers ("Remember This Browser")**: Cryptographic selector-validator tokens stored only as keyed HMAC-SHA256 hashes (fail-closed), bound to `user_id`, configurable duration (`Disabled`, `1, 7, 14, 30, 60, 90` days or custom `1–365` days; default `30`), optional restriction disabling Trusted Browsers for Site Administrators, and revocable individually or globally.
- **One-Time Backup Codes**: 10 unambiguous codes (`XXXX-XXXX`), stored exclusively as bcrypt hashes, consumed atomically once, downloadable as `.txt` via POST+CSRF, and regenerable after re-authentication (password + current TOTP or Email OTP).
- **8 Native Localized Email Templates** (`en_US` and `id_ID`): Sent via OJS `MailTemplate` for 6-digit Email OTP verification codes, 2FA enabled, 2FA disabled, backup code used, backup codes regenerated, trusted browser added, trusted browser revoked, and administrator 2FA reset.
- **Smart Reviewer Access-Key Handling**: Preserves OJS reviewer invitation/access-key workflows without breaking review links, while restricting access-key sessions strictly to the invited review workflow so multi-role reviewers cannot bypass 2FA for editorial/admin areas.
- **Site Administrator Management**: View adoption statistics (users enabled, required users not yet enrolled), search/filter users by username, name, or email, reset 2FA (also invalidating active target sessions), and revoke trusted browsers without ever exposing secrets or backup code hashes.

---

## Installation

### Method 1: Upload via OJS Administration (Recommended)

> **Note:** OJS 3.3's _Upload a New Plugin_ feature requires a **`.tar.gz`** archive (`PluginHelper::extractPlugin()`). Use `twoFactorAuthentication.tar.gz`.

1. Sign in as **Site Administrator**.
2. Navigate to **Administration → Site Settings → Plugins → Installed Plugins**.
3. Click **Upload a New Plugin**.
4. Select `twoFactorAuthentication.tar.gz` and click **Save**.
5. Configure your server encryption key (see [Configuration](#configuration) below).
6. Enable **Two-Factor Authentication** under **Generic Plugins** in **Site Settings → Plugins**.

### Method 2: Manual Installation (ZIP or Source)

1. Extract `twoFactorAuthentication.tar.gz` into your OJS plugins directory so the path is:
   ```text
   <OJS_ROOT>/plugins/generic/twoFactorAuthentication/
   ```
2. Run the OJS upgrade tool from `<OJS_ROOT>` to register the plugin version, database tables, and email templates:
   ```bash
   php tools/upgrade.php upgrade
   ```
3. Configure your server encryption key (see [Configuration](#configuration) below).
4. Sign in as **Site Administrator** and enable **Two-Factor Authentication** under **Administration → Site Settings → Plugins**.

---

## Configuration

### 1. Server Encryption Key (Required Before Enrollment)

The plugin encrypts all TOTP secrets using a server-managed 256-bit key that is **never stored in the database**. Configure it using **any** of the options below (listed in resolution priority order):

**Option A — One-Click Setup in Plugin Settings (Easiest, No `config.inc.php` Edit Required):**

1. Open **Administration → Site Settings → Plugins → Generic Plugins → Two-Factor Authentication → Settings**.
2. Click **Generate Encryption Key**.
3. The plugin automatically creates a cryptographically random 256-bit key at `<files_dir>/twoFactorAuthentication/.encryption.key` (inside OJS's non-web-accessible `files_dir`, permissions `0600`, with `.htaccess` `Require all denied`), completely separate from the database.

**Option B — Environment Variable (Highest Priority):**

```bash
# Example: generate a 64-character hex key
php -r "echo bin2hex(random_bytes(32)) . PHP_EOL;"
```

Set `OJS_TWO_FACTOR_SECRET` in your web server / PHP-FPM environment (e.g. Apache `SetEnv`, Nginx `fastcgi_param`, systemd unit, or `.env` loader).

**Option C — OJS `config.inc.php`:**
Add `two_factor_secret` under the `[security]` section of `config.inc.php`:

```ini
[security]
two_factor_secret = "paste-your-64-character-random-secret-key-here"
```

> **Priority order:** `OJS_TWO_FACTOR_SECRET` (env) → `config.inc.php [security] two_factor_secret` → `<files_dir>/twoFactorAuthentication/.encryption.key` → fallback `[security] salt` (only when changed from the default placeholder `YouMustSetASecretKeyHere!!` and ≥ 16 characters).
>
> **Important:** Back up your encryption key securely. Changing or losing this key will make previously encrypted TOTP secrets unreadable (affected users will need a Site Administrator to click **Reset 2FA**).

### 2. Plugin Policy Settings (Site Administrator Only)

1. Go to **Administration → Site Settings → Plugins → Generic Plugins → Two-Factor Authentication → Settings**.
2. In **Policy & Security Settings**:
   - **Roles Required to Use 2FA**: Select one or more OJS roles (e.g. Site Administrator, Journal Manager, Section Editor).
   - **Trusted Browser Duration**: Choose `Disabled`, `1`, `7`, `14`, `30` (default), `60`, `90` days, or **Custom duration** (`1–365` days), and optionally **Disable Trusted Browser for Site Administrators**.
   - **Authentication Methods**: Allow or disallow **6-digit Email Verification Code (Email OTP)**, **Require Authenticator App (TOTP) for Site Administrators**, and configure **Allow API Token (JWT) Authentication for 2FA-Protected Users** (disabled by default).
   - **Security & Rate Limiting**: Configure maximum failed verification attempts (default `5`) and sliding lockout window in minutes (default `15`).
   - **Authenticator Issuer Name**: Optional custom label displayed inside users' authenticator apps (defaults automatically to `OJS-<Journal Acronym>`, or site title at site level).
3. Click **Save**.

### 3. User Management (Site Administrator Only)

Switch to the **User Management** tab inside Plugin Settings to:

- View sitewide counts of **Users with 2FA Enabled** and **Required Users Not Yet Enrolled**.
- Search users by username, full name, or email, and filter by status (_All_, _2FA Enabled_, _2FA Disabled_, _Required — Not Yet Enrolled_).
- Click **Reset 2FA** to clear a user's authenticator configuration, backup codes, trusted browsers, and active sessions (sends `TFA_ADMIN_RESET` email).
- Click **Revoke Browsers** to revoke all trusted browsers for a user.

### 4. User Profile Settings

Any authenticated user can manage their 2FA settings via **Profile → Security (2FA)**:

- Enable 2FA (QR code + manual Base32 secret + OTP verification -> 10 one-time backup codes + `.txt` download).
- Regenerate Backup Codes (requires current password + current TOTP code).
- Reconfigure Authenticator App (requires current password + current TOTP code; revokes prior trusted browsers and invalidates other active sessions).
- Disable 2FA (available only for roles not required by site policy; requires current password + current TOTP code).
- View and revoke active Trusted Browsers individually or all at once.

---

## Database Tables

The plugin creates six standalone tables without altering any core OJS table:

- `user_two_factor_auth`
- `user_two_factor_backup_codes`
- `user_two_factor_trusted_devices`
- `user_two_factor_attempts`
- `user_two_factor_email_codes`
- `two_factor_settings`

---

## Emergency Recovery (CLI Only)

To prevent accidental deactivation of 2FA enforcement, the Plugin Grid **Disable** control is locked whenever one or more roles are required to use 2FA. To disable the plugin normally, clear **Roles Required to Use 2FA** in Plugin Settings first.

In an emergency (e.g., lost administrator authenticator device or misconfigured encryption key), a server administrator with SSH access can disable the plugin without deleting any 2FA user data:

```bash
php plugins/generic/twoFactorAuthentication/tools/emergencyDisable.php --confirm
```

---

## Uninstallation

Because OJS 3.3's plugin deletion handler (`PluginGridHandler::deletePlugin`) removes plugin files without invoking database rollback hooks, run the included CLI tool from `<OJS_ROOT>` if you want to permanently remove all plugin database tables, settings, and email templates:

```bash
php plugins/generic/twoFactorAuthentication/tools/uninstall.php --confirm
```

Afterward, remove the `plugins/generic/twoFactorAuthentication/` directory (or delete the plugin via the OJS Plugin Grid).

---

## Testing & Security Audit

See [docs/TEST_PLAN.md](docs/TEST_PLAN.md) for the complete 25-scenario verification matrix and pre-verification resource isolation test plan.
