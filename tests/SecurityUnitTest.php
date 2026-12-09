<?php

/**
 * @file plugins/generic/twoFactorAuthentication/tests/SecurityUnitTest.php
 *
 * Standalone security unit tests for Two-Factor Authentication core services.
 * Run with: php tests/SecurityUnitTest.php
 */

// Minimal OJS stubs for isolated unit testing
if (!defined('CONTEXT_SITE')) {
	define('CONTEXT_SITE', 0);
}
if (!defined('ROLE_ID_SITE_ADMIN')) {
	define('ROLE_ID_SITE_ADMIN', 0x00000001);
}

class Config {
	public static $vars = array();
	public static function getVar($section, $key, $default = null) {
		return isset(self::$vars[$section][$key]) ? self::$vars[$section][$key] : $default;
	}
}

class DAORegistry {
	public static $daos = array();
	public static function getDAO($name) {
		return isset(self::$daos[$name]) ? self::$daos[$name] : null;
	}
}

class TwoFactorAuthenticationPlugin {
	const DEFAULT_TRUSTED_BROWSER_DAYS = 30;
	const TRUSTED_BROWSER_COOKIE = 'ojs_2fa_trust';
}

class Core {
	public static function getCurrentDate($timestamp = null) {
		return date('Y-m-d H:i:s', $timestamp !== null ? (int) $timestamp : time());
	}
}

class TwoFactorAuthenticationDAO {
	public $settings = array();
	public $emailCodes = array();
	public $nextEmailCodeId = 1;

	public function getSetting($name, $default = null) {
		return array_key_exists($name, $this->settings) ? $this->settings[$name] : $default;
	}
	public function insertEmailCode($userId, $codeHash, $expiresAt) {
		$id = $this->nextEmailCodeId++;
		$this->emailCodes[$id] = array(
			'email_code_id' => $id,
			'user_id' => (int) $userId,
			'code_hash' => (string) $codeHash,
			'expires_at' => $expiresAt,
			'used_at' => null,
			'created_at' => Core::getCurrentDate(),
		);
		return $id;
	}
	public function getLatestActiveEmailCode($userId) {
		$now = Core::getCurrentDate();
		foreach (array_reverse($this->emailCodes) as $row) {
			if ($row['user_id'] === (int) $userId && $row['used_at'] === null && $row['expires_at'] > $now) {
				return $row;
			}
		}
		return null;
	}
	public function consumeEmailCodeAtomic($emailCodeId, $userId) {
		if (!isset($this->emailCodes[$emailCodeId])) {
			return false;
		}
		$row = $this->emailCodes[$emailCodeId];
		if ($row['user_id'] !== (int) $userId || $row['used_at'] !== null) {
			return false;
		}
		$this->emailCodes[$emailCodeId]['used_at'] = Core::getCurrentDate();
		return true;
	}
	public function getLastEmailCodeCreatedAt($userId) {
		foreach (array_reverse($this->emailCodes) as $row) {
			if ($row['user_id'] === (int) $userId) {
				return $row['created_at'];
			}
		}
		return null;
	}
	public function countRecentEmailCodesSent($userId, $windowMinutes = 60) {
		$count = 0;
		foreach ($this->emailCodes as $row) {
			if ($row['user_id'] === (int) $userId) {
				$count++;
			}
		}
		return $count;
	}
	public function purgeExpiredEmailCodes() {
		return 0;
	}
}

require_once dirname(__DIR__) . '/classes/TotpService.inc.php';
require_once dirname(__DIR__) . '/classes/EncryptionService.inc.php';
require_once dirname(__DIR__) . '/classes/TrustedBrowserService.inc.php';
require_once dirname(__DIR__) . '/classes/EmailOtpService.inc.php';

$passed = 0;
$failed = 0;

function assertTrue($condition, $label) {
	global $passed, $failed;
	if ($condition) {
		$passed++;
		echo "[PASS] {$label}\n";
	} else {
		$failed++;
		echo "[FAIL] {$label}\n";
	}
}

// 1. TotpService RFC 6238 SHA-1 Test Vectors (8 digits)
$totp = new TotpService();
$rfcSecret = '12345678901234567890';
$vectors = array(
	59 => '94287082',
	1111111109 => '07081804',
	1111111111 => '14050471',
	1234567890 => '89005924',
	2000000000 => '69279037',
);
foreach ($vectors as $ts => $expected) {
	$step = $totp->getTimeStep($ts, 30);
	$actual = $totp->generateHotpFromRawKey($rfcSecret, $step, 8, 'sha1');
	assertTrue($actual === $expected, "RFC 6238 TOTP vector at t={$ts}");
}

// 2. TotpService Base32 & Replay Protection
$secret = $totp->generateSecret();
assertTrue(strlen($secret) === 32, 'Generated 160-bit Base32 secret has 32 chars');
$stepNow = $totp->getTimeStep(1700000000, 30);
$codeNow = $totp->generateCodeForTimeStep($secret, $stepNow);
assertTrue($totp->verifyCode($secret, $codeNow, null, 1, 1700000000) === $stepNow, 'TOTP valid code accepted');
assertTrue($totp->verifyCode($secret, $codeNow, $stepNow, 1, 1700000000) === false, 'TOTP replay rejected for same time step');

// 3. EncryptionService AES-256-GCM, AAD binding, and fail-closed HMAC
$enc = new EncryptionService();

// Fail-closed check when no key is configured
putenv('OJS_TWO_FACTOR_SECRET=');
Config::$vars = array();
$threwOnMissingKey = false;
try {
	$enc->hashTrustedDeviceValidator('abcdef1234567890');
} catch (RuntimeException $e) {
	$threwOnMissingKey = true;
}
assertTrue($threwOnMissingKey, 'EncryptionService::hashTrustedDeviceValidator fails closed without master key');

// Configure valid key and test GCM + AAD
Config::$vars['security']['two_factor_secret'] = bin2hex(random_bytes(32));
$ciphertext = $enc->encryptSecret($secret, 42);
assertTrue(strpos($ciphertext, EncryptionService::VERSION_GCM) === 0, 'Encrypted secret uses v1 (AES-256-GCM)');
assertTrue($enc->decryptSecret($ciphertext, 42) === $secret, 'Decrypt succeeds with matching user_id AAD');
assertTrue($enc->decryptSecret($ciphertext, 99) === null, 'Decrypt fails when AAD user_id does not match');
$tampered = substr($ciphertext, 0, -2) . 'AA';
assertTrue($enc->decryptSecret($tampered, 42) === null, 'Decrypt fails on tampered ciphertext');
$hmac = $enc->hashTrustedDeviceValidator('validator-token');
assertTrue(strlen($hmac) === 64, 'HMAC-SHA256 trusted device validator returns 64-char hex');

// 4. TrustedBrowserService policy controls (0 = disabled, admin restriction)
$dao = new TwoFactorAuthenticationDAO();
$roleDao = new class {
	public function userHasRole($contextId, $userId, $roleId) {
		return $contextId === CONTEXT_SITE && $userId === 1 && $roleId === ROLE_ID_SITE_ADMIN;
	}
};
DAORegistry::$daos['RoleDAO'] = $roleDao;

$trusted = new TrustedBrowserService($dao, $enc, null);

$dao->settings = array('trusted_browser_duration' => '0', 'disable_trusted_browser_for_admins' => '0');
assertTrue($trusted->getConfiguredDurationDays() === 0, 'TrustedBrowser duration=0 disables feature globally');
assertTrue($trusted->isAllowedForUser(2) === false, 'Regular user cannot use TrustedBrowser when disabled globally');

$dao->settings = array('trusted_browser_duration' => '30', 'disable_trusted_browser_for_admins' => '1');
assertTrue($trusted->isAllowedForUser(1) === false, 'Site Admin blocked from TrustedBrowser when admin restriction enabled');
assertTrue($trusted->isAllowedForUser(2) === true, 'Regular user allowed TrustedBrowser when only admin restriction enabled');

// 5. EmailOtpService policy, dispatch, cooldown, and atomic single-use verification
$capturedCode = null;
$mockEmailNotifier = new class($capturedCode) {
	public $lastCode;
	public function __construct(&$ref) {
		$this->lastCode =& $ref;
	}
	public function sendEmailOtpCode($user, $code, $ttlMinutes, $request) {
		$this->lastCode = $code;
		return true;
	}
};
$mockUser = new class {
	public function getId() { return 2; }
};

$dao->settings = array('enable_email_otp' => '1', 'require_totp_for_admins' => '1');
$emailOtp = new EmailOtpService($dao, $enc, $mockEmailNotifier);

assertTrue($emailOtp->isAllowedForUser(1) === false, 'Site Admin blocked from Email OTP when require_totp_for_admins=1');
assertTrue($emailOtp->isAllowedForUser(2) === true, 'Regular user allowed Email OTP when enable_email_otp=1');

$sendRes = $emailOtp->sendVerificationCode($mockUser, null, true);
assertTrue($sendRes['success'] === true, 'Email OTP send succeeds for permitted user');
assertTrue(preg_match('/^\d{6}$/', (string) $capturedCode) === 1, 'Email OTP generates 6-digit numeric code');

$cooldownRes = $emailOtp->sendVerificationCode($mockUser, null, true);
assertTrue($cooldownRes['success'] === false && $cooldownRes['error'] === 'plugins.generic.twoFactorAuthentication.error.emailOtpCooldown', 'Email OTP enforces resend cooldown');

assertTrue($emailOtp->verifyAndConsume(2, '000000') === false || $capturedCode === '000000', 'Email OTP rejects wrong code');
assertTrue($emailOtp->verifyAndConsume(2, $capturedCode) === true, 'Email OTP accepts valid 6-digit code');
assertTrue($emailOtp->verifyAndConsume(2, $capturedCode) === false, 'Email OTP rejects replay of already-consumed code');

echo "\nSummary: {$passed} passed, {$failed} failed.\n";
exit($failed > 0 ? 1 : 0);
