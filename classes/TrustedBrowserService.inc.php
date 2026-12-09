<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/TrustedBrowserService.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TrustedBrowserService
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Implements Remember This Browser using a cryptographically secure selector-validator pattern.
 *
 * Security properties:
 *  - Selector (128-bit) and validator (256-bit) generated via random_bytes().
 *  - Plaintext validator is NEVER stored in the database; only HMAC-SHA256 hash is persisted.
 *  - Validation is strictly bound to user_id, non-expired expires_at, and hash_equals().
 *  - Cookies set with HttpOnly, Secure (when HTTPS/force_ssl), and SameSite attributes.
 */

class TrustedBrowserService {

	/** @var array Preset duration options in days */
	const PRESET_DURATIONS = array(1, 7, 14, 30, 60, 90);

	/** @var int Minimum custom duration in days */
	const MIN_CUSTOM_DAYS = 1;

	/** @var int Maximum custom duration in days */
	const MAX_CUSTOM_DAYS = 365;

	/** @var TwoFactorAuthenticationDAO */
	protected $_dao;

	/** @var EncryptionService */
	protected $_encryptionService;

	/** @var EmailNotificationService|null */
	protected $_emailNotificationService;

	/**
	 * Constructor.
	 *
	 * @param TwoFactorAuthenticationDAO $dao
	 * @param EncryptionService $encryptionService
	 * @param EmailNotificationService|null $emailNotificationService
	 */
	public function __construct(
		TwoFactorAuthenticationDAO $dao,
		EncryptionService $encryptionService,
		$emailNotificationService = null
	) {
		$this->_dao = $dao;
		$this->_encryptionService = $encryptionService;
		$this->_emailNotificationService = $emailNotificationService;
	}

	/**
	 * Return the active trusted browser lifetime in days based on global plugin settings.
	 * Returns 0 when the Trusted Browser feature is disabled globally.
	 *
	 * @return int Number of days (0 = disabled, or 1..365)
	 */
	public function getConfiguredDurationDays() {
		$durationSetting = (string) $this->_dao->getSetting(
			'trusted_browser_duration',
			(string) TwoFactorAuthenticationPlugin::DEFAULT_TRUSTED_BROWSER_DAYS
		);

		if ($durationSetting === '0') {
			return 0;
		}

		if ($durationSetting === 'custom') {
			$customDays = (int) $this->_dao->getSetting(
				'custom_duration_days',
				(string) TwoFactorAuthenticationPlugin::DEFAULT_TRUSTED_BROWSER_DAYS
			);
			return max(self::MIN_CUSTOM_DAYS, min(self::MAX_CUSTOM_DAYS, $customDays));
		}

		$days = (int) $durationSetting;
		if (in_array($days, self::PRESET_DURATIONS, true)) {
			return $days;
		}

		return TwoFactorAuthenticationPlugin::DEFAULT_TRUSTED_BROWSER_DAYS;
	}

	/**
	 * Check whether Trusted Browser is disabled for Site Administrators.
	 *
	 * @return boolean
	 */
	public function isDisabledForSiteAdmins() {
		return (string) $this->_dao->getSetting('disable_trusted_browser_for_admins', '0') === '1';
	}

	/**
	 * Determine whether the Trusted Browser feature is permitted for a given user ID.
	 *
	 * @param int $userId
	 * @return boolean
	 */
	public function isAllowedForUser($userId) {
		if ($this->getConfiguredDurationDays() <= 0) {
			return false;
		}

		if ($this->isDisabledForSiteAdmins() && (int) $userId > 0) {
			$roleDao = DAORegistry::getDAO('RoleDAO'); /** @var RoleDAO $roleDao */
			if ($roleDao && $roleDao->userHasRole(CONTEXT_SITE, (int) $userId, ROLE_ID_SITE_ADMIN)) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Register the current browser as trusted for the given user and issue a secure cookie.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @return int Trusted device ID
	 */
	public function trustCurrentBrowser($user, $request) {
		$userId = (int) $user->getId();
		if (!$this->isAllowedForUser($userId)) {
			return 0;
		}

		$days = $this->getConfiguredDurationDays();
		$expiresTimestamp = time() + ($days * 86400);
		$expiresAt = Core::getCurrentDate($expiresTimestamp);

		// If the browser already holds a previous cookie for this user, replace it cleanly
		$existingParts = $this->_parseCookie();
		if ($existingParts !== null) {
			$this->_dao->deleteTrustedDeviceBySelector($existingParts['selector'], $userId);
		}

		$selector = bin2hex(random_bytes(16));   // 32 hex chars (128 bits)
		$validator = bin2hex(random_bytes(32));  // 64 hex chars (256 bits)
		try {
			$validatorHash = $this->_encryptionService->hashTrustedDeviceValidator($validator);
		} catch (RuntimeException $e) {
			// Fail closed if server encryption key is unavailable
			return 0;
		}
		$deviceName = $this->parseDeviceName((string) $request->getUserAgent());

		$deviceId = $this->_dao->insertTrustedDevice(
			$userId,
			$selector,
			$validatorHash,
			$deviceName,
			$expiresAt
		);

		$this->_setCookie($selector . ':' . $validator, $expiresTimestamp, $request);

		// Opportunistically purge expired rows
		$this->_dao->purgeExpiredTrustedDevices();

		if ($this->_emailNotificationService) {
			$this->_emailNotificationService->sendTrustedBrowserAddedNotification(
				$user,
				$deviceName,
				$expiresAt,
				$request
			);
		}

		return $deviceId;
	}

	/**
	 * Validate the current request's trusted browser cookie strictly against $userId.
	 *
	 * @param int $userId
	 * @param PKPRequest $request
	 * @return boolean True if a valid, non-expired trusted browser token matches this user
	 */
	public function validateCookie($userId, $request) {
		$userId = (int) $userId;
		if (!$this->isAllowedForUser($userId)) {
			return false;
		}

		$parts = $this->_parseCookie();
		if ($parts === null) {
			return false;
		}

		$device = $this->_dao->getActiveTrustedDeviceBySelector($parts['selector'], $userId);
		if (!$device) {
			return false;
		}

		try {
			$computedHash = $this->_encryptionService->hashTrustedDeviceValidator($parts['validator']);
		} catch (RuntimeException $e) {
			// Fail closed if server encryption key is unavailable
			return false;
		}
		if (!hash_equals($device['validator_hash'], $computedHash)) {
			// Selector matched user_id but validator did not -> possible tampering; revoke record & cookie
			$this->_dao->deleteTrustedDevice((int) $device['trusted_device_id'], $userId);
			$this->clearBrowserCookie($request);
			return false;
		}

		$this->_dao->touchTrustedDeviceLastUsed((int) $device['trusted_device_id']);
		return true;
	}

	/**
	 * List all active trusted browsers for a user, flagging the current browser if matched.
	 *
	 * @param int $userId
	 * @return array
	 */
	public function getActiveDevicesForUser($userId) {
		$devices = $this->_dao->getActiveTrustedDevicesByUserId((int) $userId);
		$currentSelector = $this->getCurrentCookieSelector();

		foreach ($devices as $idx => $device) {
			$devices[$idx]['is_current'] = (
				$currentSelector !== null
				&& hash_equals($currentSelector, (string) $device['selector'])
			);
		}

		return $devices;
	}

	/**
	 * Revoke a single trusted browser owned by $user.
	 *
	 * @param User $user
	 * @param int $trustedDeviceId
	 * @param PKPRequest $request
	 * @return boolean True if the device existed and was revoked
	 */
	public function revokeDevice($user, $trustedDeviceId, $request) {
		$userId = (int) $user->getId();
		$device = $this->_dao->getTrustedDeviceById((int) $trustedDeviceId, $userId);
		if (!$device) {
			return false;
		}

		$deleted = $this->_dao->deleteTrustedDevice((int) $trustedDeviceId, $userId);
		if (!$deleted) {
			return false;
		}

		$currentSelector = $this->getCurrentCookieSelector();
		if ($currentSelector !== null && hash_equals($currentSelector, (string) $device['selector'])) {
			$this->clearBrowserCookie($request);
		}

		if ($this->_emailNotificationService) {
			$this->_emailNotificationService->sendTrustedBrowserRevokedNotification(
				$user,
				$device['device_name'],
				$request
			);
		}

		return true;
	}

	/**
	 * Revoke all trusted browsers belonging to $user.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @param boolean $sendEmail Whether to send notification email
	 * @return int Count of revoked devices
	 */
	public function revokeAllForUser($user, $request, $sendEmail = true) {
		$userId = (int) $user->getId();
		$revokedCount = $this->_dao->deleteAllTrustedDevices($userId);

		$currentUser = $request->getUser();
		if ($currentUser && (int) $currentUser->getId() === $userId) {
			$this->clearBrowserCookie($request);
		}

		if ($sendEmail && $revokedCount > 0 && $this->_emailNotificationService) {
			$this->_emailNotificationService->sendTrustedBrowserRevokedNotification(
				$user,
				__('plugins.generic.twoFactorAuthentication.trustedBrowser.allDevicesLabel', array('count' => $revokedCount)),
				$request
			);
		}

		return $revokedCount;
	}

	/**
	 * Return the selector from the current browser's trusted cookie if structurally valid.
	 *
	 * @return string|null
	 */
	public function getCurrentCookieSelector() {
		$parts = $this->_parseCookie();
		return $parts !== null ? $parts['selector'] : null;
	}

	/**
	 * Expire/clear the trusted browser cookie on the client browser.
	 *
	 * @param PKPRequest $request
	 * @return void
	 */
	public function clearBrowserCookie($request) {
		$this->_setCookie('', time() - 3600, $request);
		unset($_COOKIE[TwoFactorAuthenticationPlugin::TRUSTED_BROWSER_COOKIE]);
	}

	/**
	 * Extract a clean, human-readable browser and operating system label from User-Agent.
	 *
	 * @param string $userAgent
	 * @return string
	 */
	public function parseDeviceName($userAgent) {
		$ua = (string) $userAgent;
		if (trim($ua) === '') {
			return 'Unknown Browser';
		}

		$browser = 'Browser';
		if (stripos($ua, 'Edg/') !== false || stripos($ua, 'Edge/') !== false) {
			$browser = 'Microsoft Edge';
		} elseif (stripos($ua, 'OPR/') !== false || stripos($ua, 'Opera') !== false) {
			$browser = 'Opera';
		} elseif (stripos($ua, 'Firefox/') !== false) {
			$browser = 'Firefox';
		} elseif (stripos($ua, 'Chrome/') !== false && stripos($ua, 'Chromium') === false) {
			$browser = 'Chrome';
		} elseif (stripos($ua, 'Safari/') !== false) {
			$browser = 'Safari';
		}

		$os = 'Unknown OS';
		if (stripos($ua, 'iPhone') !== false || stripos($ua, 'iPad') !== false || stripos($ua, 'iOS') !== false) {
			$os = 'iOS';
		} elseif (stripos($ua, 'Android') !== false) {
			$os = 'Android';
		} elseif (stripos($ua, 'Windows') !== false) {
			$os = 'Windows';
		} elseif (stripos($ua, 'Macintosh') !== false || stripos($ua, 'Mac OS') !== false) {
			$os = 'macOS';
		} elseif (stripos($ua, 'Linux') !== false) {
			$os = 'Linux';
		}

		$label = $browser . ' on ' . $os;
		return preg_replace('/[^\x20-\x7E]/', '', $label);
	}

	/**
	 * Parse and validate the raw trusted browser cookie format (selector:validator).
	 *
	 * @return array|null ['selector' => string, 'validator' => string]
	 */
	protected function _parseCookie() {
		$cookieName = TwoFactorAuthenticationPlugin::TRUSTED_BROWSER_COOKIE;
		if (!isset($_COOKIE[$cookieName]) || !is_string($_COOKIE[$cookieName])) {
			return null;
		}

		$raw = trim($_COOKIE[$cookieName]);
		if (!preg_match('/^([0-9a-f]{32}):([0-9a-f]{64})$/', $raw, $matches)) {
			return null;
		}

		return array(
			'selector' => $matches[1],
			'validator' => $matches[2],
		);
	}

	/**
	 * Emit the trusted browser cookie using secure PHP 7.3+ cookie options array.
	 *
	 * @param string $value
	 * @param int $expiresTimestamp
	 * @param PKPRequest $request
	 * @return void
	 */
	protected function _setCookie($value, $expiresTimestamp, $request) {
		if (headers_sent()) {
			return;
		}

		$path = Config::getVar('general', 'session_cookie_path', $request->getBasePath() . '/');
		$domain = $request->getServerHost(null, false);
		if (strpos((string) $domain, '.') === false) {
			$domain = '';
		}

		$isSecure = (bool) (Config::getVar('security', 'force_ssl') || $request->getProtocol() === 'https');
		$sameSite = (string) Config::getVar('general', 'same_site', 'Lax');
		if (!in_array($sameSite, array('Strict', 'Lax', 'None'), true)) {
			$sameSite = 'Lax';
		}
		if ($sameSite === 'None' && !$isSecure) {
			$sameSite = 'Lax';
		}

		$options = array(
			'expires' => (int) $expiresTimestamp,
			'path' => $path,
			'domain' => $domain,
			'secure' => $isSecure,
			'httponly' => true,
			'samesite' => $sameSite,
		);

		setcookie(TwoFactorAuthenticationPlugin::TRUSTED_BROWSER_COOKIE, (string) $value, $options);
	}
}
