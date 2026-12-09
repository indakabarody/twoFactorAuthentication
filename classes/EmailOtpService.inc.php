<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/EmailOtpService.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class EmailOtpService
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Generates, hashes, dispatches, and atomically verifies 6-digit email OTP codes.
 *
 * Security properties:
 *  - 6-digit numeric codes generated via CSPRNG random_int().
 *  - Plaintext codes are never stored in the database; only keyed HMAC-SHA256 digests are persisted.
 *  - Codes expire after a short TTL (default 10 minutes) and are consumed atomically on first use.
 *  - Enforces resend cooldown (60 seconds) and hourly dispatch caps to prevent email flooding.
 *  - Supports Site Administrator policy requiring TOTP instead of email OTP.
 */

class EmailOtpService {

	/** @var int Number of digits in an email OTP code */
	const CODE_LENGTH = 6;

	/** @var int Default email OTP validity window in minutes */
	const DEFAULT_TTL_MINUTES = 10;

	/** @var int Minimum seconds between consecutive email OTP dispatches for the same user */
	const RESEND_COOLDOWN_SECONDS = 60;

	/** @var int Maximum email OTP dispatches allowed per user per hour */
	const MAX_SENDS_PER_HOUR = 6;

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
	 * Check whether Email OTP is enabled globally in plugin settings.
	 *
	 * @return boolean
	 */
	public function isEnabledGlobally() {
		return (string) $this->_dao->getSetting('enable_email_otp', '1') === '1';
	}

	/**
	 * Check whether Site Administrators are required to use TOTP instead of Email OTP.
	 *
	 * @return boolean
	 */
	public function isTotpRequiredForSiteAdmins() {
		return (string) $this->_dao->getSetting('require_totp_for_admins', '1') === '1';
	}

	/**
	 * Determine whether a specific user is permitted to use Email OTP as their 2FA method.
	 *
	 * @param int $userId
	 * @return boolean
	 */
	public function isAllowedForUser($userId) {
		if (!$this->isEnabledGlobally()) {
			return false;
		}

		if ($this->isTotpRequiredForSiteAdmins() && (int) $userId > 0) {
			$roleDao = DAORegistry::getDAO('RoleDAO'); /** @var RoleDAO $roleDao */
			if ($roleDao && $roleDao->userHasRole(CONTEXT_SITE, (int) $userId, ROLE_ID_SITE_ADMIN)) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Return remaining cooldown seconds before another email OTP may be dispatched for $userId.
	 *
	 * @param int $userId
	 * @return int 0 if ready to send, > 0 if still within cooldown window
	 */
	public function getResendCooldownRemaining($userId) {
		$lastCreatedAt = $this->_dao->getLastEmailCodeCreatedAt((int) $userId);
		if ($lastCreatedAt === null) {
			return 0;
		}

		$lastTimestamp = strtotime($lastCreatedAt);
		if ($lastTimestamp === false) {
			return 0;
		}

		$elapsed = time() - $lastTimestamp;
		if ($elapsed >= self::RESEND_COOLDOWN_SECONDS) {
			return 0;
		}

		return max(0, self::RESEND_COOLDOWN_SECONDS - $elapsed);
	}

	/**
	 * Generate, store (hashed), and email a fresh 6-digit verification code to the user.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @param boolean $respectCooldown Whether to enforce the resend cooldown
	 * @return array ['success' => bool, 'error' => string|null, 'cooldownRemaining' => int]
	 */
	public function sendVerificationCode($user, $request, $respectCooldown = true) {
		$userId = (int) $user->getId();

		if (!$this->isAllowedForUser($userId)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.emailOtpNotAllowed',
				'cooldownRemaining' => 0,
			);
		}

		if ($respectCooldown) {
			$remaining = $this->getResendCooldownRemaining($userId);
			if ($remaining > 0) {
				return array(
					'success' => false,
					'error' => 'plugins.generic.twoFactorAuthentication.error.emailOtpCooldown',
					'cooldownRemaining' => $remaining,
				);
			}
		}

		if ($this->_dao->countRecentEmailCodesSent($userId, 60) >= self::MAX_SENDS_PER_HOUR) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.rateLimited',
				'cooldownRemaining' => 0,
			);
		}

		$code = str_pad((string) random_int(0, 999999), self::CODE_LENGTH, '0', STR_PAD_LEFT);
		try {
			$codeHash = $this->_encryptionService->hashEmailOtpCode($code, $userId);
		} catch (RuntimeException $e) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.encryptionKeyMissing',
				'cooldownRemaining' => 0,
			);
		}

		$expiresAt = Core::getCurrentDate(time() + (self::DEFAULT_TTL_MINUTES * 60));
		$this->_dao->insertEmailCode($userId, $codeHash, $expiresAt);
		$this->_dao->purgeExpiredEmailCodes();

		if ($this->_emailNotificationService) {
			$sent = $this->_emailNotificationService->sendEmailOtpCode(
				$user,
				$code,
				self::DEFAULT_TTL_MINUTES,
				$request
			);
			if (!$sent) {
				return array(
					'success' => false,
					'error' => 'plugins.generic.twoFactorAuthentication.error.emailOtpSendFailed',
					'cooldownRemaining' => 0,
				);
			}
		}

		return array(
			'success' => true,
			'error' => null,
			'cooldownRemaining' => self::RESEND_COOLDOWN_SECONDS,
		);
	}

	/**
	 * Verify a user-supplied 6-digit email OTP code and atomically consume it.
	 *
	 * @param int $userId
	 * @param string $inputCode
	 * @return boolean True if the code is valid, unexpired, and atomically consumed
	 */
	public function verifyAndConsume($userId, $inputCode) {
		$userId = (int) $userId;
		$normalized = preg_replace('/[\s\-]+/', '', (string) $inputCode);
		if (!preg_match('/^\d{' . self::CODE_LENGTH . '}$/', $normalized)) {
			return false;
		}

		$activeRecord = $this->_dao->getLatestActiveEmailCode($userId);
		if (!$activeRecord) {
			return false;
		}

		try {
			$expectedHash = $this->_encryptionService->hashEmailOtpCode($normalized, $userId);
		} catch (RuntimeException $e) {
			return false;
		}

		if (!hash_equals($activeRecord['code_hash'], $expectedHash)) {
			return false;
		}

		return $this->_dao->consumeEmailCodeAtomic((int) $activeRecord['email_code_id'], $userId);
	}
}
