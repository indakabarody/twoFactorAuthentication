<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/TwoFactorAuthenticationService.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TwoFactorAuthenticationService
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Core business logic service for 2FA enrollment, login verification,
 *  session state management, anti-replay, rate limiting, and request enforcement.
 */

class TwoFactorAuthenticationService {

	/** @var string Two-factor method: RFC 6238 Authenticator App (TOTP) */
	const METHOD_TOTP = 'totp';

	/** @var string Two-factor method: 6-digit Email OTP */
	const METHOD_EMAIL = 'email';

	/** @var string Session key storing pending 2FA challenge metadata (pre-authenticated) */
	const SESSION_PENDING = 'tfa_pending_auth';

	/** @var string Session key storing user ID verified with 2FA in this session */
	const SESSION_VERIFIED_USER_ID = 'tfa_verified_user_id';

	/** @var string Session key binding verification to the user's enabled_at timestamp (invalidates other sessions on reconfigure/reset) */
	const SESSION_VERIFIED_ENABLED_AT = 'tfa_verified_enabled_at';

	/** @var string Session key storing pending enrollment secret before verification */
	const SESSION_ENROLL_SECRET = 'tfa_enroll_pending_secret';

	/** @var string Session key storing one-time displayable backup codes after enrollment/regeneration */
	const SESSION_FLASH_BACKUP_CODES = 'tfa_flash_backup_codes';

	/** @var string Session key marking a scoped reviewer access-key session */
	const SESSION_REVIEWER_ACCESS_KEY = 'tfa_reviewer_access_key';

	/** @var string Pending state: user must verify existing 2FA */
	const STATE_VERIFY = 'verify';

	/** @var string Pending state: user is required by role policy to enroll before access */
	const STATE_ENROLL = 'enroll';

	/** @var int Pending verification challenge TTL in seconds (5 minutes) */
	const PENDING_VERIFY_TTL = 300;

	/** @var int Pending mandatory enrollment TTL in seconds (15 minutes) */
	const PENDING_ENROLL_TTL = 900;

	/** @var int IP-level multiplier over user rate limit */
	const IP_RATE_LIMIT_MULTIPLIER = 4;

	/** @var TwoFactorAuthenticationPlugin */
	protected $_plugin;

	/** @var TwoFactorAuthenticationDAO */
	protected $_dao;

	/** @var EncryptionService */
	protected $_encryptionService;

	/** @var TotpService */
	protected $_totpService;

	/** @var QrCodeGenerator */
	protected $_qrCodeGenerator;

	/** @var BackupCodeService|null */
	protected $_backupCodeService;

	/** @var TrustedBrowserService|null */
	protected $_trustedBrowserService;

	/** @var EmailNotificationService|null */
	protected $_emailNotificationService;

	/** @var EmailOtpService|null */
	protected $_emailOtpService;

	/**
	 * Constructor.
	 *
	 * @param TwoFactorAuthenticationPlugin $plugin
	 * @param TwoFactorAuthenticationDAO $dao
	 * @param EncryptionService $encryptionService
	 * @param TotpService $totpService
	 * @param QrCodeGenerator $qrCodeGenerator
	 * @param BackupCodeService|null $backupCodeService
	 * @param TrustedBrowserService|null $trustedBrowserService
	 * @param EmailNotificationService|null $emailNotificationService
	 * @param EmailOtpService|null $emailOtpService
	 */
	public function __construct(
		TwoFactorAuthenticationPlugin $plugin,
		TwoFactorAuthenticationDAO $dao,
		EncryptionService $encryptionService,
		TotpService $totpService,
		QrCodeGenerator $qrCodeGenerator,
		$backupCodeService = null,
		$trustedBrowserService = null,
		$emailNotificationService = null,
		$emailOtpService = null
	) {
		$this->_plugin = $plugin;
		$this->_dao = $dao;
		$this->_encryptionService = $encryptionService;
		$this->_totpService = $totpService;
		$this->_qrCodeGenerator = $qrCodeGenerator;
		$this->_backupCodeService = $backupCodeService;
		$this->_trustedBrowserService = $trustedBrowserService;
		$this->_emailNotificationService = $emailNotificationService;
		$this->_emailOtpService = $emailOtpService;
	}

	/**
	 * @return TwoFactorAuthenticationDAO
	 */
	public function getDao() {
		return $this->_dao;
	}

	/**
	 * @return EncryptionService
	 */
	public function getEncryptionService() {
		return $this->_encryptionService;
	}

	/**
	 * @return TotpService
	 */
	public function getTotpService() {
		return $this->_totpService;
	}

	/**
	 * @return QrCodeGenerator
	 */
	public function getQrCodeGenerator() {
		return $this->_qrCodeGenerator;
	}

	/**
	 * @return BackupCodeService|null
	 */
	public function getBackupCodeService() {
		return $this->_backupCodeService;
	}

	/**
	 * @return TrustedBrowserService|null
	 */
	public function getTrustedBrowserService() {
		return $this->_trustedBrowserService;
	}

	/**
	 * @return EmailNotificationService|null
	 */
	public function getEmailNotificationService() {
		return $this->_emailNotificationService;
	}

	/**
	 * @return EmailOtpService|null
	 */
	public function getEmailOtpService() {
		return $this->_emailOtpService;
	}

	/**
	 * Return the active 2FA method configured for a user ('totp' or 'email').
	 *
	 * @param int $userId
	 * @return string
	 */
	public function getUserMethod($userId) {
		$record = $this->_dao->getUserAuth((int) $userId);
		if ($record && isset($record['preferred_method']) && $record['preferred_method'] === self::METHOD_EMAIL) {
			return self::METHOD_EMAIL;
		}
		return self::METHOD_TOTP;
	}

	/**
	 * Enable 6-digit Email OTP as the user's active 2FA method.
	 * Generates 10 one-time backup codes and sends confirmation email.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @return array ['success' => bool, 'error' => string|null, 'backupCodes' => array]
	 */
	public function enableEmailOtp($user, $request) {
		$userId = (int) $user->getId();

		if (!$this->_encryptionService->isConfigured()) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.encryptionKeyMissing',
				'backupCodes' => array(),
			);
		}

		if (!$this->_emailOtpService || !$this->_emailOtpService->isAllowedForUser($userId)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.emailOtpNotAllowed',
				'backupCodes' => array(),
			);
		}

		$now = Core::getCurrentDate();
		$this->_dao->upsertUserAuth(
			$userId,
			'',
			true,
			$now,
			$now,
			null,
			self::METHOD_EMAIL
		);

		$plaintextBackupCodes = array();
		if ($this->_backupCodeService) {
			$plaintextBackupCodes = $this->_backupCodeService->generateAndStoreCodes($userId);
			$this->storeFlashBackupCodes($userId, $plaintextBackupCodes);
		}

		if ($this->_emailNotificationService) {
			$this->_emailNotificationService->sendEnabledNotification($user, $request);
		}

		return array(
			'success' => true,
			'error' => null,
			'backupCodes' => $plaintextBackupCodes,
		);
	}

	/**
	 * Retrieve configured ROLE_ID_* integers required to use 2FA sitewide.
	 *
	 * @return array
	 */
	public function getRequiredRoleIds() {
		$raw = $this->_dao->getSetting('required_roles', '[]');
		$decoded = json_decode((string) $raw, true);
		if (!is_array($decoded)) {
			return array();
		}

		$validRoleIds = array_keys(Application::getRoleNames(false));
		$result = array();
		foreach ($decoded as $roleId) {
			$intRoleId = (int) $roleId;
			if (in_array($intRoleId, $validRoleIds, true)) {
				$result[] = $intRoleId;
			}
		}

		return array_values(array_unique($result));
	}

	/**
	 * Determine whether a user is required to use 2FA under global role-based policy.
	 * Follows the strictest-policy rule across all journals and site-level roles.
	 *
	 * @param int $userId
	 * @return boolean
	 */
	public function isUserRequiredToUseTwoFactor($userId) {
		$requiredRoles = $this->getRequiredRoleIds();
		if (empty($requiredRoles)) {
			return false;
		}

		$roleDao = DAORegistry::getDAO('RoleDAO'); /** @var RoleDAO $roleDao */
		$userRoles = $roleDao->getByUserId((int) $userId, null);
		foreach ($userRoles as $role) {
			if (in_array((int) $role->getRoleId(), $requiredRoles, true)) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Check whether 2FA is currently active for a user.
	 *
	 * @param int $userId
	 * @return boolean
	 */
	public function isUserTwoFactorEnabled($userId) {
		return $this->_dao->isUserEnabled((int) $userId);
	}

	/**
	 * Get configured rate limit parameters.
	 *
	 * @return array ['maxAttempts' => int, 'windowMinutes' => int]
	 */
	public function getRateLimitConfig() {
		$maxAttempts = (int) $this->_dao->getSetting(
			'max_attempts',
			TwoFactorAuthenticationPlugin::DEFAULT_MAX_ATTEMPTS
		);
		$windowMinutes = (int) $this->_dao->getSetting(
			'lockout_window_minutes',
			TwoFactorAuthenticationPlugin::DEFAULT_LOCKOUT_WINDOW_MINUTES
		);

		return array(
			'maxAttempts' => max(3, min(20, $maxAttempts)),
			'windowMinutes' => max(1, min(120, $windowMinutes)),
		);
	}

	/**
	 * Check whether a user or IP address is currently rate limited for 2FA verification.
	 *
	 * @param int|null $userId
	 * @param string $ipAddress
	 * @return boolean
	 */
	public function isRateLimited($userId, $ipAddress) {
		$config = $this->getRateLimitConfig();
		$maxUserAttempts = $config['maxAttempts'];
		$maxIpAttempts = $maxUserAttempts * self::IP_RATE_LIMIT_MULTIPLIER;
		$window = $config['windowMinutes'];

		if ($userId !== null && (int) $userId > 0) {
			if ($this->_dao->countRecentFailedAttemptsByUser((int) $userId, $window) >= $maxUserAttempts) {
				return true;
			}
		}

		if ($ipAddress !== '') {
			if ($this->_dao->countRecentFailedAttemptsByIp($ipAddress, $window) >= $maxIpAttempts) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Get the issuer label displayed in authenticator apps.
	 * Priority:
	 *   1. Custom issuer_name configured in Plugin Settings
	 *   2. "OJS-<Journal Acronym>" (or path) when inside a journal context
	 *   3. Site localized title
	 *   4. "OJS"
	 *
	 * @param PKPRequest $request
	 * @return string
	 */
	public function getIssuerName($request) {
		$configured = trim((string) $this->_dao->getSetting('issuer_name', ''));
		if ($configured !== '') {
			return $configured;
		}

		$context = $request->getContext();
		if ($context) {
			$acronym = trim((string) $context->getLocalizedAcronym());
			if ($acronym === '') {
				$acronym = strtoupper(trim((string) $context->getPath()));
			}
			if ($acronym !== '') {
				return 'OJS-' . $acronym;
			}
		}

		$site = $request->getSite();
		if ($site) {
			$siteTitle = trim((string) $site->getLocalizedTitle());
			if ($siteTitle !== '') {
				return $siteTitle;
			}
		}

		return 'OJS';
	}

	/**
	 * Create a pre-authenticated pending 2FA challenge in the current session.
	 * Regenerates the session ID to defend against session fixation without creating
	 * a logged-in OJS user session.
	 *
	 * @param User $user
	 * @param string $state One of self::STATE_VERIFY or self::STATE_ENROLL
	 * @param boolean $remember
	 * @param string $source Sanitized post-login redirect target
	 * @param PKPRequest $request
	 * @return void
	 */
	public function createPendingChallenge($user, $state, $remember, $source, $request) {
		$sessionManager = SessionManager::getManager();
		$sessionManager->regenerateSessionId();
		$session = $sessionManager->getUserSession();

		// Guarantee the session is strictly unauthenticated until second factor completes
		$session->unsetSessionVar('userId');
		$session->unsetSessionVar('signedInAs');
		$session->unsetSessionVar(self::SESSION_VERIFIED_USER_ID);
		$session->unsetSessionVar(self::SESSION_VERIFIED_ENABLED_AT);
		$session->unsetSessionVar(self::SESSION_REVIEWER_ACCESS_KEY);
		$session->setUserId(null);
		$session->getCSRFToken();

		$ttl = ($state === self::STATE_ENROLL) ? self::PENDING_ENROLL_TTL : self::PENDING_VERIFY_TTL;

		$session->setSessionVar(self::SESSION_PENDING, array(
			'user_id' => (int) $user->getId(),
			'state' => $state,
			'remember' => (bool) $remember,
			'source' => $this->sanitizeRedirectSource($source),
			'ip_address' => (string) $request->getRemoteAddr(),
			'created_at' => time(),
			'expires_at' => time() + $ttl,
		));
	}

	/**
	 * Retrieve and validate the active pending 2FA challenge from session.
	 * Clears and returns null if expired or IP-mismatched (when session_check_ip is enabled).
	 *
	 * @param PKPRequest $request
	 * @param string|null $expectedState Optional state filter
	 * @return array|null
	 */
	public function getPendingChallenge($request, $expectedState = null) {
		$sessionManager = SessionManager::getManager();
		$session = $sessionManager->getUserSession();
		$pending = $session->getSessionVar(self::SESSION_PENDING);

		if (!is_array($pending) || empty($pending['user_id']) || empty($pending['expires_at'])) {
			return null;
		}

		if (time() > (int) $pending['expires_at']) {
			$this->clearPendingChallenge();
			return null;
		}

		if (
			Config::getVar('security', 'session_check_ip')
			&& isset($pending['ip_address'])
			&& $pending['ip_address'] !== (string) $request->getRemoteAddr()
		) {
			$this->clearPendingChallenge();
			return null;
		}

		if ($expectedState !== null && (!isset($pending['state']) || $pending['state'] !== $expectedState)) {
			return null;
		}

		return $pending;
	}

	/**
	 * Clear all pending 2FA challenge & enrollment secrets from session.
	 *
	 * @return void
	 */
	public function clearPendingChallenge() {
		$sessionManager = SessionManager::getManager();
		$session = $sessionManager->getUserSession();
		$session->unsetSessionVar(self::SESSION_PENDING);
		$session->unsetSessionVar(self::SESSION_ENROLL_SECRET);
		$session->unsetSessionVar('tfa_reconfigure_authorized');
		$session->unsetSessionVar('tfa_post_enroll_source');
	}

	/**
	 * Promote a verified pending challenge into a full authenticated OJS session.
	 *
	 * @param User $user
	 * @param boolean $remember
	 * @param string|null $reason Output param for disabled reason
	 * @return User|false
	 */
	public function completeAuthenticatedLogin($user, $remember, &$reason) {
		$this->clearPendingChallenge();

		// Validation::registerUserSession() regenerates the session ID and binds userId.
		$loggedInUser = Validation::registerUserSession($user, $reason, (bool) $remember);
		if ($loggedInUser === false) {
			return false;
		}

		$this->markSessionVerified($user->getId());

		return $loggedInUser;
	}

	/**
	 * Mark the current logged-in session as 2FA-verified (bound to current enabled_at).
	 *
	 * @param int $userId
	 * @return void
	 */
	public function markSessionVerified($userId) {
		$uid = (int) $userId;
		$authRecord = $this->_dao->getUserAuth($uid);
		$enabledAt = ($authRecord && !empty($authRecord['enabled_at'])) ? (string) $authRecord['enabled_at'] : '';

		$session = SessionManager::getManager()->getUserSession();
		$session->unsetSessionVar(self::SESSION_REVIEWER_ACCESS_KEY);
		$session->setSessionVar(self::SESSION_VERIFIED_USER_ID, $uid);
		$session->setSessionVar(self::SESSION_VERIFIED_ENABLED_AT, $enabledAt);
	}

	/**
	 * Check whether the current session has completed 2FA verification for the given user ID
	 * and matches the user's current authenticator configuration epoch (enabled_at).
	 *
	 * @param int $userId
	 * @return boolean
	 */
	public function isSessionVerifiedForUser($userId) {
		$uid = (int) $userId;
		$session = SessionManager::getManager()->getUserSession();
		$verifiedUserId = $session->getSessionVar(self::SESSION_VERIFIED_USER_ID);
		if ($verifiedUserId === null || (int) $verifiedUserId !== $uid) {
			return false;
		}

		$authRecord = $this->_dao->getUserAuth($uid);
		if (!$authRecord || !$authRecord['is_enabled']) {
			// 2FA was reset or disabled since this session verified
			return false;
		}

		$verifiedEnabledAt = (string) $session->getSessionVar(self::SESSION_VERIFIED_ENABLED_AT);
		$currentEnabledAt = !empty($authRecord['enabled_at']) ? (string) $authRecord['enabled_at'] : '';
		if ($currentEnabledAt !== '' && !hash_equals($currentEnabledAt, $verifiedEnabledAt)) {
			// Authenticator was reconfigured in another session -> require fresh 2FA verification
			return false;
		}

		return true;
	}

	/**
	 * Begin TOTP enrollment by generating (or reusing pending) secret and SVG QR code.
	 * Does NOT enable 2FA in the database until verification succeeds.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @param boolean $forceNew Force generating a fresh secret
	 * @return array ['secret' => string, 'formattedSecret' => string, 'otpAuthUri' => string, 'qrSvg' => string]
	 * @throws RuntimeException When server encryption key is not configured
	 */
	public function startEnrollment($user, $request, $forceNew = false) {
		if (!$this->_encryptionService->isConfigured()) {
			throw new RuntimeException(__('plugins.generic.twoFactorAuthentication.error.encryptionKeyMissing'));
		}

		$session = SessionManager::getManager()->getUserSession();
		$pending = $session->getSessionVar(self::SESSION_ENROLL_SECRET);

		if (
			!$forceNew
			&& is_array($pending)
			&& isset($pending['user_id'], $pending['secret'], $pending['expires_at'])
			&& (int) $pending['user_id'] === (int) $user->getId()
			&& time() <= (int) $pending['expires_at']
		) {
			$secret = (string) $pending['secret'];
		} else {
			$secret = $this->_totpService->generateSecret();
			$session->setSessionVar(self::SESSION_ENROLL_SECRET, array(
				'user_id' => (int) $user->getId(),
				'secret' => $secret,
				'expires_at' => time() + self::PENDING_ENROLL_TTL,
			));
		}

		$issuer = $this->getIssuerName($request);
		$accountLabel = $user->getEmail() ? $user->getEmail() : $user->getUsername();
		$otpAuthUri = $this->_totpService->buildOtpAuthUri($secret, $accountLabel, $issuer);
		$qrSvg = $this->_qrCodeGenerator->renderSvg($otpAuthUri, 220, 4);

		return array(
			'secret' => $secret,
			'formattedSecret' => $this->_totpService->formatSecretForDisplay($secret),
			'otpAuthUri' => $otpAuthUri,
			'qrSvg' => $qrSvg,
		);
	}

	/**
	 * Complete TOTP enrollment after verifying the user's OTP against the pending secret.
	 * Encrypts and persists the secret, activates 2FA, records last_used_time_step,
	 * generates 10 backup codes, and dispatches confirmation email.
	 *
	 * @param User $user
	 * @param string $otpCode
	 * @param PKPRequest $request
	 * @param boolean $isReconfigure True when replacing an existing authenticator
	 * @return array ['success' => bool, 'error' => string|null, 'backupCodes' => array]
	 */
	public function completeEnrollment($user, $otpCode, $request, $isReconfigure = false) {
		$userId = (int) $user->getId();
		$ipAddress = (string) $request->getRemoteAddr();

		if ($this->isRateLimited($userId, $ipAddress)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.rateLimited',
				'backupCodes' => array(),
			);
		}

		if (!$this->_encryptionService->isConfigured()) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.encryptionKeyMissing',
				'backupCodes' => array(),
			);
		}

		$session = SessionManager::getManager()->getUserSession();
		$pending = $session->getSessionVar(self::SESSION_ENROLL_SECRET);
		if (
			!is_array($pending)
			|| empty($pending['secret'])
			|| (int) $pending['user_id'] !== $userId
			|| time() > (int) $pending['expires_at']
		) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.enrollmentExpired',
				'backupCodes' => array(),
			);
		}

		$secret = (string) $pending['secret'];
		$matchedStep = $this->_totpService->verifyCode($secret, $otpCode, null);
		if ($matchedStep === false) {
			$this->_dao->recordAttempt($userId, 'enroll_verify', false, $ipAddress);
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.invalidCode',
				'backupCodes' => array(),
			);
		}

		$secretEncrypted = $this->_encryptionService->encryptSecret($secret, $userId);
		$now = Core::getCurrentDate();

		$this->_dao->upsertUserAuth(
			$userId,
			$secretEncrypted,
			true,
			$now,
			$now,
			$matchedStep
		);
		$this->_dao->recordAttempt($userId, 'enroll_verify', true, $ipAddress);
		$session->unsetSessionVar(self::SESSION_ENROLL_SECRET);

		// Generate 10 one-time backup codes (on fresh enrollment or if none remain)
		$plaintextBackupCodes = array();
		if ($this->_backupCodeService && (!$isReconfigure || $this->_dao->countUnusedBackupCodes($userId) === 0)) {
			$plaintextBackupCodes = $this->_backupCodeService->generateAndStoreCodes($userId);
			$this->storeFlashBackupCodes($userId, $plaintextBackupCodes);
		}

		// When reconfiguring authenticator, invalidate previous trusted browsers for security
		if ($isReconfigure && $this->_trustedBrowserService) {
			$this->_trustedBrowserService->revokeAllForUser($user, $request, false);
		}

		if ($this->_emailNotificationService) {
			$this->_emailNotificationService->sendEnabledNotification($user, $request);
		}

		return array(
			'success' => true,
			'error' => null,
			'backupCodes' => $plaintextBackupCodes,
		);
	}

	/**
	 * Verify a TOTP code for an already-enrolled user with atomic replay protection
	 * and brute-force rate limiting.
	 *
	 * @param int $userId
	 * @param string $otpCode
	 * @param string $ipAddress
	 * @param string $attemptType
	 * @return array ['success' => bool, 'error' => string|null]
	 */
	public function verifyUserTotp($userId, $otpCode, $ipAddress, $attemptType = 'totp') {
		$userId = (int) $userId;

		if ($this->isRateLimited($userId, $ipAddress)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.rateLimited',
			);
		}

		$authRecord = $this->_dao->getUserAuth($userId);
		if (!$authRecord || !$authRecord['is_enabled']) {
			$this->_dao->recordAttempt($userId, $attemptType, false, $ipAddress);
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.invalidCode',
			);
		}

		$secret = $this->_encryptionService->decryptSecret($authRecord['secret_encrypted'], $userId);
		if ($secret === null) {
			$this->_dao->recordAttempt($userId, $attemptType, false, $ipAddress);
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.decryptionFailed',
			);
		}

		$matchedStep = $this->_totpService->verifyCode(
			$secret,
			$otpCode,
			$authRecord['last_used_time_step']
		);

		if ($matchedStep === false) {
			$this->_dao->recordAttempt($userId, $attemptType, false, $ipAddress);
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.invalidCode',
			);
		}

		// Atomically record time step so parallel replay requests cannot succeed
		if (!$this->_dao->updateLastUsedTimeStepAtomic($userId, $matchedStep)) {
			$this->_dao->recordAttempt($userId, $attemptType, false, $ipAddress);
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.invalidCode',
			);
		}

		$this->_dao->recordAttempt($userId, $attemptType, true, $ipAddress);
		$this->_dao->purgeOldAttempts(30);
		return array(
			'success' => true,
			'error' => null,
		);
	}

	/**
	 * Verify a login challenge code (accepting either 6-digit TOTP or one-time backup code).
	 *
	 * @param User $user
	 * @param string $code
	 * @param PKPRequest $request
	 * @return array ['success' => bool, 'method' => string|null, 'error' => string|null]
	 */
	public function verifyLoginChallengeCode($user, $code, $request) {
		$userId = (int) $user->getId();
		$ipAddress = (string) $request->getRemoteAddr();
		$trimmed = trim((string) $code);

		if ($this->isRateLimited($userId, $ipAddress)) {
			return array(
				'success' => false,
				'method' => null,
				'error' => 'plugins.generic.twoFactorAuthentication.error.rateLimited',
			);
		}

		// Try primary 6-digit numeric code (Email OTP or TOTP depending on user's configured method)
		$digitsOnly = preg_replace('/[\s\-]+/', '', $trimmed);
		if (preg_match('/^\d{6}$/', $digitsOnly)) {
			if ($this->getUserMethod($userId) === self::METHOD_EMAIL) {
				if ($this->_emailOtpService && $this->_emailOtpService->verifyAndConsume($userId, $digitsOnly)) {
					$this->_dao->recordAttempt($userId, 'email_otp', true, $ipAddress);
					$this->_dao->purgeOldAttempts(30);
					return array(
						'success' => true,
						'method' => 'email_otp',
						'error' => null,
					);
				}
				$this->_dao->recordAttempt($userId, 'email_otp', false, $ipAddress);
				return array(
					'success' => false,
					'method' => null,
					'error' => 'plugins.generic.twoFactorAuthentication.error.invalidCode',
				);
			}

			$totpResult = $this->verifyUserTotp($userId, $digitsOnly, $ipAddress, 'totp');
			if ($totpResult['success']) {
				return array(
					'success' => true,
					'method' => 'totp',
					'error' => null,
				);
			}
			// If it was strictly 6 digits and failed TOTP, do not double-count attempts unless backup code matches
			return array(
				'success' => false,
				'method' => null,
				'error' => $totpResult['error'],
			);
		}

		// Otherwise try backup code verification
		if ($this->_backupCodeService && $trimmed !== '') {
			$backupSuccess = $this->_backupCodeService->verifyAndConsume($user, $trimmed, $request);
			if ($backupSuccess) {
				$this->_dao->recordAttempt($userId, 'backup_code', true, $ipAddress);
				return array(
					'success' => true,
					'method' => 'backup_code',
					'error' => null,
				);
			}
		}

		$this->_dao->recordAttempt($userId, 'backup_code', false, $ipAddress);
		return array(
			'success' => false,
			'method' => null,
			'error' => 'plugins.generic.twoFactorAuthentication.error.invalidCode',
		);
	}

	/**
	 * Re-authenticate an already logged-in user before sensitive 2FA operations
	 * (regenerating backup codes, disabling 2FA, or reconfiguring authenticator).
	 * Requires both the user's current password AND a valid current TOTP code.
	 *
	 * @param User $user
	 * @param string $password
	 * @param string $otpCode
	 * @param PKPRequest $request
	 * @return array ['success' => bool, 'error' => string|null]
	 */
	public function reauthenticateUser($user, $password, $otpCode, $request) {
		$userId = (int) $user->getId();
		$ipAddress = (string) $request->getRemoteAddr();

		if ($this->isRateLimited($userId, $ipAddress)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.rateLimited',
			);
		}

		if ((string) $password === '' || !Validation::checkCredentials($user->getUsername(), (string) $password)) {
			$this->_dao->recordAttempt($userId, 'reauth', false, $ipAddress);
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.invalidPassword',
			);
		}

		if ($this->isUserTwoFactorEnabled($userId)) {
			if ($this->getUserMethod($userId) === self::METHOD_EMAIL) {
				if (!$this->_emailOtpService || !$this->_emailOtpService->verifyAndConsume($userId, (string) $otpCode)) {
					$this->_dao->recordAttempt($userId, 'reauth', false, $ipAddress);
					return array(
						'success' => false,
						'error' => 'plugins.generic.twoFactorAuthentication.error.invalidCode',
					);
				}
				$this->_dao->recordAttempt($userId, 'reauth', true, $ipAddress);
			} else {
				$totpCheck = $this->verifyUserTotp($userId, (string) $otpCode, $ipAddress, 'reauth');
				if (!$totpCheck['success']) {
					return $totpCheck;
				}
			}
		} else {
			$this->_dao->recordAttempt($userId, 'reauth', true, $ipAddress);
		}

		return array(
			'success' => true,
			'error' => null,
		);
	}

	/**
	 * Regenerate backup codes for a user after verifying re-authentication.
	 *
	 * @param User $user
	 * @param string $password
	 * @param string $otpCode
	 * @param PKPRequest $request
	 * @return array ['success' => bool, 'error' => string|null, 'backupCodes' => array]
	 */
	public function regenerateUserBackupCodes($user, $password, $otpCode, $request) {
		$userId = (int) $user->getId();
		if (!$this->isUserTwoFactorEnabled($userId)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.notEnabled',
				'backupCodes' => array(),
			);
		}

		$reauth = $this->reauthenticateUser($user, $password, $otpCode, $request);
		if (!$reauth['success']) {
			return array(
				'success' => false,
				'error' => $reauth['error'],
				'backupCodes' => array(),
			);
		}

		$codes = $this->_backupCodeService
			? $this->_backupCodeService->regenerateCodes($user, $request)
			: array();

		if (!empty($codes)) {
			$this->storeFlashBackupCodes($userId, $codes);
		}

		return array(
			'success' => true,
			'error' => null,
			'backupCodes' => $codes,
		);
	}

	/**
	 * Disable 2FA for a user after verifying re-authentication (and checking role policy).
	 *
	 * @param User $user
	 * @param string $password
	 * @param string $otpCode
	 * @param PKPRequest $request
	 * @return array ['success' => bool, 'error' => string|null]
	 */
	public function disableUserTwoFactorWithReauth($user, $password, $otpCode, $request) {
		$userId = (int) $user->getId();
		if ($this->isUserRequiredToUseTwoFactor($userId)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.cannotDisableRequired',
			);
		}

		$reauth = $this->reauthenticateUser($user, $password, $otpCode, $request);
		if (!$reauth['success']) {
			return $reauth;
		}

		return $this->disableTwoFactor($user, $request);
	}

	/**
	 * Return global plugin settings normalized for administration forms.
	 *
	 * @return array
	 */
	public function getGlobalSettings() {
		$rateConfig = $this->getRateLimitConfig();
		$durationSetting = (string) $this->_dao->getSetting(
			'trusted_browser_duration',
			(string) TwoFactorAuthenticationPlugin::DEFAULT_TRUSTED_BROWSER_DAYS
		);
		$customDays = (int) $this->_dao->getSetting(
			'custom_duration_days',
			(string) TwoFactorAuthenticationPlugin::DEFAULT_TRUSTED_BROWSER_DAYS
		);

		return array(
			'required_roles' => $this->getRequiredRoleIds(),
			'trusted_browser_duration' => $durationSetting,
			'custom_duration_days' => max(1, min(365, $customDays)),
			'disable_trusted_browser_for_admins' => (string) $this->_dao->getSetting('disable_trusted_browser_for_admins', '0') === '1',
			'enable_email_otp' => (string) $this->_dao->getSetting('enable_email_otp', '1') === '1',
			'require_totp_for_admins' => (string) $this->_dao->getSetting('require_totp_for_admins', '1') === '1',
			'allow_api_token_for_2fa_users' => (string) $this->_dao->getSetting('allow_api_token_for_2fa_users', '0') === '1',
			'max_attempts' => $rateConfig['maxAttempts'],
			'lockout_window_minutes' => $rateConfig['windowMinutes'],
			'issuer_name' => (string) $this->_dao->getSetting('issuer_name', ''),
		);
	}

	/**
	 * Validate and persist global sitewide plugin settings.
	 *
	 * @param array $requiredRoleIds
	 * @param string $trustedDuration Preset string ('1','7','14','30','60','90') or 'custom'
	 * @param int $customDurationDays
	 * @param int $maxAttempts
	 * @param int $lockoutWindowMinutes
	 * @param string $issuerName
	 * @return array ['success' => bool, 'error' => string|null]
	 */
	public function saveGlobalSettings(
		array $requiredRoleIds,
		$trustedDuration,
		$customDurationDays,
		$maxAttempts,
		$lockoutWindowMinutes,
		$issuerName = '',
		$disableTrustedForAdmins = false,
		$enableEmailOtp = true,
		$requireTotpForAdmins = true,
		$allowApiTokenFor2faUsers = false
	) {
		// Validate role IDs strictly against OJS 3.3 Application::getRoleNames()
		$validRoleIds = array_keys(Application::getRoleNames(false));
		$cleanRoles = array();
		foreach ($requiredRoleIds as $rid) {
			$intRid = (int) $rid;
			if (in_array($intRid, $validRoleIds, true)) {
				$cleanRoles[] = $intRid;
			}
		}
		$cleanRoles = array_values(array_unique($cleanRoles));

		$allowedDurations = array('0', '1', '7', '14', '30', '60', '90', 'custom');
		$trustedDuration = (string) $trustedDuration;
		if (!in_array($trustedDuration, $allowedDurations, true)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.invalidDuration',
			);
		}

		$customDays = (int) $customDurationDays;
		if ($trustedDuration === 'custom' && ($customDays < 1 || $customDays > 365)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.invalidDuration',
			);
		}
		$customDays = max(1, min(365, $customDays));

		$maxAttempts = max(3, min(20, (int) $maxAttempts));
		$lockoutWindowMinutes = max(1, min(120, (int) $lockoutWindowMinutes));
		$issuerName = trim(substr((string) $issuerName, 0, 100));

		$this->_dao->setSetting('required_roles', json_encode($cleanRoles));
		$this->_dao->setSetting('trusted_browser_duration', $trustedDuration);
		$this->_dao->setSetting('custom_duration_days', (string) $customDays);
		$this->_dao->setSetting('disable_trusted_browser_for_admins', $disableTrustedForAdmins ? '1' : '0');
		$this->_dao->setSetting('enable_email_otp', $enableEmailOtp ? '1' : '0');
		$this->_dao->setSetting('require_totp_for_admins', $requireTotpForAdmins ? '1' : '0');
		$this->_dao->setSetting('allow_api_token_for_2fa_users', $allowApiTokenFor2faUsers ? '1' : '0');
		$this->_dao->setSetting('max_attempts', (string) $maxAttempts);
		$this->_dao->setSetting('lockout_window_minutes', (string) $lockoutWindowMinutes);
		$this->_dao->setSetting('issuer_name', $issuerName);

		return array(
			'success' => true,
			'error' => null,
		);
	}

	/**
	 * Retrieve sitewide administrator summary metrics for 2FA adoption & compliance.
	 *
	 * @return array
	 */
	public function getAdminDashboardStats() {
		$requiredRoles = $this->getRequiredRoleIds();
		return array(
			'enabledCount' => $this->_dao->countEnabledUsers(),
			'requiredUnenrolledCount' => $this->_dao->countRequiredButUnenrolledUsers($requiredRoles),
			'requiredRoleIds' => $requiredRoles,
			'keyStatus' => $this->_encryptionService->getKeyStatus(),
		);
	}

	/**
	 * Administrator action: Reset a target user's 2FA enrollment, backup codes, and trusted browsers.
	 *
	 * @param int $targetUserId
	 * @param PKPRequest $request
	 * @return array ['success' => bool, 'error' => string|null]
	 */
	public function adminResetUserTwoFactor($targetUserId, $request) {
		if (!Validation::isSiteAdmin()) {
			return array(
				'success' => false,
				'error' => 'user.authorization.accessDenied',
			);
		}

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$targetUser = $userDao->getById((int) $targetUserId);
		if (!$targetUser) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.userNotFound',
			);
		}

		$this->_dao->resetUserTwoFactor((int) $targetUserId);

		// Invalidate active sessions of the target user (except current admin's own session if self-resetting)
		$currentUser = $request->getUser();
		if (!$currentUser || (int) $currentUser->getId() !== (int) $targetUserId) {
			$sessionDao = DAORegistry::getDAO('SessionDAO'); /** @var SessionDAO $sessionDao */
			if ($sessionDao) {
				$sessionDao->deleteByUserId((int) $targetUserId);
			}
		} else {
			$session = SessionManager::getManager()->getUserSession();
			$session->unsetSessionVar(self::SESSION_VERIFIED_USER_ID);
			$session->unsetSessionVar(self::SESSION_VERIFIED_ENABLED_AT);
		}

		if ($this->_emailNotificationService) {
			$this->_emailNotificationService->sendAdminResetNotification($targetUser, $request);
		}

		return array(
			'success' => true,
			'error' => null,
		);
	}

	/**
	 * Administrator action: Revoke all trusted browsers for a target user.
	 *
	 * @param int $targetUserId
	 * @param PKPRequest $request
	 * @return array ['success' => bool, 'revokedCount' => int, 'error' => string|null]
	 */
	public function adminRevokeUserTrustedBrowsers($targetUserId, $request) {
		if (!Validation::isSiteAdmin()) {
			return array(
				'success' => false,
				'revokedCount' => 0,
				'error' => 'user.authorization.accessDenied',
			);
		}

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$targetUser = $userDao->getById((int) $targetUserId);
		if (!$targetUser) {
			return array(
				'success' => false,
				'revokedCount' => 0,
				'error' => 'plugins.generic.twoFactorAuthentication.error.userNotFound',
			);
		}

		$revokedCount = $this->_trustedBrowserService
			? $this->_trustedBrowserService->revokeAllForUser($targetUser, $request, true)
			: $this->_dao->deleteAllTrustedDevices((int) $targetUserId);

		return array(
			'success' => true,
			'revokedCount' => (int) $revokedCount,
			'error' => null,
		);
	}

	/**
	 * Disable 2FA for a user (only permitted when not forced by role policy,
	 * and after re-authentication via password + current TOTP/backup code).
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @return array ['success' => bool, 'error' => string|null]
	 */
	public function disableTwoFactor($user, $request) {
		$userId = (int) $user->getId();
		if ($this->isUserRequiredToUseTwoFactor($userId)) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.cannotDisableRequired',
			);
		}

		$this->_dao->resetUserTwoFactor($userId);

		if ($this->_trustedBrowserService) {
			$this->_trustedBrowserService->clearBrowserCookie($request);
		}

		if ($this->_emailNotificationService) {
			$this->_emailNotificationService->sendDisabledNotification($user, $request);
		}

		return array(
			'success' => true,
			'error' => null,
		);
	}

	/**
	 * Store newly generated plaintext backup codes in session for one-time viewing/download.
	 *
	 * @param int $userId
	 * @param array $plaintextCodes
	 * @return void
	 */
	public function storeFlashBackupCodes($userId, array $plaintextCodes) {
		$session = SessionManager::getManager()->getUserSession();
		$session->setSessionVar(self::SESSION_FLASH_BACKUP_CODES, array(
			'user_id' => (int) $userId,
			'codes' => array_values($plaintextCodes),
			'created_at' => time(),
			'expires_at' => time() + 600,
		));
	}

	/**
	 * Retrieve one-time flash backup codes for the given user if still valid.
	 *
	 * @param int $userId
	 * @return array
	 */
	public function getFlashBackupCodes($userId) {
		$session = SessionManager::getManager()->getUserSession();
		$data = $session->getSessionVar(self::SESSION_FLASH_BACKUP_CODES);
		if (
			!is_array($data)
			|| empty($data['codes'])
			|| (int) $data['user_id'] !== (int) $userId
			|| time() > (int) $data['expires_at']
		) {
			$session->unsetSessionVar(self::SESSION_FLASH_BACKUP_CODES);
			return array();
		}

		return $data['codes'];
	}

	/**
	 * Clear one-time flash backup codes from session.
	 *
	 * @return void
	 */
	public function clearFlashBackupCodes() {
		$session = SessionManager::getManager()->getUserSession();
		$session->unsetSessionVar(self::SESSION_FLASH_BACKUP_CODES);
	}

	/**
	 * Enforce 2FA across ALL routers (PKPPageRouter, PKPComponentRouter, APIRouter)
	 * during Dispatcher::dispatch as defense-in-depth against any unverified session
	 * or newly enforced mandatory role policy.
	 *
	 * @param PKPRequest $request
	 * @return void
	 */
	public function enforceOnDispatch($request) {
		if (defined('SESSION_DISABLE_INIT') || !Config::getVar('general', 'installed')) {
			return;
		}

		$router = $request->getRouter();

		// 1. Detect valid reviewer access-key entry BEFORE ReviewerHandler creates the session
		$this->_detectReviewerAccessKeyEntry($request, $router);

		// 2. For stateless REST API JWT calls (not logged in via session), ensure required users have enrolled
		if (is_a($router, 'APIRouter') && !Validation::isLoggedIn()) {
			$this->_enforceApiTokenEnrollment($request);
			return;
		}

		// 3. Check logged-in session state
		if (!Validation::isLoggedIn()) {
			return;
		}

		$sessionManager = SessionManager::getManager();
		$session = $sessionManager->getUserSession();
		$user = $session->getUser();
		if (!is_a($user, 'User')) {
			return;
		}

		$userId = (int) $user->getId();

		// 3. Allow Site Admin / Manager masquerading if the original admin session is 2FA-verified
		if (Validation::isLoggedInAs()) {
			$signedInAs = (int) $session->getSessionVar('signedInAs');
			if ($signedInAs > 0 && $this->isSessionVerifiedForUser($signedInAs)) {
				return;
			}
			// If original admin is not required/enabled for 2FA, permit masquerade as normal
			if (
				$signedInAs > 0
				&& !$this->isUserTwoFactorEnabled($signedInAs)
				&& !$this->isUserRequiredToUseTwoFactor($signedInAs)
			) {
				return;
			}
		}

		// 4. Already 2FA-verified for this exact user in this session
		if ($this->isSessionVerifiedForUser($userId)) {
			return;
		}

		$isEnabled = $this->isUserTwoFactorEnabled($userId);
		$isRequired = $this->isUserRequiredToUseTwoFactor($userId);

		// Neither enabled nor required: normal session proceeds
		if (!$isEnabled && !$isRequired) {
			return;
		}

		// 5. Smart Reviewer Access-Key Handling: allow scoped reviewer workflow ONLY
		$reviewerAccessKey = $session->getSessionVar(self::SESSION_REVIEWER_ACCESS_KEY);
		if (
			is_array($reviewerAccessKey)
			&& isset($reviewerAccessKey['user_id'])
			&& (int) $reviewerAccessKey['user_id'] === $userId
			&& $this->_isAllowedReviewerAccessKeyRequest($request, $router, $reviewerAccessKey)
		) {
			return;
		}

		// 6. Allow explicit sign-out & 2FA challenge endpoints
		if ($this->_isAllowlistedAuthRequest($request, $router)) {
			return;
		}

		// 7. Block unverified access according to router type
		if (is_a($router, 'APIRouter')) {
			http_response_code(403);
			header('Content-Type: application/json');
			echo json_encode(array(
				'error' => 'plugins.generic.twoFactorAuthentication.error.twoFactorRequired',
				'errorMessage' => __('plugins.generic.twoFactorAuthentication.error.twoFactorRequired'),
			));
			exit;
		}

		if (is_a($router, 'PKPComponentRouter')) {
			import('lib.pkp.classes.core.JSONMessage');
			header('Content-Type: application/json');
			$msg = new JSONMessage(false, __('plugins.generic.twoFactorAuthentication.error.twoFactorRequired'));
			echo $msg->getString();
			exit;
		}

		// Page router: demote unverified session into a pre-authenticated pending challenge
		$remember = (bool) $session->getRemember();
		$source = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
		$state = $isEnabled ? self::STATE_VERIFY : self::STATE_ENROLL;

		Validation::logout();
		$this->createPendingChallenge($user, $state, $remember, $source, $request);

		$targetOp = ($state === self::STATE_VERIFY) ? 'verify' : 'enroll';
		$request->redirect(null, 'twoFactor', $targetOp);
	}

	/**
	 * Detect a valid reviewer access-key link before ReviewerHandler::_validateAccessKey()
	 * registers the session, marking the session with scoped reviewer metadata.
	 *
	 * @param PKPRequest $request
	 * @param PKPRouter $router
	 * @return void
	 */
	protected function _detectReviewerAccessKeyEntry($request, $router) {
		if (!is_a($router, 'PKPPageRouter') || Validation::isLoggedIn()) {
			return;
		}

		if ($router->getRequestedPage($request) !== 'reviewer') {
			return;
		}

		$context = $router->getContext($request, 1);
		if (!$context || !$context->getData('reviewerAccessKeysEnabled')) {
			return;
		}

		$accessKeyCode = $request->getUserVar('key');
		$reviewId = (int) $request->getUserVar('reviewId');
		if (!$accessKeyCode || $reviewId <= 0) {
			return;
		}

		$reviewerSubmissionDao = DAORegistry::getDAO('ReviewerSubmissionDAO'); /** @var ReviewerSubmissionDAO $reviewerSubmissionDao */
		$reviewerSubmission = $reviewerSubmissionDao->getReviewerSubmission($reviewId);
		if (!$reviewerSubmission) {
			return;
		}

		import('lib.pkp.classes.security.AccessKeyManager');
		$accessKeyManager = new AccessKeyManager();
		$accessKeyHash = $accessKeyManager->generateKeyHash($accessKeyCode);
		$accessKey = $accessKeyManager->validateKey(
			$context->getId(),
			$reviewerSubmission->getReviewerId(),
			$accessKeyHash
		);

		if (!$accessKey) {
			return;
		}

		$session = SessionManager::getManager()->getUserSession();
		$session->setSessionVar(self::SESSION_REVIEWER_ACCESS_KEY, array(
			'user_id' => (int) $accessKey->getUserId(),
			'review_id' => $reviewId,
			'submission_id' => (int) $reviewerSubmission->getId(),
			'context_id' => (int) $context->getId(),
		));
	}

	/**
	 * Determine whether a request belongs strictly to the authorized reviewer workflow
	 * for an access-key session (preventing multi-role privilege escalation to dashboard/admin).
	 *
	 * @param PKPRequest $request
	 * @param PKPRouter $router
	 * @param array $accessKeyMeta
	 * @return boolean
	 */
	protected function _isAllowedReviewerAccessKeyRequest($request, $router, array $accessKeyMeta) {
		if (is_a($router, 'PKPPageRouter')) {
			$page = $router->getRequestedPage($request);
			$op = $router->getRequestedOp($request);

			if ($page === 'reviewer') {
				$reqSubmissionId = (int) $request->getUserVar('submissionId');
				$reqReviewId = (int) $request->getUserVar('reviewId');
				if ($reqSubmissionId > 0 && $reqSubmissionId !== (int) $accessKeyMeta['submission_id']) {
					return false;
				}
				if ($reqReviewId > 0 && $reqReviewId !== (int) $accessKeyMeta['review_id']) {
					return false;
				}
				return true;
			}

			if ($page === 'login' && $op === 'signOut') {
				return true;
			}

			return false;
		}

		if (is_a($router, 'PKPComponentRouter')) {
			$component = strtolower((string) $router->getRequestedComponent($request));
			$allowedComponentPrefixes = array(
				'api.file.fileapihandler',
				'grid.files.review.reviewerreviewfilesgridhandler',
				'grid.files.attachment.reviewerreviewattachmentsgridhandler',
				'grid.queries.queriesgridhandler',
				'wizard.fileupload.fileuploadwizardhandler',
				'page.pagehandler',
				'grid.notifications.tasknotificationsgridhandler',
			);

			$matchedComponent = false;
			foreach ($allowedComponentPrefixes as $prefix) {
				if (strpos($component, $prefix) === 0) {
					$matchedComponent = true;
					break;
				}
			}

			if (!$matchedComponent) {
				return false;
			}

			$reqSubmissionId = (int) $request->getUserVar('submissionId');
			if ($reqSubmissionId > 0 && $reqSubmissionId !== (int) $accessKeyMeta['submission_id']) {
				return false;
			}

			return true;
		}

		// Never allow reviewer access-key sessions to bypass 2FA on REST API endpoints
		return false;
	}

	/**
	 * Block stateless REST API JWT requests when the token owner's role requires 2FA
	 * but the user has not completed 2FA enrollment yet.
	 *
	 * @param PKPRequest $request
	 * @return void
	 */
	protected function _enforceApiTokenEnrollment($request) {
		$jwt = null;
		$authHeader = isset($_SERVER['HTTP_AUTHORIZATION']) ? $_SERVER['HTTP_AUTHORIZATION'] : '';
		if ($authHeader === '' && isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
			$authHeader = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
		}
		if ($authHeader !== '') {
			foreach (explode(',', $authHeader) as $clause) {
				$parts = explode(' ', trim($clause));
				if (count($parts) === 2 && $parts[0] === 'Bearer' && $parts[1] !== '') {
					$jwt = $parts[1];
					break;
				}
			}
		}
		if ($jwt === null) {
			$jwt = $request->getUserVar('apiToken');
		}
		if (!is_string($jwt) || $jwt === '') {
			return;
		}

		$secret = Config::getVar('security', 'api_key_secret', '');
		if ($secret === '') {
			return;
		}

		require_once('lib/pkp/lib/vendor/autoload.php');
		try {
			$apiToken = \Firebase\JWT\JWT::decode($jwt, $secret, array('HS256'));
			if (is_string($apiToken) && substr($apiToken, 0, 2) === '""') {
				$apiToken = json_decode($apiToken);
			}
		} catch (Exception $e) {
			// Let OJS's own ApiTokenDecodingMiddleware report invalid token errors
			return;
		}

		if (!is_string($apiToken) || $apiToken === '') {
			return;
		}

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$user = $userDao->getBySetting('apiKey', $apiToken);
		if (!$user || !$user->getData('apiKeyEnabled')) {
			return;
		}

		$userId = (int) $user->getId();
		$isRequired = $this->isUserRequiredToUseTwoFactor($userId);
		$isEnabled = $this->isUserTwoFactorEnabled($userId);

		// 1. Always block required users who have not completed 2FA enrollment
		if ($isRequired && !$isEnabled) {
			http_response_code(403);
			header('Content-Type: application/json');
			echo json_encode(array(
				'error' => 'plugins.generic.twoFactorAuthentication.error.twoFactorEnrollmentRequired',
				'errorMessage' => __('plugins.generic.twoFactorAuthentication.error.twoFactorEnrollmentRequired'),
			));
			exit;
		}

		// 2. Enforce administrator policy on stateless JWT API tokens for 2FA-protected users
		$allowApiToken = (string) $this->_dao->getSetting('allow_api_token_for_2fa_users', '0') === '1';
		if (!$allowApiToken && ($isRequired || $isEnabled)) {
			http_response_code(403);
			header('Content-Type: application/json');
			echo json_encode(array(
				'error' => 'plugins.generic.twoFactorAuthentication.error.apiTokenBlockedBy2fa',
				'errorMessage' => __('plugins.generic.twoFactorAuthentication.error.apiTokenBlockedBy2fa'),
			));
			exit;
		}
	}

	/**
	 * Check whether the current request is allowlisted for pending/unverified sessions.
	 *
	 * @param PKPRequest $request
	 * @param PKPRouter $router
	 * @return boolean
	 */
	protected function _isAllowlistedAuthRequest($request, $router) {
		if (!is_a($router, 'PKPPageRouter')) {
			return false;
		}

		$page = $router->getRequestedPage($request);
		$op = $router->getRequestedOp($request);

		if ($page === 'twoFactor' && $op === 'cancel') {
			return true;
		}

		if ($page === 'login' && in_array($op, array('signOut', 'signOutAsUser'), true)) {
			return true;
		}

		return false;
	}

	/**
	 * Sanitize a post-login redirect source URL so it stays strictly on the current site.
	 *
	 * @param string|null $source
	 * @return string
	 */
	public function sanitizeRedirectSource($source) {
		$source = str_replace('@', '', (string) $source);
		if (preg_match('/[\x00-\x20\x7f\\\\]/', $source)) {
			return '';
		}
		if (preg_match('#^/(?!/)#', $source) === 1) {
			return $source;
		}
		return '';
	}
}
