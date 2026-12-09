<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/BackupCodeService.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class BackupCodeService
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Generates, hashes, verifies, consumes, and regenerates single-use 2FA backup codes.
 */

class BackupCodeService {

	/** @var int Number of backup codes issued per user */
	const CODE_COUNT = 10;

	/** @var int Raw characters per backup code (displayed as XXXX-XXXX) */
	const CODE_LENGTH = 8;

	/** @var string Unambiguous uppercase alphanumeric alphabet (excludes 0, O, 1, I, L) */
	const CODE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';

	/** @var TwoFactorAuthenticationDAO */
	protected $_dao;

	/** @var EmailNotificationService|null */
	protected $_emailNotificationService;

	/**
	 * Constructor.
	 *
	 * @param TwoFactorAuthenticationDAO $dao
	 * @param EmailNotificationService|null $emailNotificationService
	 */
	public function __construct(
		TwoFactorAuthenticationDAO $dao,
		$emailNotificationService = null
	) {
		$this->_dao = $dao;
		$this->_emailNotificationService = $emailNotificationService;
	}

	/**
	 * Generate 10 cryptographically random backup codes, store ONLY their bcrypt hashes
	 * (atomically invalidating any existing codes), and return plaintext codes for one-time display.
	 *
	 * @param int $userId
	 * @return array Plaintext codes formatted as XXXX-XXXX
	 */
	public function generateAndStoreCodes($userId) {
		$plaintextCodes = array();
		$normalizedSet = array();
		$hashes = array();

		while (count($plaintextCodes) < self::CODE_COUNT) {
			$raw = $this->_generateRawCode();
			if (isset($normalizedSet[$raw])) {
				continue;
			}
			$normalizedSet[$raw] = true;
			$plaintextCodes[] = $this->formatCode($raw);
			$hashes[] = password_hash($raw, PASSWORD_BCRYPT);
		}

		$this->_dao->replaceBackupCodes((int) $userId, $hashes);

		return $plaintextCodes;
	}

	/**
	 * Regenerate backup codes for a user, invalidating all prior codes and sending
	 * the security email notification.
	 * Note: Caller MUST verify re-authentication (password + current TOTP) before calling.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @return array Newly generated plaintext codes (formatted XXXX-XXXX)
	 */
	public function regenerateCodes($user, $request) {
		$codes = $this->generateAndStoreCodes((int) $user->getId());

		if ($this->_emailNotificationService) {
			$this->_emailNotificationService->sendBackupCodesRegeneratedNotification($user, $request);
		}

		return $codes;
	}

	/**
	 * Verify a user-supplied backup code and atomically consume it so it cannot be reused.
	 * Sends an email notification immediately upon successful backup code usage.
	 *
	 * @param User $user
	 * @param string $inputCode
	 * @param PKPRequest $request
	 * @return boolean
	 */
	public function verifyAndConsume($user, $inputCode, $request) {
		$normalized = $this->normalizeCode($inputCode);
		if (strlen($normalized) !== self::CODE_LENGTH) {
			return false;
		}

		$userId = (int) $user->getId();
		$unusedCodes = $this->_dao->getUnusedBackupCodes($userId);
		if (empty($unusedCodes)) {
			return false;
		}

		$matchedCodeId = null;
		foreach ($unusedCodes as $row) {
			if (password_verify($normalized, $row['code_hash'])) {
				$matchedCodeId = (int) $row['backup_code_id'];
				// Continue scanning remaining entries to reduce timing leak of index position
			}
		}

		if ($matchedCodeId === null) {
			return false;
		}

		// Atomically mark used_at so concurrent requests cannot consume the same code twice
		if (!$this->_dao->consumeBackupCodeAtomic($matchedCodeId, $userId)) {
			return false;
		}

		$remaining = $this->_dao->countUnusedBackupCodes($userId);
		if ($this->_emailNotificationService) {
			$this->_emailNotificationService->sendBackupCodeUsedNotification($user, $remaining, $request);
		}

		return true;
	}

	/**
	 * Return remaining unused backup codes count for a user.
	 *
	 * @param int $userId
	 * @return int
	 */
	public function getRemainingCount($userId) {
		return $this->_dao->countUnusedBackupCodes((int) $userId);
	}

	/**
	 * Normalize a backup code input (strip spaces/hyphens and uppercase).
	 *
	 * @param string $code
	 * @return string
	 */
	public function normalizeCode($code) {
		return strtoupper(preg_replace('/[\s\-]+/', '', (string) $code));
	}

	/**
	 * Format an 8-character backup code as XXXX-XXXX.
	 *
	 * @param string $rawCode
	 * @return string
	 */
	public function formatCode($rawCode) {
		$clean = $this->normalizeCode($rawCode);
		if (strlen($clean) === 8) {
			return substr($clean, 0, 4) . '-' . substr($clean, 4, 4);
		}
		return $clean;
	}

	/**
	 * Generate a single cryptographically random backup code from the unambiguous alphabet.
	 *
	 * @return string
	 */
	protected function _generateRawCode() {
		$alphabet = self::CODE_ALPHABET;
		$maxIdx = strlen($alphabet) - 1;
		$code = '';

		for ($i = 0; $i < self::CODE_LENGTH; $i++) {
			$code .= $alphabet[random_int(0, $maxIdx)];
		}

		return $code;
	}
}
