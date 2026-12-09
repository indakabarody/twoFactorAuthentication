<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/TwoFactorAuthenticationDAO.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TwoFactorAuthenticationDAO
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Data Access Object for Two-Factor Authentication tables and reporting queries.
 */

import('lib.pkp.classes.db.DAO');

use Illuminate\Database\Capsule\Manager as Capsule;

class TwoFactorAuthenticationDAO extends DAO {

	/**
	 * Retrieve a user's 2FA configuration record.
	 *
	 * @param int $userId
	 * @return array|null
	 */
	public function getUserAuth($userId) {
		$result = $this->retrieve(
			'SELECT user_id, secret_encrypted, preferred_method, is_enabled, enrollment_verified_at, enabled_at, last_used_time_step, created_at, updated_at
			FROM user_two_factor_auth
			WHERE user_id = ?',
			array((int) $userId)
		);

		$row = $result->current();
		if (!$row) {
			return null;
		}

		$preferredMethod = isset($row->preferred_method) && in_array((string) $row->preferred_method, array('totp', 'email'), true)
			? (string) $row->preferred_method
			: 'totp';

		return array(
			'user_id' => (int) $row->user_id,
			'secret_encrypted' => (string) $row->secret_encrypted,
			'preferred_method' => $preferredMethod,
			'is_enabled' => (bool) ((int) $row->is_enabled === 1),
			'enrollment_verified_at' => $row->enrollment_verified_at,
			'enabled_at' => $row->enabled_at,
			'last_used_time_step' => $row->last_used_time_step !== null ? (int) $row->last_used_time_step : null,
			'created_at' => $row->created_at,
			'updated_at' => $row->updated_at,
		);
	}

	/**
	 * Check whether 2FA is currently enabled for a user.
	 *
	 * @param int $userId
	 * @return boolean
	 */
	public function isUserEnabled($userId) {
		$result = $this->retrieve(
			'SELECT is_enabled FROM user_two_factor_auth WHERE user_id = ?',
			array((int) $userId)
		);
		$row = $result->current();
		return $row && ((int) $row->is_enabled === 1);
	}

	/**
	 * Insert or update a user's 2FA record.
	 *
	 * @param int $userId
	 * @param string $secretEncrypted
	 * @param boolean $isEnabled
	 * @param string|null $enrollmentVerifiedAt
	 * @param string|null $enabledAt
	 * @param int|null $lastUsedTimeStep
	 * @return void
	 */
	public function upsertUserAuth(
		$userId,
		$secretEncrypted,
		$isEnabled,
		$enrollmentVerifiedAt = null,
		$enabledAt = null,
		$lastUsedTimeStep = null,
		$preferredMethod = 'totp'
	) {
		$now = Core::getCurrentDate();
		$existing = $this->getUserAuth($userId);
		$method = in_array((string) $preferredMethod, array('totp', 'email'), true)
			? (string) $preferredMethod
			: 'totp';

		if ($existing) {
			$this->update(
				'UPDATE user_two_factor_auth
				SET secret_encrypted = ?,
					preferred_method = ?,
					is_enabled = ?,
					enrollment_verified_at = ?,
					enabled_at = ?,
					last_used_time_step = ?,
					updated_at = ?
				WHERE user_id = ?',
				array(
					(string) $secretEncrypted,
					$method,
					$isEnabled ? 1 : 0,
					$enrollmentVerifiedAt,
					$enabledAt,
					$lastUsedTimeStep !== null ? (int) $lastUsedTimeStep : null,
					$now,
					(int) $userId,
				)
			);
		} else {
			$this->update(
				'INSERT INTO user_two_factor_auth
					(user_id, secret_encrypted, preferred_method, is_enabled, enrollment_verified_at, enabled_at, last_used_time_step, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
				array(
					(int) $userId,
					(string) $secretEncrypted,
					$method,
					$isEnabled ? 1 : 0,
					$enrollmentVerifiedAt,
					$enabledAt,
					$lastUsedTimeStep !== null ? (int) $lastUsedTimeStep : null,
					$now,
					$now,
				)
			);
		}
	}

	/**
	 * Atomically advance last_used_time_step to prevent concurrent TOTP replay attacks.
	 *
	 * @param int $userId
	 * @param int $timeStep
	 * @return boolean True if the time step was strictly newer and successfully recorded
	 */
	public function updateLastUsedTimeStepAtomic($userId, $timeStep) {
		$now = Core::getCurrentDate();
		$affected = $this->update(
			'UPDATE user_two_factor_auth
			SET last_used_time_step = ?, updated_at = ?
			WHERE user_id = ?
				AND is_enabled = 1
				AND (last_used_time_step IS NULL OR last_used_time_step < ?)',
			array(
				(int) $timeStep,
				$now,
				(int) $userId,
				(int) $timeStep,
			)
		);

		return $affected > 0;
	}

	/**
	 * Delete a user's 2FA configuration row.
	 *
	 * @param int $userId
	 * @return void
	 */
	public function deleteUserAuth($userId) {
		$this->update(
			'DELETE FROM user_two_factor_auth WHERE user_id = ?',
			array((int) $userId)
		);
	}

	/**
	 * Atomically replace all backup codes for a user with a new set of hashes.
	 *
	 * @param int $userId
	 * @param array $codeHashes Array of hashed backup code strings
	 * @return void
	 */
	public function replaceBackupCodes($userId, array $codeHashes) {
		$now = Core::getCurrentDate();
		$uid = (int) $userId;

		Capsule::connection()->transaction(function () use ($uid, $codeHashes, $now) {
			Capsule::table('user_two_factor_backup_codes')
				->where('user_id', $uid)
				->delete();

			$rows = array();
			foreach ($codeHashes as $hash) {
				$rows[] = array(
					'user_id' => $uid,
					'code_hash' => (string) $hash,
					'used_at' => null,
					'created_at' => $now,
				);
			}

			if (!empty($rows)) {
				Capsule::table('user_two_factor_backup_codes')->insert($rows);
			}
		});
	}

	/**
	 * Retrieve all unused backup code hashes for a user.
	 *
	 * @param int $userId
	 * @return array
	 */
	public function getUnusedBackupCodes($userId) {
		$result = $this->retrieve(
			'SELECT backup_code_id, code_hash, created_at
			FROM user_two_factor_backup_codes
			WHERE user_id = ? AND used_at IS NULL
			ORDER BY backup_code_id ASC',
			array((int) $userId)
		);

		$codes = array();
		foreach ($result as $row) {
			$codes[] = array(
				'backup_code_id' => (int) $row->backup_code_id,
				'code_hash' => (string) $row->code_hash,
				'created_at' => $row->created_at,
			);
		}
		return $codes;
	}

	/**
	 * Count remaining unused backup codes for a user.
	 *
	 * @param int $userId
	 * @return int
	 */
	public function countUnusedBackupCodes($userId) {
		$result = $this->retrieve(
			'SELECT COUNT(*) AS row_count
			FROM user_two_factor_backup_codes
			WHERE user_id = ? AND used_at IS NULL',
			array((int) $userId)
		);
		$row = $result->current();
		return $row ? (int) $row->row_count : 0;
	}

	/**
	 * Atomically mark a single backup code as used.
	 *
	 * @param int $backupCodeId
	 * @param int $userId
	 * @return boolean True if the code was unused and has now been consumed
	 */
	public function consumeBackupCodeAtomic($backupCodeId, $userId) {
		$now = Core::getCurrentDate();
		$affected = $this->update(
			'UPDATE user_two_factor_backup_codes
			SET used_at = ?
			WHERE backup_code_id = ?
				AND user_id = ?
				AND used_at IS NULL',
			array($now, (int) $backupCodeId, (int) $userId)
		);

		return $affected > 0;
	}

	/**
	 * Delete all backup codes for a user.
	 *
	 * @param int $userId
	 * @return void
	 */
	public function deleteBackupCodes($userId) {
		$this->update(
			'DELETE FROM user_two_factor_backup_codes WHERE user_id = ?',
			array((int) $userId)
		);
	}

	/**
	 * Insert a new trusted browser token record.
	 *
	 * @param int $userId
	 * @param string $selector
	 * @param string $validatorHash
	 * @param string $deviceName
	 * @param string $expiresAt Datetime string (Y-m-d H:i:s)
	 * @return int Inserted trusted_device_id
	 */
	public function insertTrustedDevice($userId, $selector, $validatorHash, $deviceName, $expiresAt) {
		$now = Core::getCurrentDate();
		$this->update(
			'INSERT INTO user_two_factor_trusted_devices
				(user_id, selector, validator_hash, device_name, created_at, expires_at, last_used_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)',
			array(
				(int) $userId,
				(string) $selector,
				(string) $validatorHash,
				substr((string) $deviceName, 0, 255),
				$now,
				(string) $expiresAt,
				$now,
			)
		);

		return (int) $this->_getInsertId();
	}

	/**
	 * Fetch a non-expired trusted device record bound to selector and user ID.
	 *
	 * @param string $selector
	 * @param int $userId
	 * @return array|null
	 */
	public function getActiveTrustedDeviceBySelector($selector, $userId) {
		$now = Core::getCurrentDate();
		$result = $this->retrieve(
			'SELECT trusted_device_id, user_id, selector, validator_hash, device_name, created_at, expires_at, last_used_at
			FROM user_two_factor_trusted_devices
			WHERE selector = ?
				AND user_id = ?
				AND expires_at > ?',
			array((string) $selector, (int) $userId, $now)
		);

		$row = $result->current();
		if (!$row) {
			return null;
		}

		return array(
			'trusted_device_id' => (int) $row->trusted_device_id,
			'user_id' => (int) $row->user_id,
			'selector' => (string) $row->selector,
			'validator_hash' => (string) $row->validator_hash,
			'device_name' => (string) $row->device_name,
			'created_at' => $row->created_at,
			'expires_at' => $row->expires_at,
			'last_used_at' => $row->last_used_at,
		);
	}

	/**
	 * Fetch a single trusted device owned by a specific user.
	 *
	 * @param int $trustedDeviceId
	 * @param int $userId
	 * @return array|null
	 */
	public function getTrustedDeviceById($trustedDeviceId, $userId) {
		$result = $this->retrieve(
			'SELECT trusted_device_id, user_id, selector, device_name, created_at, expires_at, last_used_at
			FROM user_two_factor_trusted_devices
			WHERE trusted_device_id = ? AND user_id = ?',
			array((int) $trustedDeviceId, (int) $userId)
		);

		$row = $result->current();
		if (!$row) {
			return null;
		}

		return array(
			'trusted_device_id' => (int) $row->trusted_device_id,
			'user_id' => (int) $row->user_id,
			'selector' => (string) $row->selector,
			'device_name' => (string) $row->device_name,
			'created_at' => $row->created_at,
			'expires_at' => $row->expires_at,
			'last_used_at' => $row->last_used_at,
		);
	}

	/**
	 * Update last_used_at for a trusted device.
	 *
	 * @param int $trustedDeviceId
	 * @return void
	 */
	public function touchTrustedDeviceLastUsed($trustedDeviceId) {
		$now = Core::getCurrentDate();
		$this->update(
			'UPDATE user_two_factor_trusted_devices
			SET last_used_at = ?
			WHERE trusted_device_id = ?',
			array($now, (int) $trustedDeviceId)
		);
	}

	/**
	 * Retrieve all active (non-expired) trusted devices for a user.
	 * Note: Does not expose validator_hash.
	 *
	 * @param int $userId
	 * @return array
	 */
	public function getActiveTrustedDevicesByUserId($userId) {
		$now = Core::getCurrentDate();
		$result = $this->retrieve(
			'SELECT trusted_device_id, user_id, selector, device_name, created_at, expires_at, last_used_at
			FROM user_two_factor_trusted_devices
			WHERE user_id = ? AND expires_at > ?
			ORDER BY last_used_at DESC, created_at DESC',
			array((int) $userId, $now)
		);

		$devices = array();
		foreach ($result as $row) {
			$devices[] = array(
				'trusted_device_id' => (int) $row->trusted_device_id,
				'user_id' => (int) $row->user_id,
				'selector' => (string) $row->selector,
				'device_name' => (string) $row->device_name,
				'created_at' => $row->created_at,
				'expires_at' => $row->expires_at,
				'last_used_at' => $row->last_used_at,
			);
		}
		return $devices;
	}

	/**
	 * Count active trusted devices for a user.
	 *
	 * @param int $userId
	 * @return int
	 */
	public function countActiveTrustedDevices($userId) {
		$now = Core::getCurrentDate();
		$result = $this->retrieve(
			'SELECT COUNT(*) AS row_count
			FROM user_two_factor_trusted_devices
			WHERE user_id = ? AND expires_at > ?',
			array((int) $userId, $now)
		);
		$row = $result->current();
		return $row ? (int) $row->row_count : 0;
	}

	/**
	 * Revoke a specific trusted device owned by a user.
	 *
	 * @param int $trustedDeviceId
	 * @param int $userId
	 * @return boolean True if a device was removed
	 */
	public function deleteTrustedDevice($trustedDeviceId, $userId) {
		$affected = $this->update(
			'DELETE FROM user_two_factor_trusted_devices
			WHERE trusted_device_id = ? AND user_id = ?',
			array((int) $trustedDeviceId, (int) $userId)
		);
		return $affected > 0;
	}

	/**
	 * Revoke a trusted device by selector and user ID.
	 *
	 * @param string $selector
	 * @param int $userId
	 * @return boolean
	 */
	public function deleteTrustedDeviceBySelector($selector, $userId) {
		$affected = $this->update(
			'DELETE FROM user_two_factor_trusted_devices
			WHERE selector = ? AND user_id = ?',
			array((string) $selector, (int) $userId)
		);
		return $affected > 0;
	}

	/**
	 * Revoke all trusted devices belonging to a user.
	 *
	 * @param int $userId
	 * @return int Number of revoked devices
	 */
	public function deleteAllTrustedDevices($userId) {
		return (int) $this->update(
			'DELETE FROM user_two_factor_trusted_devices WHERE user_id = ?',
			array((int) $userId)
		);
	}

	/**
	 * Remove all expired trusted browser rows.
	 *
	 * @return int
	 */
	public function purgeExpiredTrustedDevices() {
		$now = Core::getCurrentDate();
		return (int) $this->update(
			'DELETE FROM user_two_factor_trusted_devices WHERE expires_at <= ?',
			array($now)
		);
	}

	/**
	 * Log an authentication / verification attempt for rate limiting and auditing.
	 *
	 * @param int|null $userId
	 * @param string $attemptType
	 * @param boolean $success
	 * @param string $ipAddress
	 * @return void
	 */
	public function recordAttempt($userId, $attemptType, $success, $ipAddress) {
		$now = Core::getCurrentDate();
		$this->update(
			'INSERT INTO user_two_factor_attempts (user_id, attempt_type, success, ip_address, created_at)
			VALUES (?, ?, ?, ?, ?)',
			array(
				$userId !== null ? (int) $userId : null,
				substr((string) $attemptType, 0, 32),
				$success ? 1 : 0,
				substr((string) $ipAddress, 0, 45),
				$now,
			)
		);
	}

	/**
	 * Count recent failed 2FA attempts for a user within the sliding window.
	 *
	 * @param int $userId
	 * @param int $windowMinutes
	 * @return int
	 */
	public function countRecentFailedAttemptsByUser($userId, $windowMinutes) {
		$cutoff = Core::getCurrentDate(time() - ((int) $windowMinutes * 60));
		$result = $this->retrieve(
			'SELECT COUNT(*) AS row_count
			FROM user_two_factor_attempts
			WHERE user_id = ? AND success = 0 AND created_at >= ?',
			array((int) $userId, $cutoff)
		);
		$row = $result->current();
		return $row ? (int) $row->row_count : 0;
	}

	/**
	 * Count recent failed 2FA attempts from an IP address within the sliding window.
	 *
	 * @param string $ipAddress
	 * @param int $windowMinutes
	 * @return int
	 */
	public function countRecentFailedAttemptsByIp($ipAddress, $windowMinutes) {
		$cutoff = Core::getCurrentDate(time() - ((int) $windowMinutes * 60));
		$result = $this->retrieve(
			'SELECT COUNT(*) AS row_count
			FROM user_two_factor_attempts
			WHERE ip_address = ? AND success = 0 AND created_at >= ?',
			array(substr((string) $ipAddress, 0, 45), $cutoff)
		);
		$row = $result->current();
		return $row ? (int) $row->row_count : 0;
	}

	/**
	 * Purge attempt log records older than the specified retention window.
	 *
	 * @param int $retentionDays
	 * @return int
	 */
	public function purgeOldAttempts($retentionDays = 30) {
		$cutoff = Core::getCurrentDate(time() - ((int) $retentionDays * 86400));
		return (int) $this->update(
			'DELETE FROM user_two_factor_attempts WHERE created_at < ?',
			array($cutoff)
		);
	}

	/**
	 * Retrieve a global plugin setting from two_factor_settings.
	 *
	 * @param string $name
	 * @param mixed $default
	 * @return mixed
	 */
	public function getSetting($name, $default = null) {
		$result = $this->retrieve(
			'SELECT setting_value FROM two_factor_settings WHERE setting_name = ?',
			array((string) $name)
		);
		$row = $result->current();
		if (!$row) {
			return $default;
		}
		return $row->setting_value;
	}

	/**
	 * Retrieve all global plugin settings as an associative array.
	 *
	 * @return array
	 */
	public function getAllSettings() {
		$result = $this->retrieve('SELECT setting_name, setting_value FROM two_factor_settings');
		$settings = array();
		foreach ($result as $row) {
			$settings[(string) $row->setting_name] = $row->setting_value;
		}
		return $settings;
	}

	/**
	 * Save a global plugin setting into two_factor_settings.
	 *
	 * @param string $name
	 * @param string|null $value
	 * @return void
	 */
	public function setSetting($name, $value) {
		$existing = $this->retrieve(
			'SELECT setting_name FROM two_factor_settings WHERE setting_name = ?',
			array((string) $name)
		)->current();

		if ($existing) {
			$this->update(
				'UPDATE two_factor_settings SET setting_value = ? WHERE setting_name = ?',
				array($value !== null ? (string) $value : null, (string) $name)
			);
		} else {
			$this->update(
				'INSERT INTO two_factor_settings (setting_name, setting_value) VALUES (?, ?)',
				array((string) $name, $value !== null ? (string) $value : null)
			);
		}
	}

	/**
	 * Insert default settings if they do not already exist.
	 *
	 * @param array $defaults Key => value pairs
	 * @return void
	 */
	public function initializeDefaultSettings(array $defaults) {
		$existing = $this->getAllSettings();
		foreach ($defaults as $name => $value) {
			if (!array_key_exists($name, $existing)) {
				$this->setSetting($name, $value);
			}
		}
	}

	/**
	 * Store a new hashed 6-digit email OTP code, invalidating any prior unused codes for the user.
	 *
	 * @param int $userId
	 * @param string $codeHash 64-character hex HMAC-SHA256 digest
	 * @param string $expiresAt Datetime string
	 * @return int Inserted email_code_id
	 */
	public function insertEmailCode($userId, $codeHash, $expiresAt) {
		$uid = (int) $userId;
		$now = Core::getCurrentDate();

		return (int) Capsule::connection()->transaction(function () use ($uid, $codeHash, $expiresAt, $now) {
			Capsule::table('user_two_factor_email_codes')
				->where('user_id', $uid)
				->whereNull('used_at')
				->update(array('used_at' => $now));

			return Capsule::table('user_two_factor_email_codes')->insertGetId(
				array(
					'user_id' => $uid,
					'code_hash' => (string) $codeHash,
					'expires_at' => $expiresAt,
					'used_at' => null,
					'created_at' => $now,
				),
				'email_code_id'
			);
		});
	}

	/**
	 * Retrieve the latest active (unused and non-expired) email OTP record for a user.
	 *
	 * @param int $userId
	 * @return array|null
	 */
	public function getLatestActiveEmailCode($userId) {
		$now = Core::getCurrentDate();
		$result = $this->retrieve(
			'SELECT email_code_id, user_id, code_hash, expires_at, created_at
			FROM user_two_factor_email_codes
			WHERE user_id = ? AND used_at IS NULL AND expires_at > ?
			ORDER BY email_code_id DESC
			LIMIT 1',
			array((int) $userId, $now)
		);

		$row = $result->current();
		if (!$row) {
			return null;
		}

		return array(
			'email_code_id' => (int) $row->email_code_id,
			'user_id' => (int) $row->user_id,
			'code_hash' => (string) $row->code_hash,
			'expires_at' => $row->expires_at,
			'created_at' => $row->created_at,
		);
	}

	/**
	 * Atomically mark an email OTP code as consumed so concurrent requests cannot reuse it.
	 *
	 * @param int $emailCodeId
	 * @param int $userId
	 * @return boolean True if the code was unused and successfully consumed
	 */
	public function consumeEmailCodeAtomic($emailCodeId, $userId) {
		$now = Core::getCurrentDate();
		$affected = $this->update(
			'UPDATE user_two_factor_email_codes
			SET used_at = ?
			WHERE email_code_id = ? AND user_id = ? AND used_at IS NULL AND expires_at > ?',
			array($now, (int) $emailCodeId, (int) $userId, $now)
		);
		return $affected > 0;
	}

	/**
	 * Return the created_at timestamp of the most recently dispatched email OTP code for a user.
	 *
	 * @param int $userId
	 * @return string|null
	 */
	public function getLastEmailCodeCreatedAt($userId) {
		$result = $this->retrieve(
			'SELECT created_at
			FROM user_two_factor_email_codes
			WHERE user_id = ?
			ORDER BY email_code_id DESC
			LIMIT 1',
			array((int) $userId)
		);
		$row = $result->current();
		return $row ? (string) $row->created_at : null;
	}

	/**
	 * Count email OTP codes sent to a user within the specified sliding window.
	 *
	 * @param int $userId
	 * @param int $windowMinutes
	 * @return int
	 */
	public function countRecentEmailCodesSent($userId, $windowMinutes = 60) {
		$cutoff = Core::getCurrentDate(time() - ((int) $windowMinutes * 60));
		$result = $this->retrieve(
			'SELECT COUNT(*) AS row_count
			FROM user_two_factor_email_codes
			WHERE user_id = ? AND created_at >= ?',
			array((int) $userId, $cutoff)
		);
		$row = $result->current();
		return $row ? (int) $row->row_count : 0;
	}

	/**
	 * Purge expired email OTP records older than 24 hours.
	 *
	 * @return int
	 */
	public function purgeExpiredEmailCodes() {
		$cutoff = Core::getCurrentDate(time() - 86400);
		return (int) $this->update(
			'DELETE FROM user_two_factor_email_codes WHERE expires_at < ?',
			array($cutoff)
		);
	}

	/**
	 * Reset a user's 2FA enrollment, backup codes, and trusted devices atomically.
	 * Preserves attempt logs for security auditing.
	 *
	 * @param int $userId
	 * @return void
	 */
	public function resetUserTwoFactor($userId) {
		$uid = (int) $userId;
		Capsule::connection()->transaction(function () use ($uid) {
			Capsule::table('user_two_factor_email_codes')->where('user_id', $uid)->delete();
			Capsule::table('user_two_factor_trusted_devices')->where('user_id', $uid)->delete();
			Capsule::table('user_two_factor_backup_codes')->where('user_id', $uid)->delete();
			Capsule::table('user_two_factor_auth')->where('user_id', $uid)->delete();
		});
	}

	/**
	 * Delete all plugin data belonging to a user (for user merges/cleanup).
	 *
	 * @param int $userId
	 * @return void
	 */
	public function deleteAllUserData($userId) {
		$uid = (int) $userId;
		Capsule::connection()->transaction(function () use ($uid) {
			Capsule::table('user_two_factor_email_codes')->where('user_id', $uid)->delete();
			Capsule::table('user_two_factor_attempts')->where('user_id', $uid)->delete();
			Capsule::table('user_two_factor_trusted_devices')->where('user_id', $uid)->delete();
			Capsule::table('user_two_factor_backup_codes')->where('user_id', $uid)->delete();
			Capsule::table('user_two_factor_auth')->where('user_id', $uid)->delete();
		});
	}

	/**
	 * Count total active OJS users who have enabled 2FA.
	 *
	 * @return int
	 */
	public function countEnabledUsers() {
		$result = $this->retrieve(
			'SELECT COUNT(DISTINCT u.user_id) AS row_count
			FROM users u
			INNER JOIN user_two_factor_auth tfa ON tfa.user_id = u.user_id
			WHERE tfa.is_enabled = 1'
		);
		$row = $result->current();
		return $row ? (int) $row->row_count : 0;
	}

	/**
	 * Count active users required to use 2FA (by role in any context) who have not yet enrolled.
	 *
	 * @param array $requiredRoleIds Array of integer ROLE_ID_* constants
	 * @return int
	 */
	public function countRequiredButUnenrolledUsers(array $requiredRoleIds) {
		$roleIds = array_values(array_unique(array_filter(array_map('intval', $requiredRoleIds))));
		if (empty($roleIds)) {
			return 0;
		}

		$placeholders = implode(',', array_fill(0, count($roleIds), '?'));
		$result = $this->retrieve(
			'SELECT COUNT(DISTINCT u.user_id) AS row_count
			FROM users u
			INNER JOIN user_user_groups uug ON uug.user_id = u.user_id
			INNER JOIN user_groups ug ON ug.user_group_id = uug.user_group_id
			LEFT JOIN user_two_factor_auth tfa ON tfa.user_id = u.user_id
			WHERE u.disabled = 0
				AND ug.role_id IN (' . $placeholders . ')
				AND (tfa.user_id IS NULL OR tfa.is_enabled = 0)',
			$roleIds
		);
		$row = $result->current();
		return $row ? (int) $row->row_count : 0;
	}

	/**
	 * Search users by username, email, or name along with their 2FA status for admin management.
	 * Never returns encrypted secrets or backup code hashes.
	 *
	 * @param string $search Optional search term
	 * @param string $statusFilter One of 'all', 'enabled', 'disabled', 'required_unenrolled'
	 * @param array $requiredRoleIds Configured required ROLE_ID_* integers
	 * @param int $limit Maximum rows to return
	 * @param int $offset Row offset for pagination
	 * @return array ['items' => array, 'total' => int]
	 */
	public function searchUsersWithStatus(
		$search = '',
		$statusFilter = 'all',
		array $requiredRoleIds = array(),
		$limit = 25,
		$offset = 0
	) {
		$roleIds = array_values(array_unique(array_filter(array_map('intval', $requiredRoleIds))));
		$search = trim((string) $search);
		$limit = max(1, min(100, (int) $limit));
		$offset = max(0, (int) $offset);

		$whereClauses = array('1 = 1');
		$params = array();

		if ($search !== '') {
			$like = '%' . strtolower($search) . '%';
			$whereClauses[] = '(
				LOWER(u.username) LIKE ?
				OR LOWER(u.email) LIKE ?
				OR EXISTS (
					SELECT 1 FROM user_settings us
					WHERE us.user_id = u.user_id
						AND us.setting_name IN (?, ?)
						AND LOWER(us.setting_value) LIKE ?
				)
			)';
			$params[] = $like;
			$params[] = $like;
			$params[] = IDENTITY_SETTING_GIVENNAME;
			$params[] = IDENTITY_SETTING_FAMILYNAME;
			$params[] = $like;
		}

		if ($statusFilter === 'enabled') {
			$whereClauses[] = 'tfa.is_enabled = 1';
		} elseif ($statusFilter === 'disabled') {
			$whereClauses[] = '(tfa.user_id IS NULL OR tfa.is_enabled = 0)';
		} elseif ($statusFilter === 'required_unenrolled') {
			if (empty($roleIds)) {
				return array('items' => array(), 'total' => 0);
			}
			$placeholders = implode(',', array_fill(0, count($roleIds), '?'));
			$whereClauses[] = 'u.disabled = 0';
			$whereClauses[] = '(tfa.user_id IS NULL OR tfa.is_enabled = 0)';
			$whereClauses[] = 'EXISTS (
				SELECT 1
				FROM user_user_groups uug
				INNER JOIN user_groups ug ON ug.user_group_id = uug.user_group_id
				WHERE uug.user_id = u.user_id AND ug.role_id IN (' . $placeholders . ')
			)';
			foreach ($roleIds as $rid) {
				$params[] = $rid;
			}
		}

		$whereSql = implode(' AND ', $whereClauses);

		$countResult = $this->retrieve(
			'SELECT COUNT(DISTINCT u.user_id) AS row_count
			FROM users u
			LEFT JOIN user_two_factor_auth tfa ON tfa.user_id = u.user_id
			WHERE ' . $whereSql,
			$params
		);
		$countRow = $countResult->current();
		$total = $countRow ? (int) $countRow->row_count : 0;

		if ($total === 0) {
			return array('items' => array(), 'total' => 0);
		}

		$listResult = $this->retrieve(
			'SELECT u.user_id, u.username, u.email, u.disabled,
				tfa.is_enabled, tfa.enabled_at
			FROM users u
			LEFT JOIN user_two_factor_auth tfa ON tfa.user_id = u.user_id
			WHERE ' . $whereSql . '
			ORDER BY u.username ASC
			LIMIT ' . $limit . ' OFFSET ' . $offset,
			$params
		);

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$roleDao = DAORegistry::getDAO('RoleDAO'); /** @var RoleDAO $roleDao */
		$items = array();

		foreach ($listResult as $row) {
			$uid = (int) $row->user_id;
			$user = $userDao->getById($uid);
			$fullName = $user ? $user->getFullName() : (string) $row->username;

			$userRoles = $roleDao->getByUserId($uid);
			$userRoleIds = array();
			foreach ($userRoles as $role) {
				$userRoleIds[] = (int) $role->getRoleId();
			}

			$isRequired = !empty($roleIds) && count(array_intersect($userRoleIds, $roleIds)) > 0;
			$isEnabled = ((int) $row->is_enabled === 1);

			$items[] = array(
				'user_id' => $uid,
				'username' => (string) $row->username,
				'full_name' => $fullName,
				'email' => (string) $row->email,
				'disabled' => (bool) ((int) $row->disabled === 1),
				'is_enabled' => $isEnabled,
				'enabled_at' => $row->enabled_at,
				'is_required' => $isRequired,
				'role_ids' => $userRoleIds,
				'remaining_backup_codes' => $isEnabled ? $this->countUnusedBackupCodes($uid) : 0,
				'trusted_devices_count' => $this->countActiveTrustedDevices($uid),
			);
		}

		return array(
			'items' => $items,
			'total' => $total,
		);
	}

	/**
	 * Check whether an email template default entry exists for the given key.
	 *
	 * @param string $emailKey
	 * @return boolean
	 */
	public function emailTemplateDefaultExists($emailKey) {
		$result = $this->retrieve(
			'SELECT COUNT(*) AS row_count FROM email_templates_default WHERE email_key = ?',
			array((string) $emailKey)
		);
		$row = $result->current();
		return $row && ((int) $row->row_count > 0);
	}
}
