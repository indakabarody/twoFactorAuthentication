<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/EncryptionService.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class EncryptionService
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Server-managed authenticated encryption for TOTP secrets (AES-256-GCM with HKDF & AAD).
 *
 * Encryption keys are never stored in the database. Keys are resolved strictly from
 * server configuration in priority order:
 *   1. Environment variable OJS_TWO_FACTOR_SECRET
 *   2. config.inc.php [security] two_factor_secret
 *   3. config.inc.php [security] salt (only when changed from default placeholder)
 */

class EncryptionService {

	/** @var string Default placeholder salt shipped in config.TEMPLATE.inc.php */
	const DEFAULT_OJS_SALT = 'YouMustSetASecretKeyHere!!';

	/** @var int Minimum acceptable secret material length */
	const MIN_KEY_LENGTH = 16;

	/** @var string Payload prefix for AES-256-GCM */
	const VERSION_GCM = 'v1:';

	/** @var string Payload prefix for AES-256-CBC + HMAC-SHA256 fallback */
	const VERSION_CBC_HMAC = 'v2:';

	/** @var string HKDF info context for TOTP secret encryption */
	const HKDF_INFO_TOTP_ENC = 'ojs-twoFactorAuthentication-totp-enc-v1';

	/** @var string HKDF info context for CBC HMAC authentication */
	const HKDF_INFO_TOTP_MAC = 'ojs-twoFactorAuthentication-totp-mac-v1';

	/** @var string HKDF info context for trusted browser validator hashing */
	const HKDF_INFO_TRUSTED_DEVICE = 'ojs-twoFactorAuthentication-trusted-device-v1';

	/** @var string HKDF info context for email OTP code hashing */
	const HKDF_INFO_EMAIL_OTP = 'ojs-twoFactorAuthentication-email-otp-v1';

	/** @var string Subdirectory inside OJS files_dir for server-managed key storage */
	const KEY_SUBDIR = 'twoFactorAuthentication';

	/** @var string Filename storing the server-managed encryption key (outside DB) */
	const KEY_FILENAME = '.encryption.key';

	/**
	 * Resolve the server-side key file path inside OJS's non-web-accessible files_dir.
	 *
	 * @return string|null
	 */
	public function getKeyFilePath() {
		$filesDir = Config::getVar('files', 'files_dir');
		if (!is_string($filesDir) || trim($filesDir) === '') {
			return null;
		}
		return rtrim(trim($filesDir), '/\\') . DIRECTORY_SEPARATOR . self::KEY_SUBDIR . DIRECTORY_SEPARATOR . self::KEY_FILENAME;
	}

	/**
	 * Generate (or save) a cryptographically random encryption key into the server-side
	 * key file inside OJS files_dir (outside the database, permissions 0600).
	 *
	 * @param string|null $customKey Optional custom key (>= 16 chars); auto-generates 256-bit hex if null
	 * @return array ['success' => bool, 'error' => string|null]
	 */
	public function saveKeyToServerFile($customKey = null) {
		$keyFile = $this->getKeyFilePath();
		if ($keyFile === null) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.keyFileWriteFailed',
			);
		}

		$keyDir = dirname($keyFile);
		if (!is_dir($keyDir)) {
			if (!@mkdir($keyDir, 0700, true)) {
				return array(
					'success' => false,
					'error' => 'plugins.generic.twoFactorAuthentication.error.keyFileWriteFailed',
				);
			}
		}

		// Defense-in-depth: block direct web access if files_dir is ever misconfigured
		$htaccess = $keyDir . DIRECTORY_SEPARATOR . '.htaccess';
		if (!file_exists($htaccess)) {
			@file_put_contents($htaccess, "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n");
		}

		$secret = ($customKey !== null && trim((string) $customKey) !== '')
			? trim((string) $customKey)
			: bin2hex(random_bytes(32));

		if (strlen($secret) < self::MIN_KEY_LENGTH) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.encryptionKeyTooShort',
			);
		}

		$written = @file_put_contents($keyFile, $secret . "\n", LOCK_EX);
		if ($written === false) {
			return array(
				'success' => false,
				'error' => 'plugins.generic.twoFactorAuthentication.error.keyFileWriteFailed',
			);
		}

		@chmod($keyFile, 0600);

		return array(
			'success' => true,
			'error' => null,
		);
	}

	/**
	 * Determine the source of the configured encryption key without exposing key material.
	 *
	 * @return array ['configured' => bool, 'source' => string, 'isFallback' => bool]
	 */
	public function getKeyStatus() {
		$envSecret = getenv('OJS_TWO_FACTOR_SECRET');
		if (is_string($envSecret) && strlen(trim($envSecret)) >= self::MIN_KEY_LENGTH) {
			return array(
				'configured' => true,
				'source' => 'env',
				'isFallback' => false,
			);
		}

		$configSecret = Config::getVar('security', 'two_factor_secret');
		if (is_string($configSecret) && strlen(trim($configSecret)) >= self::MIN_KEY_LENGTH) {
			return array(
				'configured' => true,
				'source' => 'config',
				'isFallback' => false,
			);
		}

		$fileSecret = $this->_readKeyFromServerFile();
		if ($fileSecret !== null) {
			return array(
				'configured' => true,
				'source' => 'key_file',
				'isFallback' => false,
			);
		}

		$salt = Config::getVar('security', 'salt');
		if (
			is_string($salt)
			&& strlen(trim($salt)) >= self::MIN_KEY_LENGTH
			&& trim($salt) !== self::DEFAULT_OJS_SALT
		) {
			return array(
				'configured' => true,
				'source' => 'salt_fallback',
				'isFallback' => true,
			);
		}

		return array(
			'configured' => false,
			'source' => 'none',
			'isFallback' => false,
		);
	}

	/**
	 * Check whether a valid server encryption key is available.
	 *
	 * @return boolean
	 */
	public function isConfigured() {
		$status = $this->getKeyStatus();
		return (bool) $status['configured'];
	}

	/**
	 * Encrypt a plaintext TOTP secret bound to a specific user ID via AAD.
	 *
	 * @param string $plaintextSecret
	 * @param int $userId
	 * @return string Versioned encrypted payload
	 * @throws RuntimeException When encryption key or OpenSSL is unavailable
	 */
	public function encryptSecret($plaintextSecret, $userId) {
		if (!function_exists('openssl_encrypt')) {
			throw new RuntimeException('OpenSSL extension is required for Two-Factor Authentication.');
		}

		$masterKey = $this->_resolveMasterKey();
		$encKey = $this->_deriveKey($masterKey, self::HKDF_INFO_TOTP_ENC, 32);
		$aad = $this->_buildAad($userId);

		$ciphers = array_map('strtolower', openssl_get_cipher_methods());
		if (in_array('aes-256-gcm', $ciphers, true)) {
			$iv = random_bytes(12);
			$tag = '';
			$ciphertext = openssl_encrypt(
				(string) $plaintextSecret,
				'aes-256-gcm',
				$encKey,
				OPENSSL_RAW_DATA,
				$iv,
				$tag,
				$aad,
				16
			);

			if ($ciphertext === false || strlen($tag) !== 16) {
				throw new RuntimeException('Failed to encrypt TOTP secret using AES-256-GCM.');
			}

			return self::VERSION_GCM . base64_encode($iv . $tag . $ciphertext);
		}

		// Encrypt-then-MAC fallback (AES-256-CBC + HMAC-SHA256)
		$macKey = $this->_deriveKey($masterKey, self::HKDF_INFO_TOTP_MAC, 32);
		$iv = random_bytes(16);
		$ciphertext = openssl_encrypt(
			(string) $plaintextSecret,
			'aes-256-cbc',
			$encKey,
			OPENSSL_RAW_DATA,
			$iv
		);

		if ($ciphertext === false) {
			throw new RuntimeException('Failed to encrypt TOTP secret using AES-256-CBC.');
		}

		$mac = hash_hmac('sha256', self::VERSION_CBC_HMAC . $aad . $iv . $ciphertext, $macKey, true);
		return self::VERSION_CBC_HMAC . base64_encode($iv . $mac . $ciphertext);
	}

	/**
	 * Decrypt a stored TOTP secret and verify integrity & user ID binding (AAD).
	 *
	 * @param string $encryptedPayload
	 * @param int $userId
	 * @return string|null Decrypted Base32 secret or null on authentication failure
	 */
	public function decryptSecret($encryptedPayload, $userId) {
		if (!is_string($encryptedPayload) || $encryptedPayload === '' || !function_exists('openssl_decrypt')) {
			return null;
		}

		try {
			$masterKey = $this->_resolveMasterKey();
		} catch (RuntimeException $e) {
			return null;
		}

		$encKey = $this->_deriveKey($masterKey, self::HKDF_INFO_TOTP_ENC, 32);
		$aad = $this->_buildAad($userId);

		if (strpos($encryptedPayload, self::VERSION_GCM) === 0) {
			$raw = base64_decode(substr($encryptedPayload, strlen(self::VERSION_GCM)), true);
			if ($raw === false || strlen($raw) <= 28) {
				return null;
			}

			$iv = substr($raw, 0, 12);
			$tag = substr($raw, 12, 16);
			$ciphertext = substr($raw, 28);

			$plaintext = openssl_decrypt(
				$ciphertext,
				'aes-256-gcm',
				$encKey,
				OPENSSL_RAW_DATA,
				$iv,
				$tag,
				$aad
			);

			return $plaintext !== false ? $plaintext : null;
		}

		if (strpos($encryptedPayload, self::VERSION_CBC_HMAC) === 0) {
			$raw = base64_decode(substr($encryptedPayload, strlen(self::VERSION_CBC_HMAC)), true);
			if ($raw === false || strlen($raw) <= 48) {
				return null;
			}

			$iv = substr($raw, 0, 16);
			$mac = substr($raw, 16, 32);
			$ciphertext = substr($raw, 48);

			$macKey = $this->_deriveKey($masterKey, self::HKDF_INFO_TOTP_MAC, 32);
			$expectedMac = hash_hmac('sha256', self::VERSION_CBC_HMAC . $aad . $iv . $ciphertext, $macKey, true);
			if (!hash_equals($expectedMac, $mac)) {
				return null;
			}

			$plaintext = openssl_decrypt(
				$ciphertext,
				'aes-256-cbc',
				$encKey,
				OPENSSL_RAW_DATA,
				$iv
			);

			return $plaintext !== false ? $plaintext : null;
		}

		return null;
	}

	/**
	 * Compute a keyed HMAC-SHA256 digest for trusted browser validators.
	 * Fails closed (throws RuntimeException) if no server master key is configured.
	 *
	 * @param string $validator
	 * @return string 64-character lowercase hex digest
	 * @throws RuntimeException When server encryption key is not configured
	 */
	public function hashTrustedDeviceValidator($validator) {
		$masterKey = $this->_resolveMasterKey();
		$key = $this->_deriveKey($masterKey, self::HKDF_INFO_TRUSTED_DEVICE, 32);
		return hash_hmac('sha256', (string) $validator, $key);
	}

	/**
	 * Compute a keyed HMAC-SHA256 digest for a 6-digit email OTP code bound to a user ID.
	 * Fails closed (throws RuntimeException) if no server master key is configured.
	 *
	 * @param string $code 6-digit numeric OTP code
	 * @param int $userId
	 * @return string 64-character lowercase hex digest
	 * @throws RuntimeException When server encryption key is not configured
	 */
	public function hashEmailOtpCode($code, $userId) {
		$masterKey = $this->_resolveMasterKey();
		$key = $this->_deriveKey($masterKey, self::HKDF_INFO_EMAIL_OTP, 32);
		return hash_hmac('sha256', (int) $userId . ':' . (string) $code, $key);
	}

	/**
	 * Build Additional Authenticated Data (AAD) binding ciphertext to a specific user ID.
	 *
	 * @param int $userId
	 * @return string
	 */
	protected function _buildAad($userId) {
		return 'ojs-tfa-user:' . (int) $userId;
	}

	/**
	 * Read the encryption key from the server-side key file inside files_dir if present.
	 *
	 * @return string|null
	 */
	protected function _readKeyFromServerFile() {
		$keyFile = $this->getKeyFilePath();
		if ($keyFile === null || !is_file($keyFile) || !is_readable($keyFile)) {
			return null;
		}
		$contents = @file_get_contents($keyFile);
		if (!is_string($contents)) {
			return null;
		}
		$trimmed = trim($contents);
		return strlen($trimmed) >= self::MIN_KEY_LENGTH ? $trimmed : null;
	}

	/**
	 * Resolve raw server-managed master secret material.
	 *
	 * @return string
	 * @throws RuntimeException
	 */
	protected function _resolveMasterKey() {
		$envSecret = getenv('OJS_TWO_FACTOR_SECRET');
		if (is_string($envSecret) && strlen(trim($envSecret)) >= self::MIN_KEY_LENGTH) {
			return trim($envSecret);
		}

		$configSecret = Config::getVar('security', 'two_factor_secret');
		if (is_string($configSecret) && strlen(trim($configSecret)) >= self::MIN_KEY_LENGTH) {
			return trim($configSecret);
		}

		$fileSecret = $this->_readKeyFromServerFile();
		if ($fileSecret !== null) {
			return $fileSecret;
		}

		$salt = Config::getVar('security', 'salt');
		if (
			is_string($salt)
			&& strlen(trim($salt)) >= self::MIN_KEY_LENGTH
			&& trim($salt) !== self::DEFAULT_OJS_SALT
		) {
			return trim($salt);
		}

		throw new RuntimeException(
			'Two-Factor Authentication encryption key is not configured. '
			. 'Generate a key in Plugin Settings or set OJS_TWO_FACTOR_SECRET / [security] two_factor_secret.'
		);
	}

	/**
	 * Derive a purpose-specific symmetric key using HKDF-SHA256 (RFC 5869).
	 *
	 * @param string $ikm Input key material
	 * @param string $info Context string
	 * @param int $length Desired key length in bytes
	 * @return string Raw binary key
	 */
	protected function _deriveKey($ikm, $info, $length = 32) {
		if (function_exists('hash_hkdf')) {
			return hash_hkdf('sha256', $ikm, $length, $info);
		}

		// Pure PHP RFC 5869 HKDF-SHA256 fallback
		$prk = hash_hmac('sha256', $ikm, str_repeat("\x00", 32), true);
		$okm = '';
		$t = '';
		$counter = 1;
		while (strlen($okm) < $length) {
			$t = hash_hmac('sha256', $t . $info . chr($counter), $prk, true);
			$okm .= $t;
			$counter++;
		}
		return substr($okm, 0, $length);
	}
}
