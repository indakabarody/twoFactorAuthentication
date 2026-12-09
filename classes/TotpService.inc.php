<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/TotpService.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TotpService
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief RFC 6238 TOTP (Time-Based One-Time Password) and RFC 4648 Base32 implementation.
 *
 * Specifications:
 *  - 6-digit OTP
 *  - 30-second time step
 *  - HMAC-SHA1 default algorithm (RFC 6238 / Google Authenticator / Authy / 1Password / Microsoft Authenticator)
 *  - Constant-time OTP verification with configurable clock-skew window
 */

class TotpService {

	/** @var string RFC 4648 Base32 alphabet */
	const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/** @var int Default OTP digits */
	const DEFAULT_DIGITS = 6;

	/** @var int Default TOTP time step in seconds */
	const DEFAULT_PERIOD = 30;

	/** @var string Default HMAC algorithm */
	const DEFAULT_ALGORITHM = 'sha1';

	/** @var int Default clock-skew window (±1 time step = ±30 seconds) */
	const DEFAULT_WINDOW = 1;

	/** @var int Default raw secret entropy in bytes (160 bits = 32 Base32 chars) */
	const DEFAULT_SECRET_BYTES = 20;

	/**
	 * Generate a cryptographically secure random Base32-encoded TOTP secret.
	 *
	 * @param int $byteLength Raw entropy length in bytes (minimum 16, default 20 = 160 bits)
	 * @return string Base32 secret (uppercase, no padding)
	 */
	public function generateSecret($byteLength = self::DEFAULT_SECRET_BYTES) {
		$byteLength = max(16, (int) $byteLength);
		$rawBytes = random_bytes($byteLength);
		return $this->base32Encode($rawBytes);
	}

	/**
	 * Format a Base32 secret into 4-character groups for manual entry display.
	 *
	 * @param string $secret
	 * @return string
	 */
	public function formatSecretForDisplay($secret) {
		$clean = $this->normalizeSecret($secret);
		return trim(chunk_split($clean, 4, ' '));
	}

	/**
	 * Build a standard otpauth://totp URI compatible with major authenticator apps.
	 *
	 * @param string $secret Base32 secret
	 * @param string $accountName Typically username or email
	 * @param string $issuer Site or journal name
	 * @param int $digits
	 * @param int $period
	 * @param string $algorithm
	 * @return string
	 */
	public function buildOtpAuthUri(
		$secret,
		$accountName,
		$issuer,
		$digits = self::DEFAULT_DIGITS,
		$period = self::DEFAULT_PERIOD,
		$algorithm = self::DEFAULT_ALGORITHM
	) {
		$cleanSecret = $this->normalizeSecret($secret);
		$cleanIssuer = trim(preg_replace('/[:\r\n]+/', ' ', (string) $issuer));
		if ($cleanIssuer === '') {
			$cleanIssuer = 'OJS';
		}
		$cleanAccount = trim(preg_replace('/[\r\n]+/', '', (string) $accountName));

		$label = rawurlencode($cleanIssuer) . ':' . rawurlencode($cleanAccount);
		$query = http_build_query(array(
			'secret' => $cleanSecret,
			'issuer' => $cleanIssuer,
			'algorithm' => strtoupper((string) $algorithm),
			'digits' => (int) $digits,
			'period' => (int) $period,
		), '', '&', PHP_QUERY_RFC3986);

		return 'otpauth://totp/' . $label . '?' . $query;
	}

	/**
	 * Calculate the TOTP time step counter for a given Unix timestamp.
	 *
	 * @param int|null $timestamp Unix timestamp (defaults to current time)
	 * @param int $period Time step in seconds
	 * @return int
	 */
	public function getTimeStep($timestamp = null, $period = self::DEFAULT_PERIOD) {
		$ts = $timestamp !== null ? (int) $timestamp : time();
		return (int) floor($ts / max(1, (int) $period));
	}

	/**
	 * Generate a TOTP code for a specific time step (RFC 6238 / RFC 4226).
	 *
	 * @param string $base32Secret
	 * @param int|null $timeStep Explicit counter step (defaults to current step)
	 * @param int $digits
	 * @param string $algorithm
	 * @return string Zero-padded numeric OTP
	 * @throws InvalidArgumentException On invalid Base32 secret
	 */
	public function generateCodeForTimeStep(
		$base32Secret,
		$timeStep = null,
		$digits = self::DEFAULT_DIGITS,
		$algorithm = self::DEFAULT_ALGORITHM
	) {
		$key = $this->base32Decode($base32Secret);
		if ($key === '') {
			throw new InvalidArgumentException('Invalid Base32 TOTP secret.');
		}

		$counter = $timeStep !== null ? (int) $timeStep : $this->getTimeStep();
		return $this->generateHotpFromRawKey($key, $counter, $digits, $algorithm);
	}

	/**
	 * Generate an HOTP code directly from raw binary secret key bytes (RFC 4226).
	 * Exposed for RFC 6238 test vector verification as well as internal use.
	 *
	 * @param string $rawKey Binary secret key
	 * @param int $counter 64-bit unsigned integer counter
	 * @param int $digits
	 * @param string $algorithm
	 * @return string Zero-padded numeric OTP
	 */
	public function generateHotpFromRawKey(
		$rawKey,
		$counter,
		$digits = self::DEFAULT_DIGITS,
		$algorithm = self::DEFAULT_ALGORITHM
	) {
		// Pack 64-bit big-endian counter (compatible with both 32-bit and 64-bit PHP)
		$high = ($counter >> 32) & 0xFFFFFFFF;
		$low = $counter & 0xFFFFFFFF;
		$counterBytes = pack('N2', $high, $low);

		$hmac = hash_hmac(strtolower((string) $algorithm), $counterBytes, $rawKey, true);
		$offset = ord($hmac[strlen($hmac) - 1]) & 0x0F;

		$binaryCode = (
			((ord($hmac[$offset]) & 0x7F) << 24)
			| ((ord($hmac[$offset + 1]) & 0xFF) << 16)
			| ((ord($hmac[$offset + 2]) & 0xFF) << 8)
			| (ord($hmac[$offset + 3]) & 0xFF)
		);

		$modulo = (int) pow(10, (int) $digits);
		$otp = $binaryCode % $modulo;

		return str_pad((string) $otp, (int) $digits, '0', STR_PAD_LEFT);
	}

	/**
	 * Verify a user-supplied TOTP code against the secret with clock-skew tolerance
	 * and optional replay protection (strictly greater than $lastUsedTimeStep).
	 *
	 * @param string $base32Secret
	 * @param string $userCode
	 * @param int|null $lastUsedTimeStep Previously accepted time step (for replay protection)
	 * @param int $window Allowed step skew on each side (default 1 = ±30s)
	 * @param int|null $timestamp Optional Unix timestamp (defaults to time())
	 * @param int $digits
	 * @param int $period
	 * @param string $algorithm
	 * @return int|false Matched time step integer on success, or false on failure/replay
	 */
	public function verifyCode(
		$base32Secret,
		$userCode,
		$lastUsedTimeStep = null,
		$window = self::DEFAULT_WINDOW,
		$timestamp = null,
		$digits = self::DEFAULT_DIGITS,
		$period = self::DEFAULT_PERIOD,
		$algorithm = self::DEFAULT_ALGORITHM
	) {
		$normalizedCode = preg_replace('/[\s\-]+/', '', (string) $userCode);
		if (!preg_match('/^\d{' . (int) $digits . '}$/', $normalizedCode)) {
			return false;
		}

		$key = $this->base32Decode($base32Secret);
		if ($key === '') {
			return false;
		}

		$currentStep = $this->getTimeStep($timestamp, $period);
		$window = max(0, (int) $window);
		$matchedStep = false;

		// Evaluate every step in window to minimize timing side channels.
		for ($offset = -$window; $offset <= $window; $offset++) {
			$candidateStep = $currentStep + $offset;
			if ($candidateStep < 0) {
				continue;
			}

			$expected = $this->generateHotpFromRawKey($key, $candidateStep, $digits, $algorithm);
			if (hash_equals($expected, $normalizedCode)) {
				$matchedStep = $candidateStep;
			}
		}

		if ($matchedStep === false) {
			return false;
		}

		// Replay protection: reject any step <= last_used_time_step
		if ($lastUsedTimeStep !== null && $matchedStep <= (int) $lastUsedTimeStep) {
			return false;
		}

		return $matchedStep;
	}

	/**
	 * Normalize a Base32 string by uppercasing and stripping spaces/hyphens/padding.
	 *
	 * @param string $secret
	 * @return string
	 */
	public function normalizeSecret($secret) {
		return strtoupper(preg_replace('/[\s\-=]+/', '', (string) $secret));
	}

	/**
	 * Encode raw binary bytes into RFC 4648 Base32 (without '=' padding).
	 *
	 * @param string $binaryData
	 * @return string
	 */
	public function base32Encode($binaryData) {
		$binaryData = (string) $binaryData;
		if ($binaryData === '') {
			return '';
		}

		$alphabet = self::BASE32_ALPHABET;
		$output = '';
		$buffer = 0;
		$bitsLeft = 0;
		$len = strlen($binaryData);

		for ($i = 0; $i < $len; $i++) {
			$buffer = ($buffer << 8) | ord($binaryData[$i]);
			$bitsLeft += 8;
			while ($bitsLeft >= 5) {
				$bitsLeft -= 5;
				$output .= $alphabet[($buffer >> $bitsLeft) & 0x1F];
			}
		}

		if ($bitsLeft > 0) {
			$output .= $alphabet[($buffer << (5 - $bitsLeft)) & 0x1F];
		}

		return $output;
	}

	/**
	 * Decode an RFC 4648 Base32 string into raw binary bytes.
	 *
	 * @param string $base32
	 * @return string Empty string on invalid input
	 */
	public function base32Decode($base32) {
		$clean = $this->normalizeSecret($base32);
		if ($clean === '') {
			return '';
		}

		$alphabet = self::BASE32_ALPHABET;
		$output = '';
		$buffer = 0;
		$bitsLeft = 0;
		$len = strlen($clean);

		for ($i = 0; $i < $len; $i++) {
			$val = strpos($alphabet, $clean[$i]);
			if ($val === false) {
				return '';
			}
			$buffer = ($buffer << 5) | $val;
			$bitsLeft += 5;
			if ($bitsLeft >= 8) {
				$bitsLeft -= 8;
				$output .= chr(($buffer >> $bitsLeft) & 0xFF);
			}
		}

		return $output;
	}
}
