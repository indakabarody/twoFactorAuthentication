<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/EmailNotificationService.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class EmailNotificationService
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Dispatches localized security notification emails using OJS 3.3 native MailTemplate.
 */

import('lib.pkp.classes.mail.MailTemplate');

class EmailNotificationService {

	/** @var TwoFactorAuthenticationPlugin */
	protected $_plugin;

	/**
	 * Constructor.
	 *
	 * @param TwoFactorAuthenticationPlugin $plugin
	 */
	public function __construct(TwoFactorAuthenticationPlugin $plugin) {
		$this->_plugin = $plugin;
	}

	/**
	 * Send a one-time 6-digit email verification code for login or re-authentication.
	 *
	 * @param User $user
	 * @param string $code 6-digit numeric OTP
	 * @param int $ttlMinutes Validity duration in minutes
	 * @param PKPRequest $request
	 * @return boolean
	 */
	public function sendEmailOtpCode($user, $code, $ttlMinutes, $request) {
		return $this->_sendNotification(
			TwoFactorAuthenticationPlugin::EMAIL_KEY_OTP_CODE,
			$user,
			$request,
			array(
				'verificationCode' => htmlspecialchars((string) $code),
				'expiresMinutes' => (int) $ttlMinutes,
			)
		);
	}

	/**
	 * Notify user that a one-time backup code was consumed during login.
	 *
	 * @param User $user
	 * @param int $remainingCodes
	 * @param PKPRequest $request
	 * @return boolean
	 */
	public function sendBackupCodeUsedNotification($user, $remainingCodes, $request) {
		return $this->_sendNotification(
			TwoFactorAuthenticationPlugin::EMAIL_KEY_BACKUP_CODE_USED,
			$user,
			$request,
			array(
				'remainingCodes' => (int) $remainingCodes,
			)
		);
	}

	/**
	 * Notify user that their backup codes were regenerated.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @return boolean
	 */
	public function sendBackupCodesRegeneratedNotification($user, $request) {
		return $this->_sendNotification(
			TwoFactorAuthenticationPlugin::EMAIL_KEY_BACKUP_CODES_REGENERATED,
			$user,
			$request
		);
	}

	/**
	 * Notify user that Two-Factor Authentication has been enabled on their account.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @return boolean
	 */
	public function sendEnabledNotification($user, $request) {
		return $this->_sendNotification(
			TwoFactorAuthenticationPlugin::EMAIL_KEY_ENABLED,
			$user,
			$request
		);
	}

	/**
	 * Notify user that Two-Factor Authentication has been disabled on their account.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @return boolean
	 */
	public function sendDisabledNotification($user, $request) {
		return $this->_sendNotification(
			TwoFactorAuthenticationPlugin::EMAIL_KEY_DISABLED,
			$user,
			$request
		);
	}

	/**
	 * Notify user that a new trusted browser has been registered.
	 *
	 * @param User $user
	 * @param string $deviceName
	 * @param string $expiresAt
	 * @param PKPRequest $request
	 * @return boolean
	 */
	public function sendTrustedBrowserAddedNotification($user, $deviceName, $expiresAt, $request) {
		return $this->_sendNotification(
			TwoFactorAuthenticationPlugin::EMAIL_KEY_TRUSTED_BROWSER_ADDED,
			$user,
			$request,
			array(
				'deviceName' => htmlspecialchars((string) $deviceName),
				'expiresAt' => htmlspecialchars((string) $expiresAt),
			)
		);
	}

	/**
	 * Notify user that one or all trusted browsers have been revoked.
	 *
	 * @param User $user
	 * @param string $deviceDescription
	 * @param PKPRequest $request
	 * @return boolean
	 */
	public function sendTrustedBrowserRevokedNotification($user, $deviceDescription, $request) {
		return $this->_sendNotification(
			TwoFactorAuthenticationPlugin::EMAIL_KEY_TRUSTED_BROWSER_REVOKED,
			$user,
			$request,
			array(
				'deviceName' => htmlspecialchars((string) $deviceDescription),
			)
		);
	}

	/**
	 * Notify user that a site administrator has reset their 2FA configuration.
	 *
	 * @param User $user
	 * @param PKPRequest $request
	 * @return boolean
	 */
	public function sendAdminResetNotification($user, $request) {
		return $this->_sendNotification(
			TwoFactorAuthenticationPlugin::EMAIL_KEY_ADMIN_RESET,
			$user,
			$request
		);
	}

	/**
	 * Build and send an OJS MailTemplate notification with graceful locale fallback.
	 *
	 * @param string $emailKey
	 * @param User $user
	 * @param PKPRequest $request
	 * @param array $extraParams
	 * @return boolean
	 */
	protected function _sendNotification($emailKey, $user, $request, array $extraParams = array()) {
		if (!is_a($user, 'User') || !$user->getEmail()) {
			return false;
		}

		$site = $request->getSite();
		$context = $request->getContext();
		$locale = $this->_resolveUserLocale($user, $site);

		// Instantiate MailTemplate with includeSignature=false so user's personal signature is not appended
		$mail = new MailTemplate($emailKey, $locale, $context, false);
		if (!$mail->isEnabled()) {
			return false;
		}

		// Ensure subject/body are populated even if locale email data wasn't installed in DB yet
		if (!trim((string) $mail->getSubject()) || !trim((string) $mail->getBody())) {
			$this->_applyFallbackTemplateText($mail, $emailKey, $locale, $context);
		}

		// Always send security notifications from the site/context contact rather than logged-in user
		$this->_setSystemSender($mail, $site, $context);

		$siteLabel = '';
		if ($context && method_exists($context, 'getLocalizedName')) {
			$siteLabel = trim((string) $context->getLocalizedName());
		}
		if ($siteLabel === '' && $site) {
			$siteLabel = trim((string) $site->getLocalizedTitle());
			if ($siteLabel === '') {
				$siteLabel = trim((string) $site->getTitle($site->getPrimaryLocale()));
			}
		}
		if ($siteLabel === '' && $request) {
			$siteLabel = trim((string) $request->getServerHost(null, false));
		}
		if ($siteLabel === '') {
			$siteLabel = 'OJS';
		}

		$now = Core::getCurrentDate();
		$params = array_merge(array(
			'userFullName' => htmlspecialchars((string) $user->getFullName()),
			'username' => htmlspecialchars((string) $user->getUsername()),
			'eventTime' => $now,
			'timestamp' => $now,
			'ipAddress' => htmlspecialchars((string) $request->getRemoteAddr()),
			'siteTitle' => htmlspecialchars($siteLabel),
			'siteName' => htmlspecialchars($siteLabel),
		), $extraParams);

		$mail->assignParams($params);
		$mail->addRecipient($user->getEmail(), $user->getFullName());

		try {
			return (bool) $mail->send();
		} catch (Exception $e) {
			error_log('TwoFactorAuthenticationPlugin: Failed to send email ' . $emailKey . ': ' . $e->getMessage());
			return false;
		}
	}

	/**
	 * Determine best locale for the recipient user.
	 *
	 * @param User $user
	 * @param Site|null $site
	 * @return string
	 */
	protected function _resolveUserLocale($user, $site) {
		$currentLocale = AppLocale::getLocale();
		$supported = $site ? (array) $site->getSupportedLocales() : array();

		$userLocales = (array) $user->getLocales();
		if (!empty($userLocales)) {
			foreach ($userLocales as $candidate) {
				if (empty($supported) || in_array($candidate, $supported, true)) {
					return $candidate;
				}
			}
		}

		if ($currentLocale) {
			return $currentLocale;
		}

		return $site ? $site->getPrimaryLocale() : 'en_US';
	}

	/**
	 * Set From and Reply-To headers to the context or site principal contact.
	 *
	 * @param MailTemplate $mail
	 * @param Site|null $site
	 * @param Context|null $context
	 * @return void
	 */
	protected function _setSystemSender($mail, $site, $context) {
		if ($context && $context->getData('contactEmail')) {
			$fromEmail = $context->getData('contactEmail');
			$fromName = $context->getData('contactName');
			$mail->setFrom($fromEmail, $fromName);
			$mail->setReplyTo($fromEmail, $fromName);
		} elseif ($site && $site->getLocalizedContactEmail()) {
			$fromEmail = $site->getLocalizedContactEmail();
			$fromName = $site->getLocalizedContactName();
			$mail->setFrom($fromEmail, $fromName);
			$mail->setReplyTo($fromEmail, $fromName);
		}
	}

	/**
	 * Populate fallback localized subject/body directly from the plugin's emails.po
	 * if database email template rows are missing for the active locale.
	 *
	 * @param MailTemplate $mail
	 * @param string $emailKey
	 * @param string $locale
	 * @param Context|null $context
	 * @return void
	 */
	protected function _applyFallbackTemplateText($mail, $emailKey, $locale, $context) {
		$keyMap = array(
			TwoFactorAuthenticationPlugin::EMAIL_KEY_BACKUP_CODE_USED => 'tfaBackupCodeUsed',
			TwoFactorAuthenticationPlugin::EMAIL_KEY_BACKUP_CODES_REGENERATED => 'tfaBackupCodesRegenerated',
			TwoFactorAuthenticationPlugin::EMAIL_KEY_ENABLED => 'tfaEnabled',
			TwoFactorAuthenticationPlugin::EMAIL_KEY_DISABLED => 'tfaDisabled',
			TwoFactorAuthenticationPlugin::EMAIL_KEY_TRUSTED_BROWSER_ADDED => 'tfaTrustedBrowserAdded',
			TwoFactorAuthenticationPlugin::EMAIL_KEY_TRUSTED_BROWSER_REVOKED => 'tfaTrustedBrowserRevoked',
			TwoFactorAuthenticationPlugin::EMAIL_KEY_ADMIN_RESET => 'tfaAdminReset',
			TwoFactorAuthenticationPlugin::EMAIL_KEY_OTP_CODE => 'tfaEmailOtpCode',
		);

		if (!isset($keyMap[$emailKey])) {
			return;
		}

		$shortKey = $keyMap[$emailKey];
		$targetLocale = $locale;
		$emailPoFile = $this->_plugin->getPluginPath() . '/locale/' . $targetLocale . '/emails.po';
		if (!file_exists($emailPoFile)) {
			$targetLocale = 'en_US';
			$emailPoFile = $this->_plugin->getPluginPath() . '/locale/en_US/emails.po';
		}

		if (file_exists($emailPoFile)) {
			AppLocale::registerLocaleFile($targetLocale, $emailPoFile);
		}

		$subject = __('emails.' . $shortKey . '.subject', array(), $targetLocale);
		$body = __('emails.' . $shortKey . '.body', array(), $targetLocale);

		if ($context && $context->getLocalizedAcronym()) {
			$subject = '[' . $context->getLocalizedAcronym() . '] ' . $subject;
		}

		$mail->setSubject($subject);
		$mail->setBody($body);
	}
}
