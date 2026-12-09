<?php

/**
 * @file plugins/generic/twoFactorAuthentication/controllers/tab/TwoFactorProfileTabHandler.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TwoFactorProfileTabHandler
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Component handler for the User Profile "Security / Two-Factor Authentication" tab.
 */

import('classes.handler.Handler');
import('lib.pkp.classes.core.JSONMessage');

class TwoFactorProfileTabHandler extends Handler {

	/** @var string Session key tracking short-lived re-auth approval for authenticator reconfiguration */
	const SESSION_RECONFIG_AUTH = 'tfa_reconfigure_authorized';

	/** @var TwoFactorAuthenticationPlugin|null */
	protected static $_plugin = null;

	/**
	 * Set the plugin instance (injected by LoadComponentHandler).
	 *
	 * @param TwoFactorAuthenticationPlugin $plugin
	 * @return void
	 */
	public static function setPlugin($plugin) {
		self::$_plugin = $plugin;
	}

	/**
	 * Retrieve the plugin instance.
	 *
	 * @return TwoFactorAuthenticationPlugin
	 */
	protected function _getPlugin() {
		if (self::$_plugin === null) {
			self::$_plugin = PluginRegistry::getPlugin('generic', 'twofactorauthenticationplugin');
		}
		return self::$_plugin;
	}

	/**
	 * @copydoc PKPHandler::authorize()
	 */
	public function authorize($request, &$args, $roleAssignments) {
		import('lib.pkp.classes.security.authorization.UserRequiredPolicy');
		$this->addPolicy(new UserRequiredPolicy($request));

		return parent::authorize($request, $args, $roleAssignments);
	}

	/**
	 * Display the user's Security / Two-Factor Authentication profile tab.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function security($args, $request) {
		return $this->_renderTab($request);
	}

	/**
	 * Initiate voluntary 2FA enrollment for a user who does not currently have 2FA enabled.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function startEnroll($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$service = $this->_getPlugin()->getService();

		if ($service->isUserTwoFactorEnabled($user->getId())) {
			return $this->_renderTab($request);
		}

		try {
			$setupData = $service->startEnrollment($user, $request, true);
		} catch (RuntimeException $e) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.encryptionKeyMissing');
		}

		return $this->_renderTab($request, null, null, array(
			'activeMode' => 'enroll',
			'setupData' => $setupData,
		));
	}

	/**
	 * Verify enrollment OTP and activate 2FA for the current user.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function completeEnroll($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$service = $this->_getPlugin()->getService();
		$otpCode = (string) $request->getUserVar('tfaCode');

		$result = $service->completeEnrollment($user, $otpCode, $request, false);
		if (!$result['success']) {
			$setupData = null;
			try {
				$setupData = $service->startEnrollment($user, $request, false);
			} catch (RuntimeException $e) {
				// Handled by error message
			}
			return $this->_renderTab($request, $result['error'], null, array(
				'activeMode' => 'enroll',
				'setupData' => $setupData,
			));
		}

		$service->markSessionVerified($user->getId());

		return $this->_renderTab(
			$request,
			null,
			'plugins.generic.twoFactorAuthentication.profile.enabledSuccess',
			array(
				'newBackupCodes' => $result['backupCodes'],
			)
		);
	}

	/**
	 * Enable 6-digit Email OTP as the user's 2FA method from the profile security tab.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function enableEmailOtp($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$service = $this->_getPlugin()->getService();

		if ($service->isUserTwoFactorEnabled($user->getId())) {
			return $this->_renderTab($request);
		}

		$result = $service->enableEmailOtp($user, $request);
		if (!$result['success']) {
			return $this->_renderTab($request, $result['error']);
		}

		$service->markSessionVerified($user->getId());

		return $this->_renderTab(
			$request,
			null,
			'plugins.generic.twoFactorAuthentication.profile.enabledSuccess',
			array(
				'newBackupCodes' => $result['backupCodes'],
			)
		);
	}

	/**
	 * Send a 6-digit email verification code for re-authentication in the profile security tab.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function sendReauthEmailCode($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$service = $this->_getPlugin()->getService();
		$emailOtpService = $service->getEmailOtpService();
		if (!$emailOtpService || $service->getUserMethod($user->getId()) !== TwoFactorAuthenticationService::METHOD_EMAIL) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.emailOtpNotAllowed');
		}

		$openPanel = (string) $request->getUserVar('openPanel');
		if (!in_array($openPanel, array('regenerate', 'reconfigure', 'disable'), true)) {
			$openPanel = null;
		}
		$extra = $openPanel ? array('openPanel' => $openPanel) : array();

		$sendResult = $emailOtpService->sendVerificationCode($user, $request, true);
		if (!$sendResult['success']) {
			return $this->_renderTab($request, $sendResult['error'], null, $extra);
		}

		return $this->_renderTab($request, null, 'plugins.generic.twoFactorAuthentication.verify.emailCodeResent', $extra);
	}

	/**
	 * Re-authenticate user (password + current TOTP) and begin authenticator reconfiguration.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function startReconfigure($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$service = $this->_getPlugin()->getService();
		if (!$service->isUserTwoFactorEnabled($user->getId())) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.notEnabled');
		}

		$password = (string) $request->getUserVar('currentPassword');
		$otpCode = (string) $request->getUserVar('currentOtp');

		$reauth = $service->reauthenticateUser($user, $password, $otpCode, $request);
		if (!$reauth['success']) {
			return $this->_renderTab($request, $reauth['error'], null, array(
				'openPanel' => 'reconfigure',
			));
		}

		try {
			$setupData = $service->startEnrollment($user, $request, true);
		} catch (RuntimeException $e) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.encryptionKeyMissing');
		}

		$session = SessionManager::getManager()->getUserSession();
		$session->setSessionVar(self::SESSION_RECONFIG_AUTH, array(
			'user_id' => (int) $user->getId(),
			'expires_at' => time() + 600,
		));

		return $this->_renderTab($request, null, null, array(
			'activeMode' => 'reconfigure',
			'setupData' => $setupData,
		));
	}

	/**
	 * Verify new authenticator OTP and complete authenticator reconfiguration.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function completeReconfigure($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$userId = (int) $user->getId();
		$service = $this->_getPlugin()->getService();
		$session = SessionManager::getManager()->getUserSession();
		$authState = $session->getSessionVar(self::SESSION_RECONFIG_AUTH);

		if (
			!is_array($authState)
			|| (int) $authState['user_id'] !== $userId
			|| time() > (int) $authState['expires_at']
		) {
			$session->unsetSessionVar(self::SESSION_RECONFIG_AUTH);
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.enrollmentExpired');
		}

		$otpCode = (string) $request->getUserVar('tfaCode');
		$result = $service->completeEnrollment($user, $otpCode, $request, true);
		if (!$result['success']) {
			$setupData = null;
			try {
				$setupData = $service->startEnrollment($user, $request, false);
			} catch (RuntimeException $e) {
				// Handled by error message
			}
			return $this->_renderTab($request, $result['error'], null, array(
				'activeMode' => 'reconfigure',
				'setupData' => $setupData,
			));
		}

		$session->unsetSessionVar(self::SESSION_RECONFIG_AUTH);
		$service->markSessionVerified($userId);

		return $this->_renderTab(
			$request,
			null,
			'plugins.generic.twoFactorAuthentication.profile.reconfiguredSuccess',
			array(
				'newBackupCodes' => $result['backupCodes'],
			)
		);
	}

	/**
	 * Regenerate backup codes after re-authentication (password + current TOTP).
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function regenerateCodes($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$service = $this->_getPlugin()->getService();
		$password = (string) $request->getUserVar('currentPassword');
		$otpCode = (string) $request->getUserVar('currentOtp');

		$result = $service->regenerateUserBackupCodes($user, $password, $otpCode, $request);
		if (!$result['success']) {
			return $this->_renderTab($request, $result['error'], null, array(
				'openPanel' => 'regenerate',
			));
		}

		return $this->_renderTab(
			$request,
			null,
			'plugins.generic.twoFactorAuthentication.profile.codesRegeneratedSuccess',
			array(
				'newBackupCodes' => $result['backupCodes'],
			)
		);
	}

	/**
	 * Disable 2FA after re-authentication (only when not required by role policy).
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function disable($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$service = $this->_getPlugin()->getService();
		$password = (string) $request->getUserVar('currentPassword');
		$otpCode = (string) $request->getUserVar('currentOtp');

		$result = $service->disableUserTwoFactorWithReauth($user, $password, $otpCode, $request);
		if (!$result['success']) {
			return $this->_renderTab($request, $result['error'], null, array(
				'openPanel' => 'disable',
			));
		}

		return $this->_renderTab($request, null, 'plugins.generic.twoFactorAuthentication.profile.disabledSuccess');
	}

	/**
	 * Revoke a single trusted browser owned by the current user.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function revokeDevice($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$deviceId = (int) $request->getUserVar('trustedDeviceId');
		$trustedBrowserService = $this->_getPlugin()->getService()->getTrustedBrowserService();

		if ($deviceId > 0 && $trustedBrowserService && $trustedBrowserService->revokeDevice($user, $deviceId, $request)) {
			return $this->_renderTab($request, null, 'plugins.generic.twoFactorAuthentication.profile.deviceRevokedSuccess');
		}

		return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.deviceNotFound');
	}

	/**
	 * Revoke all trusted browsers belonging to the current user.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function revokeAllDevices($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return $this->_renderTab($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
		}

		$user = $request->getUser();
		$trustedBrowserService = $this->_getPlugin()->getService()->getTrustedBrowserService();
		if ($trustedBrowserService) {
			$trustedBrowserService->revokeAllForUser($user, $request, true);
		}

		return $this->_renderTab($request, null, 'plugins.generic.twoFactorAuthentication.profile.allDevicesRevokedSuccess');
	}

	/**
	 * Assemble view state and render securitySettings.tpl as a JSONMessage.
	 *
	 * @param PKPRequest $request
	 * @param string|null $errorKey
	 * @param string|null $successKey
	 * @param array $extra
	 * @return JSONMessage
	 */
	protected function _renderTab($request, $errorKey = null, $successKey = null, array $extra = array()) {
		$this->setupTemplate($request);
		AppLocale::requireComponents(LOCALE_COMPONENT_PKP_USER, LOCALE_COMPONENT_APP_COMMON);

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$user = $request->getUser();
		$userId = (int) $user->getId();
		$dao = $service->getDao();
		$session = SessionManager::getManager()->getUserSession();

		$authRecord = $dao->getUserAuth($userId);
		$isEnabled = ($authRecord && $authRecord['is_enabled']);
		$isRequired = $service->isUserRequiredToUseTwoFactor($userId);
		$remainingBackupCodes = $isEnabled ? $dao->countUnusedBackupCodes($userId) : 0;
		$trustedBrowserService = $service->getTrustedBrowserService();
		$trustedDevices = $trustedBrowserService ? $trustedBrowserService->getActiveDevicesForUser($userId) : array();
		$emailOtpService = $service->getEmailOtpService();
		$allowEmailOtp = ($emailOtpService !== null && $emailOtpService->isAllowedForUser($userId));
		$activeMethod = $isEnabled ? $service->getUserMethod($userId) : null;

		$componentName = 'plugins.generic.twoFactorAuthentication.controllers.tab.TwoFactorProfileTabHandler';
		$dispatcher = $request->getDispatcher();

		$templateMgr = TemplateManager::getManager($request);
		$templateMgr->assign(array(
			'tfaIsEnabled' => $isEnabled,
			'tfaIsRequired' => $isRequired,
			'tfaMethod' => $activeMethod,
			'tfaAllowEmailOtp' => $allowEmailOtp,
			'tfaEnabledAt' => $isEnabled && !empty($authRecord['enabled_at']) ? $authRecord['enabled_at'] : null,
			'tfaRemainingBackupCodes' => $remainingBackupCodes,
			'tfaTrustedDevices' => $trustedDevices,
			'tfaEncryptionConfigured' => $service->getEncryptionService()->isConfigured(),
			'tfaError' => $errorKey,
			'tfaSuccess' => $successKey,
			'tfaActiveMode' => isset($extra['activeMode']) ? $extra['activeMode'] : null,
			'tfaOpenPanel' => isset($extra['openPanel']) ? $extra['openPanel'] : null,
			'tfaSetupData' => isset($extra['setupData']) ? $extra['setupData'] : null,
			'tfaNewBackupCodes' => isset($extra['newBackupCodes']) ? $extra['newBackupCodes'] : array(),
			'tfaCsrfToken' => $session->getCSRFToken(),
			'tfaUrls' => array(
				'security' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'security'),
				'startEnroll' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'startEnroll'),
				'completeEnroll' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'completeEnroll'),
				'enableEmailOtp' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'enableEmailOtp'),
				'sendReauthEmailCode' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'sendReauthEmailCode'),
				'startReconfigure' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'startReconfigure'),
				'completeReconfigure' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'completeReconfigure'),
				'regenerateCodes' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'regenerateCodes'),
				'disable' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'disable'),
				'revokeDevice' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'revokeDevice'),
				'revokeAllDevices' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'revokeAllDevices'),
				'downloadBackupCodes' => $dispatcher->url($request, ROUTE_PAGE, null, 'twoFactor', 'downloadBackupCodes'),
			),
		));

		return new JSONMessage(true, $templateMgr->fetch($plugin->getTemplateResource('securitySettings.tpl')));
	}
}
