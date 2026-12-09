<?php

/**
 * @file plugins/generic/twoFactorAuthentication/pages/TwoFactorAuthenticationHandler.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TwoFactorAuthenticationHandler
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Page handler for Two-Factor Authentication verification, mandatory enrollment,
 *  and one-time backup code display/download.
 */

import('classes.handler.Handler');

class TwoFactorAuthenticationHandler extends Handler {

	/**
	 * Retrieve the active TwoFactorAuthenticationPlugin instance.
	 *
	 * @return TwoFactorAuthenticationPlugin
	 */
	protected function _getPlugin() {
		return PluginRegistry::getPlugin('generic', 'twofactorauthenticationplugin');
	}

	/**
	 * @copydoc PKPHandler::authorize()
	 */
	public function authorize($request, &$args, $roleAssignments) {
		import('lib.pkp.classes.security.authorization.PKPSiteAccessPolicy');
		$this->addPolicy(new PKPSiteAccessPolicy(
			$request,
			array('verify', 'submitVerify', 'resendEmailCode', 'enroll', 'completeEnrollment', 'enableEmailOtp', 'backupCodes', 'downloadBackupCodes', 'cancel'),
			SITE_ACCESS_ALL_ROLES
		));
		return parent::authorize($request, $args, $roleAssignments);
	}

	/**
	 * Display the second-factor verification page (TOTP or Backup Code).
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function verify($args, $request) {
		$this->_enforceLoginSsl($request);

		if (Validation::isLoggedIn()) {
			$request->redirectHome();
			return;
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$pending = $service->getPendingChallenge($request, TwoFactorAuthenticationService::STATE_VERIFY);

		if (!$pending) {
			$request->redirect(null, 'login');
			return;
		}

		$this->_displayVerifyPage($request, null, (int) $pending['user_id']);
	}

	/**
	 * Process second-factor verification submission (TOTP or Backup Code).
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function submitVerify($args, $request) {
		$this->_enforceLoginSsl($request);

		if (Validation::isLoggedIn()) {
			$request->redirectHome();
			return;
		}

		if (!$request->isPost()) {
			$request->redirect(null, 'twoFactor', 'verify');
			return;
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$pending = $service->getPendingChallenge($request, TwoFactorAuthenticationService::STATE_VERIFY);

		if (!$pending) {
			$request->redirect(null, 'login');
			return;
		}

		if (!$request->checkCSRF()) {
			$this->_displayVerifyPage($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf', (int) $pending['user_id']);
			return;
		}

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$user = $userDao->getById((int) $pending['user_id']);
		if (!$user || $user->getDisabled()) {
			$service->clearPendingChallenge();
			$request->redirect(null, 'login');
			return;
		}

		$code = (string) $request->getUserVar('tfaCode');
		$trustBrowser = ($request->getUserVar('trustBrowser') == '1');

		$result = $service->verifyLoginChallengeCode($user, $code, $request);
		if (!$result['success']) {
			$this->_displayVerifyPage($request, $result['error'], (int) $pending['user_id']);
			return;
		}

		// Optionally register trusted browser token on verified TOTP/backup login
		$trustedBrowserService = $service->getTrustedBrowserService();
		if ($trustBrowser && $trustedBrowserService) {
			$trustedBrowserService->trustCurrentBrowser($user, $request);
		}

		$reason = null;
		$loggedInUser = $service->completeAuthenticatedLogin(
			$user,
			!empty($pending['remember']),
			$reason
		);

		if ($loggedInUser === false) {
			$request->redirect(null, 'login');
			return;
		}

		$this->_redirectAfterSuccess($request, $loggedInUser, isset($pending['source']) ? $pending['source'] : '');
	}

	/**
	 * Resend a 6-digit email verification code for a pending Email OTP login challenge.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function resendEmailCode($args, $request) {
		$this->_enforceLoginSsl($request);

		if (Validation::isLoggedIn()) {
			$request->redirectHome();
			return;
		}

		if (!$request->isPost()) {
			$request->redirect(null, 'twoFactor', 'verify');
			return;
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$pending = $service->getPendingChallenge($request, TwoFactorAuthenticationService::STATE_VERIFY);

		if (!$pending) {
			$request->redirect(null, 'login');
			return;
		}

		if (!$request->checkCSRF()) {
			$this->_displayVerifyPage($request, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf', (int) $pending['user_id']);
			return;
		}

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$user = $userDao->getById((int) $pending['user_id']);
		if (!$user || $user->getDisabled()) {
			$service->clearPendingChallenge();
			$request->redirect(null, 'login');
			return;
		}

		$emailOtpService = $service->getEmailOtpService();
		if (!$emailOtpService || $service->getUserMethod($user->getId()) !== TwoFactorAuthenticationService::METHOD_EMAIL) {
			$request->redirect(null, 'twoFactor', 'verify');
			return;
		}

		$sendResult = $emailOtpService->sendVerificationCode($user, $request, true);
		if (!$sendResult['success']) {
			$this->_displayVerifyPage($request, $sendResult['error'], (int) $user->getId());
			return;
		}

		$this->_displayVerifyPage(
			$request,
			null,
			(int) $user->getId(),
			'plugins.generic.twoFactorAuthentication.verify.emailCodeResent'
		);
	}

	/**
	 * Display mandatory 2FA enrollment page for users whose role requires 2FA.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function enroll($args, $request) {
		$this->_enforceLoginSsl($request);

		if (Validation::isLoggedIn()) {
			$request->redirectHome();
			return;
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$pending = $service->getPendingChallenge($request, TwoFactorAuthenticationService::STATE_ENROLL);

		if (!$pending) {
			$request->redirect(null, 'login');
			return;
		}

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$user = $userDao->getById((int) $pending['user_id']);
		if (!$user || $user->getDisabled()) {
			$service->clearPendingChallenge();
			$request->redirect(null, 'login');
			return;
		}

		$this->_displayEnrollPage($request, $user, null);
	}

	/**
	 * Verify enrollment OTP, activate 2FA, generate backup codes, and promote session.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function completeEnrollment($args, $request) {
		$this->_enforceLoginSsl($request);

		if (Validation::isLoggedIn()) {
			$request->redirectHome();
			return;
		}

		if (!$request->isPost()) {
			$request->redirect(null, 'twoFactor', 'enroll');
			return;
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$pending = $service->getPendingChallenge($request, TwoFactorAuthenticationService::STATE_ENROLL);

		if (!$pending) {
			$request->redirect(null, 'login');
			return;
		}

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$user = $userDao->getById((int) $pending['user_id']);
		if (!$user || $user->getDisabled()) {
			$service->clearPendingChallenge();
			$request->redirect(null, 'login');
			return;
		}

		if (!$request->checkCSRF()) {
			$this->_displayEnrollPage($request, $user, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
			return;
		}

		$otpCode = (string) $request->getUserVar('tfaCode');
		$enrollResult = $service->completeEnrollment($user, $otpCode, $request, false);

		if (!$enrollResult['success']) {
			$this->_displayEnrollPage($request, $user, $enrollResult['error']);
			return;
		}

		$reason = null;
		$loggedInUser = $service->completeAuthenticatedLogin(
			$user,
			!empty($pending['remember']),
			$reason
		);

		if ($loggedInUser === false) {
			$request->redirect(null, 'login');
			return;
		}

		// Store redirect destination so user can continue after viewing/downloading backup codes
		if (!empty($pending['source'])) {
			$session = SessionManager::getManager()->getUserSession();
			$session->setSessionVar('tfa_post_enroll_source', $pending['source']);
		}

		if (!empty($enrollResult['backupCodes'])) {
			$request->redirect(null, 'twoFactor', 'backupCodes');
			return;
		}

		$this->_redirectAfterSuccess($request, $loggedInUser, isset($pending['source']) ? $pending['source'] : '');
	}

	/**
	 * Enable 6-digit Email OTP during mandatory enrollment when permitted by policy.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function enableEmailOtp($args, $request) {
		$this->_enforceLoginSsl($request);

		if (Validation::isLoggedIn()) {
			$request->redirectHome();
			return;
		}

		if (!$request->isPost()) {
			$request->redirect(null, 'twoFactor', 'enroll');
			return;
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$pending = $service->getPendingChallenge($request, TwoFactorAuthenticationService::STATE_ENROLL);

		if (!$pending) {
			$request->redirect(null, 'login');
			return;
		}

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$user = $userDao->getById((int) $pending['user_id']);
		if (!$user || $user->getDisabled()) {
			$service->clearPendingChallenge();
			$request->redirect(null, 'login');
			return;
		}

		if (!$request->checkCSRF()) {
			$this->_displayEnrollPage($request, $user, 'plugins.generic.twoFactorAuthentication.error.invalidCsrf');
			return;
		}

		$enrollResult = $service->enableEmailOtp($user, $request);
		if (!$enrollResult['success']) {
			$this->_displayEnrollPage($request, $user, $enrollResult['error']);
			return;
		}

		$reason = null;
		$loggedInUser = $service->completeAuthenticatedLogin(
			$user,
			!empty($pending['remember']),
			$reason
		);

		if ($loggedInUser === false) {
			$request->redirect(null, 'login');
			return;
		}

		if (!empty($pending['source'])) {
			$session = SessionManager::getManager()->getUserSession();
			$session->setSessionVar('tfa_post_enroll_source', $pending['source']);
		}

		if (!empty($enrollResult['backupCodes'])) {
			$request->redirect(null, 'twoFactor', 'backupCodes');
			return;
		}

		$this->_redirectAfterSuccess($request, $loggedInUser, isset($pending['source']) ? $pending['source'] : '');
	}

	/**
	 * Display one-time generated backup codes immediately after enrollment/regeneration.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function backupCodes($args, $request) {
		if (!Validation::isLoggedIn()) {
			$request->redirect(null, 'login');
			return;
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$user = $request->getUser();
		$codes = $service->getFlashBackupCodes($user->getId());

		if (empty($codes)) {
			$request->redirect(null, 'user', 'profile', null, null, 'twoFactorAuthentication');
			return;
		}

		$this->setupTemplate($request);
		if (!headers_sent()) {
			header('Cache-Control: no-store, no-cache, must-revalidate, private');
			header('Pragma: no-cache');
		}

		$session = SessionManager::getManager()->getUserSession();
		$postSource = (string) $session->getSessionVar('tfa_post_enroll_source');
		$session->unsetSessionVar('tfa_post_enroll_source');
		$continueUrl = $service->sanitizeRedirectSource($postSource);
		if ($continueUrl === '') {
			$continueUrl = $request->getRouter()->getHomeUrl($request);
		}

		$templateMgr = TemplateManager::getManager($request);
		$templateMgr->assign(array(
			'pageTitle' => 'plugins.generic.twoFactorAuthentication.backupCodes.title',
			'backupCodes' => $codes,
			'downloadUrl' => $request->url(null, 'twoFactor', 'downloadBackupCodes'),
			'continueUrl' => $continueUrl,
		));
		$templateMgr->display($plugin->getTemplateResource('backupCodes.tpl'));
	}

	/**
	 * Stream the newly generated backup codes as a plain-text (.txt) download.
	 * Requires POST + CSRF token so CSRF tokens are never exposed in URLs or logs.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function downloadBackupCodes($args, $request) {
		if (!Validation::isLoggedIn() || !$request->isPost() || !$request->checkCSRF()) {
			$request->redirect(null, 'login');
			return;
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$user = $request->getUser();
		$codes = $service->getFlashBackupCodes($user->getId());

		if (empty($codes)) {
			$request->redirect(null, 'user', 'profile', null, null, 'twoFactorAuthentication');
			return;
		}

		$issuer = $service->getIssuerName($request);
		$lines = array(
			__('plugins.generic.twoFactorAuthentication.backupCodes.txtHeader', array('issuer' => $issuer)),
			__('plugins.generic.twoFactorAuthentication.backupCodes.txtAccount', array(
				'username' => $user->getUsername(),
				'email' => $user->getEmail(),
			)),
			__('plugins.generic.twoFactorAuthentication.backupCodes.txtGenerated', array('date' => Core::getCurrentDate())),
			str_repeat('-', 56),
			__('plugins.generic.twoFactorAuthentication.backupCodes.txtNotice'),
			'',
		);
		foreach ($codes as $idx => $code) {
			$lines[] = sprintf('%2d. %s', $idx + 1, $code);
		}
		$content = implode("\r\n", $lines) . "\r\n";

		if (!headers_sent()) {
			header('Content-Type: text/plain; charset=utf-8');
			header('Content-Disposition: attachment; filename="ojs-2fa-backup-codes.txt"');
			header('Cache-Control: no-store, no-cache, must-revalidate, private');
			header('Pragma: no-cache');
			header('X-Content-Type-Options: nosniff');
			header('Content-Length: ' . strlen($content));
		}
		echo $content;
		exit;
	}

	/**
	 * Cancel a pending 2FA challenge and return to the login page.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function cancel($args, $request) {
		$plugin = $this->_getPlugin();
		$plugin->getService()->clearPendingChallenge();
		$request->redirect(null, 'login');
	}

	/**
	 * Render the verification page template.
	 *
	 * @param PKPRequest $request
	 * @param string|null $errorKey
	 * @param int|null $userId
	 * @param string|null $infoKey
	 * @return void
	 */
	protected function _displayVerifyPage($request, $errorKey, $userId = null, $infoKey = null) {
		$this->setupTemplate($request);
		if (!headers_sent()) {
			header('Cache-Control: no-store, no-cache, must-revalidate, private');
			header('Pragma: no-cache');
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$trustedBrowserService = $service->getTrustedBrowserService();
		$trustedDays = $trustedBrowserService ? $trustedBrowserService->getConfiguredDurationDays() : TwoFactorAuthenticationPlugin::DEFAULT_TRUSTED_BROWSER_DAYS;
		$allowTrustedBrowser = (
			$trustedBrowserService !== null
			&& $trustedDays > 0
			&& ($userId === null || $trustedBrowserService->isAllowedForUser((int) $userId))
		);
		$isEmailOtpMethod = ($userId !== null && $service->getUserMethod((int) $userId) === TwoFactorAuthenticationService::METHOD_EMAIL);

		$templateMgr = TemplateManager::getManager($request);
		$templateMgr->assign(array(
			'pageTitle' => 'plugins.generic.twoFactorAuthentication.verify.title',
			'verifyUrl' => $request->url(null, 'twoFactor', 'submitVerify'),
			'resendEmailCodeUrl' => $request->url(null, 'twoFactor', 'resendEmailCode'),
			'cancelUrl' => $request->url(null, 'twoFactor', 'cancel'),
			'error' => $errorKey,
			'infoMessage' => $infoKey,
			'isEmailOtpMethod' => $isEmailOtpMethod,
			'trustedBrowserDays' => $trustedDays,
			'allowTrustedBrowser' => $allowTrustedBrowser,
		));
		$templateMgr->display($plugin->getTemplateResource('verify.tpl'));
	}

	/**
	 * Render the mandatory enrollment setup template.
	 *
	 * @param PKPRequest $request
	 * @param User $user
	 * @param string|null $errorKey
	 * @return void
	 */
	protected function _displayEnrollPage($request, $user, $errorKey) {
		$this->setupTemplate($request);
		if (!headers_sent()) {
			header('Cache-Control: no-store, no-cache, must-revalidate, private');
			header('Pragma: no-cache');
		}

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$templateMgr = TemplateManager::getManager($request);

		$setupData = null;
		try {
			$setupData = $service->startEnrollment($user, $request, false);
		} catch (RuntimeException $e) {
			$errorKey = 'plugins.generic.twoFactorAuthentication.error.encryptionKeyMissing';
		}

		$emailOtpService = $service->getEmailOtpService();
		$allowEmailOtp = ($emailOtpService !== null && $emailOtpService->isAllowedForUser((int) $user->getId()));

		$templateMgr->assign(array(
			'pageTitle' => 'plugins.generic.twoFactorAuthentication.setup.title',
			'completeEnrollUrl' => $request->url(null, 'twoFactor', 'completeEnrollment'),
			'enableEmailOtpUrl' => $request->url(null, 'twoFactor', 'enableEmailOtp'),
			'cancelUrl' => $request->url(null, 'twoFactor', 'cancel'),
			'error' => $errorKey,
			'qrSvg' => $setupData ? $setupData['qrSvg'] : '',
			'manualSecret' => $setupData ? $setupData['formattedSecret'] : '',
			'isMandatoryEnrollment' => true,
			'allowEmailOtp' => $allowEmailOtp,
		));
		$templateMgr->display($plugin->getTemplateResource('setup.tpl'));
	}

	/**
	 * Redirect to HTTPS if force_login_ssl is enabled.
	 *
	 * @param PKPRequest $request
	 * @return void
	 */
	protected function _enforceLoginSsl($request) {
		if (Config::getVar('security', 'force_login_ssl') && $request->getProtocol() != 'https') {
			$request->redirectSSL();
		}
	}

	/**
	 * Redirect after completing second-factor authentication.
	 *
	 * @param PKPRequest $request
	 * @param User $user
	 * @param string $source
	 * @return void
	 */
	protected function _redirectAfterSuccess($request, $user, $source) {
		$plugin = $this->_getPlugin();
		$sanitizedSource = $plugin->getService()->sanitizeRedirectSource($source);
		$redirectNonSsl = Config::getVar('security', 'force_login_ssl') && !Config::getVar('security', 'force_ssl');

		if ($sanitizedSource !== '') {
			$request->redirectUrl($sanitizedSource);
			return;
		}

		if ($redirectNonSsl) {
			$request->redirectNonSSL();
			return;
		}

		$context = $this->getTargetContext($request);
		if ($context) {
			$roleDao = DAORegistry::getDAO('RoleDAO'); /** @var RoleDAO $roleDao */
			$userRoles = $roleDao->getByUserId($user->getId(), $context->getId());
			$roleIds = array();
			foreach ($userRoles as $role) {
				$roleIds[] = (int) $role->getRoleId();
			}
			if (Validation::isSiteAdmin()) {
				$roleIds[] = ROLE_ID_SITE_ADMIN;
			}
			$dashboardRoles = array(
				ROLE_ID_SITE_ADMIN,
				ROLE_ID_MANAGER,
				ROLE_ID_SUB_EDITOR,
				ROLE_ID_AUTHOR,
				ROLE_ID_REVIEWER,
				ROLE_ID_ASSISTANT,
			);
			if (count(array_intersect($dashboardRoles, $roleIds)) > 0) {
				$request->redirect($context->getPath(), 'submissions');
				return;
			}
		}

		$request->redirectHome();
	}

	/**
	 * @copydoc PKPHandler::setupTemplate()
	 */
	public function setupTemplate($request) {
		AppLocale::requireComponents(LOCALE_COMPONENT_PKP_USER, LOCALE_COMPONENT_APP_COMMON);
		parent::setupTemplate($request);
	}
}
