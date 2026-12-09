<?php

/**
 * @file plugins/generic/twoFactorAuthentication/pages/TwoFactorLoginHandler.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TwoFactorLoginHandler
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Extends OJS LoginHandler to perform two-stage authentication without creating
 *  an authenticated session before TOTP / backup code / trusted browser verification succeeds.
 */

import('lib.pkp.pages.login.LoginHandler');

class TwoFactorLoginHandler extends LoginHandler {

	/**
	 * Retrieve the active TwoFactorAuthenticationPlugin instance.
	 *
	 * @return TwoFactorAuthenticationPlugin
	 */
	protected function _getPlugin() {
		return PluginRegistry::getPlugin('generic', 'twofactorauthenticationplugin');
	}

	/**
	 * Validate credentials and enforce two-stage 2FA flow before creating a user session.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function signIn($args, $request) {
		$this->setupTemplate($request);
		if (Validation::isLoggedIn()) {
			$this->sendHome($request);
		}

		if (Config::getVar('security', 'force_login_ssl') && $request->getProtocol() != 'https') {
			$request->redirectSSL();
		}

		if (!$request->isPost()) {
			$request->redirect(null, 'login');
			return;
		}

		$username = (string) $request->getUserVar('username');
		$password = (string) $request->getUserVar('password');
		$remember = ($request->getUserVar('remember') !== null);
		$source = (string) $request->getUserVar('source');
		$reason = null;

		$user = $this->_validateCredentialsWithoutSession($username, $password, $request, $reason);

		if ($user === false) {
			$this->_renderLoginError($request, $username, $remember, $source, $reason);
			return;
		}

		// User must change password first (identical to core LoginHandler)
		if ($user->getMustChangePassword()) {
			$request->redirect(null, null, 'changePassword', $user->getUsername());
			return;
		}

		$this->_proceedAfterPrimaryAuth($user, $remember, $source, $request);
	}

	/**
	 * Save user's forced new password and enforce 2FA before completing login.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function savePassword($args, $request) {
		$this->_isBackendPage = true;
		$this->setupTemplate($request);

		import('lib.pkp.classes.user.form.LoginChangePasswordForm');
		$passwordForm = new LoginChangePasswordForm($request->getSite());
		$passwordForm->readInputData();

		if ($passwordForm->validate()) {
			if ($passwordForm->execute()) {
				$reason = null;
				$user = $this->_validateCredentialsWithoutSession(
					(string) $passwordForm->getData('username'),
					(string) $passwordForm->getData('password'),
					$request,
					$reason
				);
				if ($user !== false) {
					$this->_proceedAfterPrimaryAuth($user, false, '', $request);
					return;
				}
			}
			$this->sendHome($request);
		} else {
			$passwordForm->display($request);
		}
	}

	/**
	 * Clear all plugin 2FA session markers on sign-out in addition to standard OJS logout.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return void
	 */
	public function signOut($args, $request) {
		$session = SessionManager::getManager()->getUserSession();
		$session->unsetSessionVar(TwoFactorAuthenticationService::SESSION_PENDING);
		$session->unsetSessionVar(TwoFactorAuthenticationService::SESSION_VERIFIED_USER_ID);
		$session->unsetSessionVar(TwoFactorAuthenticationService::SESSION_VERIFIED_ENABLED_AT);
		$session->unsetSessionVar(TwoFactorAuthenticationService::SESSION_ENROLL_SECRET);
		$session->unsetSessionVar(TwoFactorAuthenticationService::SESSION_FLASH_BACKUP_CODES);
		$session->unsetSessionVar(TwoFactorAuthenticationService::SESSION_REVIEWER_ACCESS_KEY);
		$session->unsetSessionVar('tfa_reconfigure_authorized');
		$session->unsetSessionVar('tfa_post_enroll_source');

		parent::signOut($args, $request);
	}

	/**
	 * Validate primary credentials (CSRF, AuthSource/password hash, disabled status)
	 * WITHOUT calling Validation::registerUserSession().
	 *
	 * @param string $username
	 * @param string $password
	 * @param PKPRequest $request
	 * @param string|null $reason Output param matching Validation::login() semantics
	 * @return User|false
	 */
	protected function _validateCredentialsWithoutSession($username, $password, $request, &$reason) {
		$reason = null;

		if (!$request->checkCSRF()) {
			return false;
		}

		$userDao = DAORegistry::getDAO('UserDAO'); /** @var UserDAO $userDao */
		$user = $userDao->getByUsername($username, true);
		if (!isset($user)) {
			// Perform dummy password_verify to reduce username enumeration timing side-channels
			password_verify($password, '$2y$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234');
			return false;
		}

		$auth = null;
		if ($user->getAuthId()) {
			$authDao = DAORegistry::getDAO('AuthSourceDAO'); /** @var AuthSourceDAO $authDao */
			$auth = $authDao->getPlugin($user->getAuthId());
		}

		$needsUserUpdate = false;
		if ($auth) {
			$valid = (bool) $auth->authenticate($username, $password);
			if ($valid) {
				$oldEmail = $user->getEmail();
				$auth->doGetUserInfo($user);
				if ($user->getEmail() != $oldEmail && $userDao->userExistsByEmail($user->getEmail())) {
					$user->setEmail($oldEmail);
				}
				$needsUserUpdate = true;
			}
		} else {
			$rehash = null;
			$valid = Validation::verifyPassword($username, $password, $user->getPassword(), $rehash);
			if ($valid && !empty($rehash)) {
				$user->setPassword($rehash);
				$needsUserUpdate = true;
			}
		}

		if (!$valid) {
			return false;
		}

		if ($user->getDisabled()) {
			$reason = $user->getDisabledReason();
			if ($reason === null) {
				$reason = '';
			}
			return false;
		}

		if ($needsUserUpdate) {
			$userDao->updateObject($user);
		}

		return $user;
	}

	/**
	 * Route the user after primary credential verification based on their 2FA status,
	 * trusted browser token, and global role-based enforcement policy.
	 *
	 * @param User $user
	 * @param boolean $remember
	 * @param string $source
	 * @param PKPRequest $request
	 * @return void
	 */
	protected function _proceedAfterPrimaryAuth($user, $remember, $source, $request) {
		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$userId = (int) $user->getId();
		$isEnabled = $service->isUserTwoFactorEnabled($userId);
		$isRequired = $service->isUserRequiredToUseTwoFactor($userId);

		// Case 1: User has 2FA active
		if ($isEnabled) {
			$trustedBrowserService = $service->getTrustedBrowserService();
			if ($trustedBrowserService && $trustedBrowserService->validateCookie($userId, $request)) {
				$reason = null;
				$loggedInUser = $service->completeAuthenticatedLogin($user, $remember, $reason);
				if ($loggedInUser !== false) {
					$this->_redirectAfterVerifiedLogin($request, $loggedInUser, $source);
					return;
				}
				$this->_renderLoginError($request, $user->getUsername(), $remember, $source, $reason);
				return;
			}

			// Do NOT create an OJS user session yet; store pending verify challenge
			$service->createPendingChallenge(
				$user,
				TwoFactorAuthenticationService::STATE_VERIFY,
				$remember,
				$source,
				$request
			);

			// Automatically dispatch a fresh 6-digit verification code on primary login
			// (bypasses resend cooldown when a prior code was already consumed, while still enforcing hourly cap)
			if ($service->getUserMethod($userId) === TwoFactorAuthenticationService::METHOD_EMAIL) {
				$emailOtpService = $service->getEmailOtpService();
				if ($emailOtpService) {
					$emailOtpService->sendVerificationCode($user, $request, false);
				}
			}

			$request->redirect(null, 'twoFactor', 'verify');
			return;
		}

		// Case 2: User does not have 2FA enabled, but their role requires it sitewide
		if ($isRequired) {
			// Do NOT create an OJS user session yet; require enrollment completion first
			$service->createPendingChallenge(
				$user,
				TwoFactorAuthenticationService::STATE_ENROLL,
				$remember,
				$source,
				$request
			);
			$request->redirect(null, 'twoFactor', 'enroll');
			return;
		}

		// Case 3: Neither enabled nor required -> standard OJS login
		$reason = null;
		$loggedInUser = Validation::registerUserSession($user, $reason, $remember);
		if ($loggedInUser !== false) {
			$session = SessionManager::getManager()->getUserSession();
			$session->unsetSessionVar(TwoFactorAuthenticationService::SESSION_REVIEWER_ACCESS_KEY);
			$this->_redirectAfterVerifiedLogin($request, $loggedInUser, $source);
			return;
		}

		$this->_renderLoginError($request, $user->getUsername(), $remember, $source, $reason);
	}

	/**
	 * Render standard OJS login error page without leaking credential details.
	 *
	 * @param PKPRequest $request
	 * @param string $username
	 * @param boolean $remember
	 * @param string $source
	 * @param string|null $reason
	 * @return void
	 */
	protected function _renderLoginError($request, $username, $remember, $source, $reason) {
		$loginUrl = $request->url(null, 'login', 'signIn');
		if (Config::getVar('security', 'force_login_ssl')) {
			$loginUrl = PKPString::regexp_replace('/^http:/', 'https:', $loginUrl);
		}

		$templateMgr = TemplateManager::getManager($request);
		$templateMgr->assign(array(
			'loginUrl' => $loginUrl,
			'username' => $username,
			'remember' => $remember ? 1 : null,
			'source' => $source,
			'showRemember' => Config::getVar('general', 'session_lifetime') > 0,
			'error' => $reason === null
				? 'user.login.loginError'
				: ($reason === '' ? 'user.login.accountDisabled' : 'user.login.accountDisabledWithReason'),
			'reason' => htmlspecialchars((string) $reason),
		));
		$templateMgr->display('frontend/pages/userLogin.tpl');
	}

	/**
	 * Redirect user cleanly after full authentication completes.
	 *
	 * @param PKPRequest $request
	 * @param User $user
	 * @param string $source
	 * @return void
	 */
	protected function _redirectAfterVerifiedLogin($request, $user, $source) {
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
}
