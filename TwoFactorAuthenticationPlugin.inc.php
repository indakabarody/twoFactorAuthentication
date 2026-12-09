<?php

/**
 * @file plugins/generic/twoFactorAuthentication/TwoFactorAuthenticationPlugin.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TwoFactorAuthenticationPlugin
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Sitewide generic plugin providing RFC 6238 TOTP Two-Factor Authentication for OJS 3.3.
 */

import('lib.pkp.classes.plugins.GenericPlugin');

class TwoFactorAuthenticationPlugin extends GenericPlugin {

	/** @var string Email template key when a backup code is consumed */
	const EMAIL_KEY_BACKUP_CODE_USED = 'TFA_BACKUP_CODE_USED';

	/** @var string Email template key when backup codes are regenerated */
	const EMAIL_KEY_BACKUP_CODES_REGENERATED = 'TFA_BACKUP_CODES_REGENERATED';

	/** @var string Email template key when 2FA is enabled */
	const EMAIL_KEY_ENABLED = 'TFA_ENABLED';

	/** @var string Email template key when 2FA is disabled */
	const EMAIL_KEY_DISABLED = 'TFA_DISABLED';

	/** @var string Email template key when a trusted browser is added */
	const EMAIL_KEY_TRUSTED_BROWSER_ADDED = 'TFA_TRUSTED_BROWSER_ADDED';

	/** @var string Email template key when a trusted browser is revoked */
	const EMAIL_KEY_TRUSTED_BROWSER_REVOKED = 'TFA_TRUSTED_BROWSER_REVOKED';

	/** @var string Email template key when an administrator resets a user's 2FA */
	const EMAIL_KEY_ADMIN_RESET = 'TFA_ADMIN_RESET';

	/** @var string Email template key for 6-digit email OTP verification codes */
	const EMAIL_KEY_OTP_CODE = 'TFA_EMAIL_OTP_CODE';

	/** @var string Trusted browser cookie name */
	const TRUSTED_BROWSER_COOKIE = 'ojs_2fa_trust';

	/** @var int Default trusted browser duration in days */
	const DEFAULT_TRUSTED_BROWSER_DAYS = 30;

	/** @var int Default max failed attempts before rate limiting */
	const DEFAULT_MAX_ATTEMPTS = 5;

	/** @var int Default rate limit sliding window in minutes */
	const DEFAULT_LOCKOUT_WINDOW_MINUTES = 15;

	/** @var TwoFactorAuthenticationService|null Cached service instance */
	protected $_service = null;

	/**
	 * @copydoc Plugin::register()
	 */
	public function register($category, $path, $mainContextId = null) {
		$success = parent::register($category, $path, $mainContextId);
		if (!$success) {
			return false;
		}

		// Register enable safety net even before the plugin is enabled.
		HookRegistry::register('PluginGridHandler::plugin', array($this, 'handlePluginGridAction'));

		if (Config::getVar('general', 'installed') && $this->getEnabled()) {
			$this->_registerDao();

			// Core authentication & enforcement hooks
			HookRegistry::register('Dispatcher::dispatch', array($this, 'handleDispatch'));
			HookRegistry::register('LoadHandler', array($this, 'handleLoadHandler'));
			HookRegistry::register('LoadComponentHandler', array($this, 'handleLoadComponentHandler'));
			HookRegistry::register('TemplateManager::display', array($this, 'handleTemplateDisplay'));

			// Clean up 2FA records when accounts are merged.
			HookRegistry::register('UserAction::mergeUsers', array($this, 'handleMergeUsers'));
		}

		return true;
	}

	/**
	 * Return the lazily-instantiated TwoFactorAuthenticationService.
	 *
	 * @return TwoFactorAuthenticationService
	 */
	public function getService() {
		if ($this->_service === null) {
			$dao = $this->_registerDao();
			$this->import('classes.EncryptionService');
			$this->import('classes.TotpService');
			$this->import('classes.QrCodeGenerator');
			$this->import('classes.EmailNotificationService');
			$this->import('classes.BackupCodeService');
			$this->import('classes.TrustedBrowserService');
			$this->import('classes.EmailOtpService');
			$this->import('classes.TwoFactorAuthenticationService');

			$encryptionService = new EncryptionService();
			$totpService = new TotpService();
			$qrCodeGenerator = new QrCodeGenerator();
			$emailNotificationService = new EmailNotificationService($this);
			$backupCodeService = new BackupCodeService($dao, $emailNotificationService);
			$trustedBrowserService = new TrustedBrowserService($dao, $encryptionService, $emailNotificationService);
			$emailOtpService = new EmailOtpService($dao, $encryptionService, $emailNotificationService);

			$this->_service = new TwoFactorAuthenticationService(
				$this,
				$dao,
				$encryptionService,
				$totpService,
				$qrCodeGenerator,
				$backupCodeService,
				$trustedBrowserService,
				$emailNotificationService,
				$emailOtpService
			);
		}

		return $this->_service;
	}

	/**
	 * Enforce two-factor authentication across all routers (Page, Component/AJAX, REST API)
	 * and detect valid reviewer access-key workflow entries.
	 *
	 * @param string $hookName
	 * @param array $args [$request]
	 * @return boolean
	 */
	public function handleDispatch($hookName, $args) {
		if (is_a($args, 'PKPRequest')) {
			$request = $args;
		} elseif (is_array($args) && isset($args[0])) {
			$request = $args[0];
		} else {
			$request = Application::get()->getRequest();
		}

		if ($request) {
			$this->getService()->enforceOnDispatch($request);
		}
		return false;
	}

	/**
	 * Intercept login operations (signIn, savePassword, signOut) and route
	 * custom twoFactor page requests to TwoFactorAuthenticationHandler.
	 *
	 * @param string $hookName
	 * @param array $args [&$page, &$op, &$sourceFile]
	 * @return boolean True if handled by this plugin
	 */
	public function handleLoadHandler($hookName, $args) {
		$page =& $args[0];
		$op =& $args[1];

		if ($page === 'login' && in_array($op, array('signIn', 'savePassword', 'signOut'), true)) {
			define('HANDLER_CLASS', 'TwoFactorLoginHandler');
			$this->import('pages.TwoFactorLoginHandler');
			return true;
		}

		if ($page === 'twoFactor') {
			define('HANDLER_CLASS', 'TwoFactorAuthenticationHandler');
			$this->import('pages.TwoFactorAuthenticationHandler');
			return true;
		}

		return false;
	}

	/**
	 * Register plugin component handlers for User Profile security tab and Admin actions.
	 *
	 * @param string $hookName
	 * @param array $args [&$component, &$op]
	 * @return boolean True if handled by this plugin
	 */
	public function handleLoadComponentHandler($hookName, $args) {
		$component =& $args[0];

		if ($component === 'plugins.generic.twoFactorAuthentication.controllers.tab.TwoFactorProfileTabHandler') {
			import($component);
			TwoFactorProfileTabHandler::setPlugin($this);
			return true;
		}

		if ($component === 'plugins.generic.twoFactorAuthentication.controllers.admin.TwoFactorAdminHandler') {
			import($component);
			TwoFactorAdminHandler::setPlugin($this);
			return true;
		}

		return false;
	}

	/**
	 * Inject the Security / Two-Factor Authentication tab into user/profile.tpl and load
	 * scoped plugin styles on relevant frontend and backend pages.
	 *
	 * @param string $hookName
	 * @param array $args [$templateMgr, &$template, &$output]
	 * @return boolean
	 */
	public function handleTemplateDisplay($hookName, $args) {
		$templateMgr = $args[0];
		$template = (string) $args[1];
		$request = Application::get()->getRequest();

		$styleUrl = $request->getBaseUrl() . '/' . $this->getPluginPath() . '/styles/twoFactorAuthentication.css';

		// Attach styles on backend pages (Profile & Admin Plugin Settings)
		if (
			$template === 'user/profile.tpl'
			|| $template === 'admin/settings.tpl'
			|| $template === 'management/website.tpl'
		) {
			$templateMgr->addStyleSheet(
				'twoFactorAuthenticationBackendStyles',
				$styleUrl,
				array('contexts' => array('backend'))
			);
		}

		// Attach styles on frontend 2FA pages
		if (
			$template === $this->getTemplateResource('verify.tpl')
			|| $template === $this->getTemplateResource('setup.tpl')
			|| $template === $this->getTemplateResource('backupCodes.tpl')
		) {
			$templateMgr->addStyleSheet(
				'twoFactorAuthenticationFrontendStyles',
				$styleUrl,
				array('contexts' => array('frontend'))
			);
		}

		// Inject Security / Two-Factor Authentication tab cleanly into user/profile.tpl
		if ($template === 'user/profile.tpl' && Validation::isLoggedIn()) {
			$templateMgr->registerFilter('output', array($this, 'injectProfileSecurityTab'));
		}

		return false;
	}

	/**
	 * Smarty output filter that appends the Security / Two-Factor Authentication tab
	 * inside #profileTabs without overriding core user/profile.tpl.
	 *
	 * @param string $output
	 * @param Smarty_Internal_Template $template
	 * @return string
	 */
	public function injectProfileSecurityTab($output, $template) {
		$templateMgr = TemplateManager::getManager();
		$templateMgr->unregisterFilter('output', array($this, 'injectProfileSecurityTab'));

		if (strpos($output, 'id="profileTabs"') === false || strpos($output, 'name="twoFactorAuthentication"') !== false) {
			return $output;
		}

		$request = Application::get()->getRequest();
		$dispatcher = $request->getDispatcher();
		$tabUrl = $dispatcher->url(
			$request,
			ROUTE_COMPONENT,
			null,
			'plugins.generic.twoFactorAuthentication.controllers.tab.TwoFactorProfileTabHandler',
			'security'
		);

		$tabItem = '<li><a name="twoFactorAuthentication" href="' . htmlspecialchars($tabUrl, ENT_QUOTES, 'UTF-8') . '">'
			. htmlspecialchars(__('plugins.generic.twoFactorAuthentication.profile.tabTitle'), ENT_QUOTES, 'UTF-8')
			. '</a></li>';

		$updated = preg_replace(
			'/(<div\s+id="profileTabs"[^>]*>\s*<ul>[\s\S]*?)(<\/ul>)/',
			'$1' . "\n\t\t\t" . $tabItem . "\n\t\t" . '$2',
			$output,
			1
		);

		return $updated !== null ? $updated : $output;
	}

	/**
	 * Register the plugin's DAO with DAORegistry.
	 *
	 * @return TwoFactorAuthenticationDAO
	 */
	protected function _registerDao() {
		$daos =& DAORegistry::getDAOs();
		if (!isset($daos['TwoFactorAuthenticationDAO'])) {
			$this->import('classes.TwoFactorAuthenticationDAO');
			$dao = new TwoFactorAuthenticationDAO();
			DAORegistry::registerDAO('TwoFactorAuthenticationDAO', $dao);
		}
		return $daos['TwoFactorAuthenticationDAO'];
	}

	/**
	 * @copydoc Plugin::isSitePlugin()
	 */
	public function isSitePlugin() {
		return true;
	}

	/**
	 * Prevent accidental deactivation via the Plugin Grid while one or more roles
	 * are enforced sitewide. Administrators must either clear required roles first
	 * or use the server-side CLI tool tools/emergencyDisable.php.
	 *
	 * @copydoc LazyLoadPlugin::getCanDisable()
	 */
	public function getCanDisable() {
		if (!parent::getCanDisable()) {
			return false;
		}

		if (Config::getVar('general', 'installed') && $this->getEnabled()) {
			try {
				$requiredRoles = $this->getService()->getRequiredRoleIds();
				if (!empty($requiredRoles)) {
					return false;
				}
			} catch (Exception $e) {
				// Allow disabling if database/settings are unavailable for recovery
				return true;
			}
		}

		return true;
	}

	/**
	 * @copydoc Plugin::getDisplayName()
	 */
	public function getDisplayName() {
		return __('plugins.generic.twoFactorAuthentication.name');
	}

	/**
	 * @copydoc Plugin::getDescription()
	 */
	public function getDescription() {
		return __('plugins.generic.twoFactorAuthentication.description');
	}

	/**
	 * @copydoc Plugin::getInstallMigration()
	 */
	public function getInstallMigration() {
		$this->import('classes.migration.TwoFactorAuthenticationSchemaMigration');
		return new TwoFactorAuthenticationSchemaMigration();
	}

	/**
	 * @copydoc Plugin::getInstallEmailTemplatesFile()
	 */
	public function getInstallEmailTemplatesFile() {
		return $this->getPluginPath() . '/emailTemplates.xml';
	}

	/**
	 * Ensure database tables and email templates are installed when the plugin
	 * is enabled via the Plugin Grid (supports manual filesystem deployment).
	 *
	 * @param string $hookName
	 * @param array $args
	 * @return boolean
	 */
	public function handlePluginGridAction($hookName, $args) {
		$action = isset($args[0]) ? $args[0] : null;
		$plugin = isset($args[4]) ? $args[4] : null;

		if ($action === 'enable' && $plugin instanceof self) {
			$this->ensureInstalled();
		}

		return false;
	}

	/**
	 * Idempotently ensure plugin database schema, default settings, and email
	 * templates exist in the database.
	 *
	 * @return void
	 */
	public function ensureInstalled() {
		$migration = $this->getInstallMigration();
		if ($migration) {
			$migration->up();
		}

		$dao = $this->_registerDao();
		$dao->initializeDefaultSettings(array(
			'required_roles' => json_encode(array()),
			'trusted_browser_duration' => (string) self::DEFAULT_TRUSTED_BROWSER_DAYS,
			'custom_duration_days' => (string) self::DEFAULT_TRUSTED_BROWSER_DAYS,
			'disable_trusted_browser_for_admins' => '0',
			'enable_email_otp' => '1',
			'require_totp_for_admins' => '1',
			'allow_api_token_for_2fa_users' => '0',
			'max_attempts' => (string) self::DEFAULT_MAX_ATTEMPTS,
			'lockout_window_minutes' => (string) self::DEFAULT_LOCKOUT_WINDOW_MINUTES,
		));

		$this->_ensureEmailTemplatesInstalled();
	}

	/**
	 * Ensure plugin email templates are present in email_templates_default
	 * for all installed site locales.
	 *
	 * @return void
	 */
	protected function _ensureEmailTemplatesInstalled() {
		$siteDao = DAORegistry::getDAO('SiteDAO'); /** @var SiteDAO $siteDao */
		$emailTemplateDao = DAORegistry::getDAO('EmailTemplateDAO'); /** @var EmailTemplateDAO $emailTemplateDao */
		$site = $siteDao->getSite();
		if (!$site) {
			return;
		}

		$emailTemplateLocales = array();
		foreach ($site->getInstalledLocales() as $locale) {
			$emailFile = $this->getPluginPath() . '/locale/' . $locale . '/emails.po';
			if (!file_exists($emailFile)) {
				continue;
			}
			AppLocale::registerLocaleFile($locale, $emailFile);
			$emailTemplateLocales[] = $locale;
		}

		if (empty($emailTemplateLocales)) {
			return;
		}

		// Install only missing default email templates and locale data.
		$existingKeys = array();
		$dao = $this->_registerDao();
		foreach ($this->getEmailTemplateKeys() as $emailKey) {
			if ($dao->emailTemplateDefaultExists($emailKey)) {
				$existingKeys[$emailKey] = true;
			}
		}

		if (count($existingKeys) < count($this->getEmailTemplateKeys())) {
			$emailTemplateDao->installEmailTemplates(
				$this->getInstallEmailTemplatesFile(),
				$emailTemplateLocales,
				false,
				null,
				true
			);
		}
	}

	/**
	 * Return all email template keys managed by this plugin.
	 *
	 * @return array
	 */
	public function getEmailTemplateKeys() {
		return array(
			self::EMAIL_KEY_BACKUP_CODE_USED,
			self::EMAIL_KEY_BACKUP_CODES_REGENERATED,
			self::EMAIL_KEY_ENABLED,
			self::EMAIL_KEY_DISABLED,
			self::EMAIL_KEY_TRUSTED_BROWSER_ADDED,
			self::EMAIL_KEY_TRUSTED_BROWSER_REVOKED,
			self::EMAIL_KEY_ADMIN_RESET,
			self::EMAIL_KEY_OTP_CODE,
		);
	}

	/**
	 * Clean up 2FA records of the merged-out user account to prevent orphaned
	 * records or credential carryover across distinct accounts.
	 *
	 * @param string $hookName
	 * @param array $args
	 * @return boolean
	 */
	public function handleMergeUsers($hookName, $args) {
		$oldUserId = isset($args[0]) ? (int) $args[0] : 0;
		if ($oldUserId > 0) {
			$dao = $this->_registerDao();
			$dao->deleteAllUserData($oldUserId);
		}
		return false;
	}

	/**
	 * @copydoc Plugin::getActions()
	 */
	public function getActions($request, $actionArgs) {
		$router = $request->getRouter();
		import('lib.pkp.classes.linkAction.request.AjaxModal');
		return array_merge(
			$this->getEnabled() ? array(
				new LinkAction(
					'settings',
					new AjaxModal(
						$router->url($request, null, null, 'manage', null, array('verb' => 'settings', 'plugin' => $this->getName(), 'category' => 'generic')),
						$this->getDisplayName()
					),
					__('manager.plugins.settings'),
					null
				),
			) : array(),
			parent::getActions($request, $actionArgs)
		);
	}

	/**
	 * @copydoc Plugin::manage()
	 */
	public function manage($args, $request) {
		if (!Validation::isSiteAdmin()) {
			return new JSONMessage(false, __('user.authorization.accessDenied'));
		}

		switch ($request->getUserVar('verb')) {
			case 'settings':
				AppLocale::requireComponents(LOCALE_COMPONENT_PKP_USER, LOCALE_COMPONENT_PKP_MANAGER, LOCALE_COMPONENT_APP_COMMON);

				$service = $this->getService();
				$settings = $service->getGlobalSettings();
				$stats = $service->getAdminDashboardStats();
				$session = SessionManager::getManager()->getUserSession();

				$this->import('controllers.admin.TwoFactorAdminHandler');
				TwoFactorAdminHandler::setPlugin($this);
				$adminHandler = new TwoFactorAdminHandler();
				$userManagementHtml = $adminHandler->renderUserManagementHtml($request, '', 'all', 1);

				$componentName = 'plugins.generic.twoFactorAuthentication.controllers.admin.TwoFactorAdminHandler';
				$dispatcher = $request->getDispatcher();

				$templateMgr = TemplateManager::getManager($request);
				$templateMgr->assign(array(
					'tfaSettings' => $settings,
					'tfaStats' => $stats,
					'tfaAllRoles' => Application::getRoleNames(false),
					'tfaPresetDurations' => TrustedBrowserService::PRESET_DURATIONS,
					'tfaAdminSaveUrl' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'saveSettings'),
					'tfaAdminGenerateKeyUrl' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'generateEncryptionKey'),
					'tfaAdminCsrfToken' => $session->getCSRFToken(),
					'tfaUserManagementHtml' => $userManagementHtml,
				));

				return new JSONMessage(true, $templateMgr->fetch($this->getTemplateResource('settings.tpl')));
		}

		return parent::manage($args, $request);
	}
}
