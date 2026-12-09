<?php

/**
 * @file plugins/generic/twoFactorAuthentication/controllers/admin/TwoFactorAdminHandler.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TwoFactorAdminHandler
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Site Administrator AJAX component handler for global 2FA policy settings
 *  and user 2FA status management.
 */

import('classes.handler.Handler');
import('lib.pkp.classes.core.JSONMessage');

class TwoFactorAdminHandler extends Handler {

	/** @var int Default users per page in admin management table */
	const PAGE_SIZE = 20;

	/** @var TwoFactorAuthenticationPlugin|null */
	protected static $_plugin = null;

	/**
	 * Constructor.
	 */
	public function __construct() {
		parent::__construct();
		$this->addRoleAssignment(
			array(ROLE_ID_SITE_ADMIN),
			array('saveSettings', 'fetchUsers', 'resetUser', 'revokeUserDevices', 'generateEncryptionKey')
		);
	}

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
		import('lib.pkp.classes.security.authorization.PKPSiteAccessPolicy');
		$this->addPolicy(new PKPSiteAccessPolicy($request, null, $roleAssignments));

		import('lib.pkp.classes.security.authorization.RoleBasedHandlerOperationPolicy');
		$this->addPolicy(new RoleBasedHandlerOperationPolicy(
			$request,
			array(ROLE_ID_SITE_ADMIN),
			array('saveSettings', 'fetchUsers', 'resetUser', 'revokeUserDevices', 'generateEncryptionKey')
		));

		return parent::authorize($request, $args, $roleAssignments);
	}

	/**
	 * Site Administrator action: Generate and save a secure server-side encryption key
	 * inside OJS files_dir (outside the database) without manually editing config.inc.php.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function generateEncryptionKey($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return new JSONMessage(false, __('plugins.generic.twoFactorAuthentication.error.invalidCsrf'));
		}

		$service = $this->_getPlugin()->getService();
		$encService = $service->getEncryptionService();
		$keyStatus = $encService->getKeyStatus();

		// Prevent overwriting an active key when users already have encrypted 2FA secrets
		if ($keyStatus['configured'] && !$keyStatus['isFallback'] && $service->getDao()->countEnabledUsers() > 0) {
			return new JSONMessage(false, __('plugins.generic.twoFactorAuthentication.error.encryptionKeyAlreadyActive'));
		}

		$customKey = trim((string) $request->getUserVar('customEncryptionKey'));
		$result = $encService->saveKeyToServerFile($customKey !== '' ? $customKey : null);
		if (!$result['success']) {
			return new JSONMessage(false, __($result['error']));
		}

		$notificationMgr = new NotificationManager();
		$notificationMgr->createTrivialNotification(
			$request->getUser()->getId(),
			NOTIFICATION_TYPE_SUCCESS,
			array('contents' => __('plugins.generic.twoFactorAuthentication.admin.encryptionGeneratedSuccess'))
		);

		$json = new JSONMessage(true, __('plugins.generic.twoFactorAuthentication.admin.encryptionReadyNotice'));
		$json->setAdditionalAttributes(array(
			'message' => __('plugins.generic.twoFactorAuthentication.admin.encryptionGeneratedSuccess'),
		));
		return $json;
	}

	/**
	 * Save global sitewide 2FA policy settings.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function saveSettings($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return new JSONMessage(false, __('plugins.generic.twoFactorAuthentication.error.invalidCsrf'));
		}

		$service = $this->_getPlugin()->getService();
		$requiredRoles = $request->getUserVar('requiredRoles');
		if (!is_array($requiredRoles)) {
			$requiredRoles = array();
		}

		$trustedDuration = (string) $request->getUserVar('trustedBrowserDuration');
		$customDays = (int) $request->getUserVar('customDurationDays');
		$disableTrustedForAdmins = ($request->getUserVar('disableTrustedBrowserForAdmins') == '1');
		$enableEmailOtp = ($request->getUserVar('enableEmailOtp') == '1');
		$requireTotpForAdmins = ($request->getUserVar('requireTotpForAdmins') == '1');
		$allowApiTokenFor2faUsers = ($request->getUserVar('allowApiTokenFor2faUsers') == '1');
		$maxAttempts = (int) $request->getUserVar('maxAttempts');
		$lockoutWindow = (int) $request->getUserVar('lockoutWindowMinutes');
		$issuerName = (string) $request->getUserVar('issuerName');

		$result = $service->saveGlobalSettings(
			$requiredRoles,
			$trustedDuration,
			$customDays,
			$maxAttempts,
			$lockoutWindow,
			$issuerName,
			$disableTrustedForAdmins,
			$enableEmailOtp,
			$requireTotpForAdmins,
			$allowApiTokenFor2faUsers
		);

		if (!$result['success']) {
			return new JSONMessage(false, __($result['error']));
		}

		$stats = $service->getAdminDashboardStats();
		$notificationMgr = new NotificationManager();
		$notificationMgr->createTrivialNotification(
			$request->getUser()->getId(),
			NOTIFICATION_TYPE_SUCCESS,
			array('contents' => __('plugins.generic.twoFactorAuthentication.settings.saved'))
		);

		$json = new JSONMessage(true, $this->_fetchUserManagementHtml($request, '', 'all', 1));
		$json->setAdditionalAttributes(array(
			'message' => __('plugins.generic.twoFactorAuthentication.settings.saved'),
			'enabledCount' => (int) $stats['enabledCount'],
			'requiredUnenrolledCount' => (int) $stats['requiredUnenrolledCount'],
		));
		return $json;
	}

	/**
	 * Fetch filtered/searched/paginated user 2FA status list HTML.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function fetchUsers($args, $request) {
		$search = trim((string) $request->getUserVar('search'));
		$statusFilter = (string) $request->getUserVar('statusFilter');
		if (!in_array($statusFilter, array('all', 'enabled', 'disabled', 'required_unenrolled'), true)) {
			$statusFilter = 'all';
		}
		$page = max(1, (int) $request->getUserVar('page'));

		$stats = $this->_getPlugin()->getService()->getAdminDashboardStats();
		$json = new JSONMessage(true, $this->_fetchUserManagementHtml($request, $search, $statusFilter, $page));
		$json->setAdditionalAttributes(array(
			'enabledCount' => (int) $stats['enabledCount'],
			'requiredUnenrolledCount' => (int) $stats['requiredUnenrolledCount'],
		));
		return $json;
	}

	/**
	 * Administrator action: Reset a target user's 2FA configuration.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function resetUser($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return new JSONMessage(false, __('plugins.generic.twoFactorAuthentication.error.invalidCsrf'));
		}

		$targetUserId = (int) $request->getUserVar('targetUserId');
		$service = $this->_getPlugin()->getService();
		$result = $service->adminResetUserTwoFactor($targetUserId, $request);

		if (!$result['success']) {
			return new JSONMessage(false, __($result['error']));
		}

		$search = trim((string) $request->getUserVar('search'));
		$statusFilter = (string) $request->getUserVar('statusFilter');
		if (!in_array($statusFilter, array('all', 'enabled', 'disabled', 'required_unenrolled'), true)) {
			$statusFilter = 'all';
		}
		$page = max(1, (int) $request->getUserVar('page'));

		$stats = $service->getAdminDashboardStats();
		$json = new JSONMessage(
			true,
			$this->_fetchUserManagementHtml(
				$request,
				$search,
				$statusFilter,
				$page,
				'plugins.generic.twoFactorAuthentication.admin.resetSuccess'
			)
		);
		$json->setAdditionalAttributes(array(
			'enabledCount' => (int) $stats['enabledCount'],
			'requiredUnenrolledCount' => (int) $stats['requiredUnenrolledCount'],
		));
		return $json;
	}

	/**
	 * Administrator action: Revoke all trusted browsers for a target user.
	 *
	 * @param array $args
	 * @param PKPRequest $request
	 * @return JSONMessage
	 */
	public function revokeUserDevices($args, $request) {
		if (!$request->isPost() || !$request->checkCSRF()) {
			return new JSONMessage(false, __('plugins.generic.twoFactorAuthentication.error.invalidCsrf'));
		}

		$targetUserId = (int) $request->getUserVar('targetUserId');
		$service = $this->_getPlugin()->getService();
		$result = $service->adminRevokeUserTrustedBrowsers($targetUserId, $request);

		if (!$result['success']) {
			return new JSONMessage(false, __($result['error']));
		}

		$search = trim((string) $request->getUserVar('search'));
		$statusFilter = (string) $request->getUserVar('statusFilter');
		if (!in_array($statusFilter, array('all', 'enabled', 'disabled', 'required_unenrolled'), true)) {
			$statusFilter = 'all';
		}
		$page = max(1, (int) $request->getUserVar('page'));

		$stats = $service->getAdminDashboardStats();
		$json = new JSONMessage(
			true,
			$this->_fetchUserManagementHtml(
				$request,
				$search,
				$statusFilter,
				$page,
				'plugins.generic.twoFactorAuthentication.admin.revokeDevicesSuccess'
			)
		);
		$json->setAdditionalAttributes(array(
			'enabledCount' => (int) $stats['enabledCount'],
			'requiredUnenrolledCount' => (int) $stats['requiredUnenrolledCount'],
		));
		return $json;
	}

	/**
	 * Render the admin/userManagement.tpl partial with search, filter, and pagination state.
	 *
	 * @param PKPRequest $request
	 * @param string $search
	 * @param string $statusFilter
	 * @param int $page
	 * @param string|null $feedbackKey
	 * @return string Rendered HTML
	 */
	public function renderUserManagementHtml($request, $search = '', $statusFilter = 'all', $page = 1, $feedbackKey = null) {
		return $this->_fetchUserManagementHtml($request, $search, $statusFilter, $page, $feedbackKey);
	}

	/**
	 * Internal renderer for admin/userManagement.tpl.
	 *
	 * @param PKPRequest $request
	 * @param string $search
	 * @param string $statusFilter
	 * @param int $page
	 * @param string|null $feedbackKey
	 * @return string
	 */
	protected function _fetchUserManagementHtml($request, $search, $statusFilter, $page, $feedbackKey = null) {
		AppLocale::requireComponents(LOCALE_COMPONENT_PKP_USER, LOCALE_COMPONENT_PKP_MANAGER, LOCALE_COMPONENT_APP_COMMON);

		$plugin = $this->_getPlugin();
		$service = $plugin->getService();
		$requiredRoles = $service->getRequiredRoleIds();

		$offset = ($page - 1) * self::PAGE_SIZE;
		$results = $service->getDao()->searchUsersWithStatus(
			$search,
			$statusFilter,
			$requiredRoles,
			self::PAGE_SIZE,
			$offset
		);

		$total = (int) $results['total'];
		$totalPages = max(1, (int) ceil($total / self::PAGE_SIZE));
		$session = SessionManager::getManager()->getUserSession();

		$roleNamesMap = Application::getRoleNames(false);
		$translatedRoleMap = array();
		foreach ($roleNamesMap as $rid => $localeKey) {
			$translatedRoleMap[$rid] = __($localeKey);
		}

		$items = $results['items'];
		foreach ($items as $idx => $item) {
			$labels = array();
			foreach ($item['role_ids'] as $rid) {
				if (isset($translatedRoleMap[$rid])) {
					$labels[] = $translatedRoleMap[$rid];
				}
			}
			$items[$idx]['role_labels'] = implode(', ', $labels);
		}

		$componentName = 'plugins.generic.twoFactorAuthentication.controllers.admin.TwoFactorAdminHandler';
		$dispatcher = $request->getDispatcher();

		$templateMgr = TemplateManager::getManager($request);
		$templateMgr->assign(array(
			'tfaAdminUsers' => $items,
			'tfaAdminTotalUsers' => $total,
			'tfaAdminPage' => $page,
			'tfaAdminTotalPages' => $totalPages,
			'tfaAdminSearch' => $search,
			'tfaAdminStatusFilter' => $statusFilter,
			'tfaAdminFeedback' => $feedbackKey,
			'tfaAdminCsrfToken' => $session->getCSRFToken(),
			'tfaAdminUrls' => array(
				'fetchUsers' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'fetchUsers'),
				'resetUser' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'resetUser'),
				'revokeUserDevices' => $dispatcher->url($request, ROUTE_COMPONENT, null, $componentName, 'revokeUserDevices'),
			),
		));

		return $templateMgr->fetch($plugin->getTemplateResource('admin/userManagement.tpl'));
	}
}
