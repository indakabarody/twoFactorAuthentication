<?php

/**
 * @file plugins/generic/twoFactorAuthentication/tools/emergencyDisable.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @brief Server-side CLI emergency recovery tool to disable the Two-Factor Authentication
 *  plugin without deleting any user 2FA secrets, backup codes, or settings.
 *
 * Usage (from OJS root directory):
 *   php plugins/generic/twoFactorAuthentication/tools/emergencyDisable.php --confirm
 */

if (PHP_SAPI !== 'cli') {
	http_response_code(403);
	echo "This emergency recovery tool may only be executed via CLI.\n";
	exit(1);
}

$confirmed = in_array('--confirm', $argv, true);
if (!$confirmed) {
	echo "Two-Factor Authentication Emergency Disable Tool\n";
	echo "------------------------------------------------\n";
	echo "This tool disables the twoFactorAuthentication plugin at the site level\n";
	echo "without deleting any user 2FA enrollments, backup codes, or settings.\n\n";
	echo "To proceed, run with explicit confirmation:\n";
	echo "  php plugins/generic/twoFactorAuthentication/tools/emergencyDisable.php --confirm\n";
	exit(1);
}

$ojsRoot = dirname(dirname(dirname(dirname(__DIR__))));
$bootstrap = $ojsRoot . '/tools/bootstrap.inc.php';
if (!file_exists($bootstrap)) {
	fwrite(STDERR, "Error: Could not locate OJS bootstrap at {$bootstrap}\n");
	exit(1);
}

require_once($bootstrap);

use Illuminate\Database\Capsule\Manager as Capsule;

try {
	$updated = Capsule::table('plugin_settings')
		->where('plugin_name', 'twofactorauthenticationplugin')
		->where('context_id', 0)
		->where('setting_name', 'enabled')
		->update(array('setting_value' => '0'));

	if ($updated === 0) {
		Capsule::table('plugin_settings')->updateOrInsert(
			array(
				'plugin_name' => 'twofactorauthenticationplugin',
				'context_id' => 0,
				'setting_name' => 'enabled',
			),
			array(
				'setting_value' => '0',
				'setting_type' => 'bool',
			)
		);
	}

	$operator = function_exists('posix_getpwuid') && function_exists('posix_geteuid')
		? (posix_getpwuid(posix_geteuid())['name'] ?? 'cli')
		: (getenv('USER') ?: 'cli');
	$timestamp = Core::getCurrentDate();
	$logMsg = sprintf(
		'[TwoFactorAuthentication] EMERGENCY DISABLE executed via CLI by "%s" at %s (2FA database records preserved).',
		$operator,
		$timestamp
	);
	error_log($logMsg);

	echo $logMsg . "\n";
	echo "Plugin disabled. Clear OJS cache/fc-pluginSettings-* if needed.\n";
	exit(0);
} catch (Exception $e) {
	fwrite(STDERR, 'Error disabling plugin: ' . $e->getMessage() . "\n");
	exit(1);
}
