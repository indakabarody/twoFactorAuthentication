<?php

/**
 * @file plugins/generic/twoFactorAuthentication/tools/uninstall.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TwoFactorAuthenticationUninstallTool
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief CLI tool to cleanly uninstall the Two-Factor Authentication plugin database tables,
 *  email templates, and plugin settings from OJS 3.3.
 *
 * Usage (from OJS root directory):
 *   php plugins/generic/twoFactorAuthentication/tools/uninstall.php --confirm
 */

$ojsRoot = dirname(dirname(dirname(dirname(dirname(__FILE__)))));
$bootstrapFile = $ojsRoot . '/tools/bootstrap.inc.php';
if (!file_exists($bootstrapFile)) {
	fwrite(STDERR, "Error: Could not locate OJS tools/bootstrap.inc.php at {$bootstrapFile}\n");
	exit(1);
}

require($bootstrapFile);

use Illuminate\Database\Capsule\Manager as Capsule;

class TwoFactorAuthenticationUninstallTool extends CommandLineTool {

	/** @var boolean Whether --confirm flag was passed */
	var $_confirmed = false;

	/**
	 * Constructor.
	 *
	 * @param array $argv
	 */
	public function __construct($argv = array()) {
		parent::__construct($argv);
		$this->_confirmed = in_array('--confirm', $this->argv, true);
	}

	/**
	 * Print CLI usage instructions.
	 *
	 * @return void
	 */
	public function usage() {
		echo "Uninstall Two-Factor Authentication plugin tables, settings, and email templates.\n"
			. "Usage: php plugins/generic/twoFactorAuthentication/tools/uninstall.php --confirm\n";
	}

	/**
	 * Execute the uninstall cleanup.
	 *
	 * @return void
	 */
	public function execute() {
		if (!$this->_confirmed) {
			$this->usage();
			echo "\nAborted: Pass --confirm to permanently drop all Two-Factor Authentication tables and data.\n";
			exit(1);
		}

		require_once(dirname(dirname(__FILE__)) . '/classes/migration/TwoFactorAuthenticationSchemaMigration.inc.php');
		$migration = new TwoFactorAuthenticationSchemaMigration();
		$migration->down();
		echo "Dropped Two-Factor Authentication database tables.\n";

		$emailKeys = array(
			'TFA_BACKUP_CODE_USED',
			'TFA_BACKUP_CODES_REGENERATED',
			'TFA_ENABLED',
			'TFA_DISABLED',
			'TFA_TRUSTED_BROWSER_ADDED',
			'TFA_TRUSTED_BROWSER_REVOKED',
			'TFA_ADMIN_RESET',
		);

		Capsule::table('email_templates_default_data')->whereIn('email_key', $emailKeys)->delete();
		Capsule::table('email_templates_default')->whereIn('email_key', $emailKeys)->delete();
		Capsule::table('email_templates')->whereIn('email_key', $emailKeys)->delete();
		echo "Removed Two-Factor Authentication email templates.\n";

		Capsule::table('plugin_settings')->where('plugin_name', 'twofactorauthenticationplugin')->delete();
		$versionDao = DAORegistry::getDAO('VersionDAO'); /** @var VersionDAO $versionDao */
		$versionDao->disableVersion('plugins.generic', 'twoFactorAuthentication');
		echo "Cleared plugin settings and disabled plugin version entry.\n";
		echo "Uninstall complete. You may now remove the plugins/generic/twoFactorAuthentication directory.\n";
	}
}

$tool = new TwoFactorAuthenticationUninstallTool(isset($argv) ? $argv : array());
$tool->execute();
