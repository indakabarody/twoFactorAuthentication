<?php

/**
 * @file plugins/generic/twoFactorAuthentication/classes/migration/TwoFactorAuthenticationSchemaMigration.inc.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class TwoFactorAuthenticationSchemaMigration
 * @ingroup plugins_generic_twoFactorAuthentication
 *
 * @brief Database schema migration for the Two-Factor Authentication plugin.
 */

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Capsule\Manager as Capsule;

class TwoFactorAuthenticationSchemaMigration extends Migration {

	/**
	 * Run the migrations idempotently.
	 *
	 * @return void
	 */
	public function up() {
		$supportsUserForeignKey = $this->_supportsUserForeignKey();

		if (!Capsule::schema()->hasTable('user_two_factor_auth')) {
			Capsule::schema()->create('user_two_factor_auth', function (Blueprint $table) use ($supportsUserForeignKey) {
				$table->bigInteger('user_id');
				$table->text('secret_encrypted');
				$table->string('preferred_method', 16)->default('totp');
				$table->smallInteger('is_enabled')->default(0);
				$table->datetime('enrollment_verified_at')->nullable();
				$table->datetime('enabled_at')->nullable();
				$table->bigInteger('last_used_time_step')->nullable();
				$table->datetime('created_at');
				$table->datetime('updated_at');

				$table->primary('user_id', 'user_tfa_auth_pkey');
				$table->index(array('is_enabled'), 'user_tfa_auth_is_enabled');

				if ($supportsUserForeignKey) {
					$table->foreign('user_id', 'user_tfa_auth_user_id_fk')
						->references('user_id')
						->on('users')
						->onDelete('cascade');
				}
			});
		} elseif (!Capsule::schema()->hasColumn('user_two_factor_auth', 'preferred_method')) {
			Capsule::schema()->table('user_two_factor_auth', function (Blueprint $table) {
				$table->string('preferred_method', 16)->default('totp')->after('secret_encrypted');
			});
		}

		if (!Capsule::schema()->hasTable('user_two_factor_backup_codes')) {
			Capsule::schema()->create('user_two_factor_backup_codes', function (Blueprint $table) use ($supportsUserForeignKey) {
				$table->bigInteger('backup_code_id')->autoIncrement();
				$table->bigInteger('user_id');
				$table->string('code_hash', 255);
				$table->datetime('used_at')->nullable();
				$table->datetime('created_at');

				$table->index(array('user_id'), 'user_tfa_backup_user_id');
				$table->index(array('user_id', 'used_at'), 'user_tfa_backup_user_used');

				if ($supportsUserForeignKey) {
					$table->foreign('user_id', 'user_tfa_backup_user_id_fk')
						->references('user_id')
						->on('users')
						->onDelete('cascade');
				}
			});
		}

		if (!Capsule::schema()->hasTable('user_two_factor_trusted_devices')) {
			Capsule::schema()->create('user_two_factor_trusted_devices', function (Blueprint $table) use ($supportsUserForeignKey) {
				$table->bigInteger('trusted_device_id')->autoIncrement();
				$table->bigInteger('user_id');
				$table->string('selector', 64);
				$table->string('validator_hash', 128);
				$table->string('device_name', 255);
				$table->datetime('created_at');
				$table->datetime('expires_at');
				$table->datetime('last_used_at')->nullable();

				$table->unique(array('selector'), 'user_tfa_trusted_selector_uniq');
				$table->index(array('user_id'), 'user_tfa_trusted_user_id');
				$table->index(array('expires_at'), 'user_tfa_trusted_expires_at');
				$table->index(array('user_id', 'expires_at'), 'user_tfa_trusted_user_expires');

				if ($supportsUserForeignKey) {
					$table->foreign('user_id', 'user_tfa_trusted_user_id_fk')
						->references('user_id')
						->on('users')
						->onDelete('cascade');
				}
			});
		}

		if (!Capsule::schema()->hasTable('user_two_factor_attempts')) {
			Capsule::schema()->create('user_two_factor_attempts', function (Blueprint $table) use ($supportsUserForeignKey) {
				$table->bigInteger('attempt_id')->autoIncrement();
				$table->bigInteger('user_id')->nullable();
				$table->string('attempt_type', 32);
				$table->smallInteger('success')->default(0);
				$table->string('ip_address', 45);
				$table->datetime('created_at');

				$table->index(array('user_id'), 'user_tfa_attempts_user_id');
				$table->index(array('created_at'), 'user_tfa_attempts_created_at');
				$table->index(array('user_id', 'success', 'created_at'), 'user_tfa_attempts_user_rate');
				$table->index(array('ip_address', 'success', 'created_at'), 'user_tfa_attempts_ip_rate');

				if ($supportsUserForeignKey) {
					$table->foreign('user_id', 'user_tfa_attempts_user_id_fk')
						->references('user_id')
						->on('users')
						->onDelete('cascade');
				}
			});
		}

		if (!Capsule::schema()->hasTable('user_two_factor_email_codes')) {
			Capsule::schema()->create('user_two_factor_email_codes', function (Blueprint $table) use ($supportsUserForeignKey) {
				$table->bigInteger('email_code_id')->autoIncrement();
				$table->bigInteger('user_id');
				$table->string('code_hash', 64);
				$table->datetime('expires_at');
				$table->datetime('used_at')->nullable();
				$table->datetime('created_at');

				$table->index(array('user_id'), 'user_tfa_email_codes_user_id');
				$table->index(array('expires_at'), 'user_tfa_email_codes_expires');
				$table->index(array('user_id', 'used_at', 'expires_at'), 'user_tfa_email_codes_active');

				if ($supportsUserForeignKey) {
					$table->foreign('user_id', 'user_tfa_email_codes_user_id_fk')
						->references('user_id')
						->on('users')
						->onDelete('cascade');
				}
			});
		}

		if (!Capsule::schema()->hasTable('two_factor_settings')) {
			Capsule::schema()->create('two_factor_settings', function (Blueprint $table) {
				$table->string('setting_name', 255);
				$table->text('setting_value')->nullable();

				$table->primary('setting_name', 'two_factor_settings_pkey');
			});
		}
	}

	/**
	 * Reverse the migrations (used by uninstall tool or rollback).
	 *
	 * @return void
	 */
	public function down() {
		$tables = array(
			'user_two_factor_email_codes',
			'user_two_factor_attempts',
			'user_two_factor_trusted_devices',
			'user_two_factor_backup_codes',
			'user_two_factor_auth',
			'two_factor_settings',
		);

		foreach ($tables as $tableName) {
			if (Capsule::schema()->hasTable($tableName)) {
				Capsule::schema()->drop($tableName);
			}
		}
	}

	/**
	 * Check whether the users table supports InnoDB/SQL foreign key constraints.
	 * Legacy upgraded OJS MySQL databases may still use MyISAM for the users table,
	 * in which case adding an InnoDB foreign key would fail with MySQL errno 150.
	 *
	 * @return boolean
	 */
	protected function _supportsUserForeignKey() {
		try {
			$connection = Capsule::connection();
			$driver = $connection->getDriverName();

			if ($driver === 'pgsql') {
				return true;
			}

			if ($driver === 'mysql') {
				$result = $connection->select(
					'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?',
					array('users')
				);
				if (!empty($result) && isset($result[0]->ENGINE)) {
					return strtoupper((string) $result[0]->ENGINE) === 'INNODB';
				}
			}
		} catch (Exception $e) {
			return false;
		}

		return false;
	}
}
