<?php

/**
 * @defgroup plugins_generic_twoFactorAuthentication Two-Factor Authentication Plugin
 */

/**
 * @file plugins/generic/twoFactorAuthentication/index.php
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @ingroup plugins_generic_twoFactorAuthentication
 * @brief Wrapper for Two-Factor Authentication generic plugin.
 */

require_once('TwoFactorAuthenticationPlugin.inc.php');

return new TwoFactorAuthenticationPlugin();
