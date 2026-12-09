{**
 * plugins/generic/twoFactorAuthentication/templates/securitySettings.tpl
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * User Profile Security / Two-Factor Authentication settings tab.
 *}
<div id="tfaProfileContainer" class="tfa-backend-container">

	{if $tfaError}
		<div class="tfa-alert tfa-alert-error" role="alert">
			{translate key=$tfaError}
		</div>
	{/if}

	{if $tfaSuccess}
		<div class="tfa-alert tfa-alert-success" role="status">
			{translate key=$tfaSuccess}
		</div>
	{/if}

	{if !$tfaEncryptionConfigured}
		<div class="tfa-alert tfa-alert-warning" role="alert">
			{translate key="plugins.generic.twoFactorAuthentication.error.encryptionKeyMissing"}
		</div>
	{/if}

	{* One-time newly generated backup codes banner *}
	{if !empty($tfaNewBackupCodes)}
		<div class="tfa-section tfa-backup-panel">
			<h3>{translate key="plugins.generic.twoFactorAuthentication.backupCodes.title"}</h3>
			<p class="tfa-description">
				{translate key="plugins.generic.twoFactorAuthentication.backupCodes.oneTimeWarning"}
			</p>
			<ul class="tfa-backup-grid">
				{foreach from=$tfaNewBackupCodes item=code}
					<li class="tfa-backup-code"><code>{$code|escape}</code></li>
				{/foreach}
			</ul>
			<div class="tfa-actions">
				<form method="post" action="{$tfaUrls.downloadBackupCodes|escape}" class="tfa-inline-form">
					<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
					<button type="submit" class="pkp_button tfa-btn-inline">
						{translate key="plugins.generic.twoFactorAuthentication.backupCodes.downloadTxt"}
					</button>
				</form>
			</div>
		</div>
	{/if}

	{* Status overview *}
	<div class="tfa-section">
		<h3>{translate key="plugins.generic.twoFactorAuthentication.profile.status"}</h3>

		<dl class="tfa-status-list">
			<div class="tfa-status-row">
				<dt>{translate key="plugins.generic.twoFactorAuthentication.profile.statusLabel"}</dt>
				<dd>
					{if $tfaIsEnabled}
						<span class="tfa-badge tfa-badge-success">
							{translate key="plugins.generic.twoFactorAuthentication.status.enabled"}
						</span>
					{else}
						<span class="tfa-badge tfa-badge-neutral">
							{translate key="plugins.generic.twoFactorAuthentication.status.disabled"}
						</span>
					{/if}
					{if $tfaIsRequired}
						<span class="tfa-badge tfa-badge-info">
							{translate key="plugins.generic.twoFactorAuthentication.status.requiredByPolicy"}
						</span>
					{/if}
				</dd>
			</div>

			<div class="tfa-status-row">
				<dt>{translate key="plugins.generic.twoFactorAuthentication.profile.activationDate"}</dt>
				<dd>
					{if $tfaEnabledAt}
						{$tfaEnabledAt|escape}
					{else}
						{translate key="plugins.generic.twoFactorAuthentication.status.notActivated"}
					{/if}
				</dd>
			</div>

			<div class="tfa-status-row">
				<dt>{translate key="plugins.generic.twoFactorAuthentication.profile.activeMethod"}</dt>
				<dd>
					{if $tfaIsEnabled}
						{if $tfaMethod == 'email'}
							{translate key="plugins.generic.twoFactorAuthentication.profile.methodEmailOtp"}
						{else}
							{translate key="plugins.generic.twoFactorAuthentication.profile.authenticatorConfigured"}
						{/if}
					{else}
						{translate key="plugins.generic.twoFactorAuthentication.profile.authenticatorNotConfigured"}
					{/if}
				</dd>
			</div>

			<div class="tfa-status-row">
				<dt>{translate key="plugins.generic.twoFactorAuthentication.profile.remainingBackupCodes"}</dt>
				<dd>
					{if $tfaIsEnabled}
						<strong>{$tfaRemainingBackupCodes|escape}</strong> / 10
					{else}
						&mdash;
					{/if}
				</dd>
			</div>
		</dl>
	</div>

	{* Interactive Enrollment or Reconfiguration Setup Panel *}
	{if ($tfaActiveMode == 'enroll' || $tfaActiveMode == 'reconfigure') && $tfaSetupData}
		<div class="tfa-section tfa-setup-panel">
			<h3>
				{if $tfaActiveMode == 'reconfigure'}
					{translate key="plugins.generic.twoFactorAuthentication.profile.reconfigureTitle"}
				{else}
					{translate key="plugins.generic.twoFactorAuthentication.setup.title"}
				{/if}
			</h3>

			<p class="tfa-description">
				{translate key="plugins.generic.twoFactorAuthentication.setup.scanQrCode"}
			</p>

			<div class="tfa-qr-wrapper">
				<div class="tfa-qr-box">
					{$tfaSetupData.qrSvg}
				</div>
			</div>

			<div class="tfa-manual-secret">
				<span class="tfa-manual-secret-label">
					{translate key="plugins.generic.twoFactorAuthentication.setup.manualSecret"}:
				</span>
				<code class="tfa-secret-code">{$tfaSetupData.formattedSecret|escape}</code>
				<p class="tfa-help">
					{translate key="plugins.generic.twoFactorAuthentication.setup.manualSecretHelp"}
				</p>
			</div>

			<form
				class="pkp_form tfa-ajax-form"
				method="post"
				action="{if $tfaActiveMode == 'reconfigure'}{$tfaUrls.completeReconfigure|escape}{else}{$tfaUrls.completeEnroll|escape}{/if}"
			>
				<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
				<div class="tfa-field">
					<label for="tfaProfileSetupCode">
						{translate key="plugins.generic.twoFactorAuthentication.setup.otpInputLabel"}
					</label>
					<input
						type="text"
						name="tfaCode"
						id="tfaProfileSetupCode"
						class="tfa-code-input"
						autocomplete="one-time-code"
						inputmode="numeric"
						maxlength="8"
						placeholder="000000"
						required
					/>
				</div>
				<div class="tfa-actions">
					<button type="submit" class="pkp_button pkp_button_primary">
						{translate key="plugins.generic.twoFactorAuthentication.setup.verifyAndEnable"}
					</button>
					<button type="button" class="pkp_button tfa-reload-btn" data-url="{$tfaUrls.security|escape}">
						{translate key="common.cancel"}
					</button>
				</div>
			</form>
		</div>
	{elseif !$tfaIsEnabled}
		{* Enable 2FA CTA *}
		<div class="tfa-section">
			<p class="tfa-description">
				{translate key="plugins.generic.twoFactorAuthentication.profile.enableDescription"}
			</p>
			<div class="tfa-action-buttons">
				<form class="pkp_form tfa-ajax-form tfa-inline-form" method="post" action="{$tfaUrls.startEnroll|escape}">
					<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
					<button type="submit" class="pkp_button pkp_button_primary"{if !$tfaEncryptionConfigured} disabled="disabled"{/if}>
						{translate key="plugins.generic.twoFactorAuthentication.profile.enable"}
					</button>
				</form>
				{if $tfaAllowEmailOtp}
					<form class="pkp_form tfa-ajax-form tfa-inline-form" method="post" action="{$tfaUrls.enableEmailOtp|escape}">
						<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
						<button type="submit" class="pkp_button"{if !$tfaEncryptionConfigured} disabled="disabled"{/if}>
							{translate key="plugins.generic.twoFactorAuthentication.profile.enableEmailOtp"}
						</button>
					</form>
				{/if}
			</div>
		</div>
	{else}
		{* Actions for Enabled 2FA: Regenerate Codes, Reconfigure Authenticator, Disable 2FA *}
		<div class="tfa-section">
			<h3>{translate key="plugins.generic.twoFactorAuthentication.profile.manageActions"}</h3>

			<div class="tfa-action-buttons">
				<button type="button" class="pkp_button tfa-toggle-panel" data-target="#tfaPanelRegenerate">
					{translate key="plugins.generic.twoFactorAuthentication.profile.regenerateCodes"}
				</button>
				<button type="button" class="pkp_button tfa-toggle-panel" data-target="#tfaPanelReconfigure">
					{if $tfaMethod == 'email'}
						{translate key="plugins.generic.twoFactorAuthentication.profile.switchToTotp"}
					{else}
						{translate key="plugins.generic.twoFactorAuthentication.profile.reconfigure"}
					{/if}
				</button>
				{if !$tfaIsRequired}
					<button type="button" class="pkp_button pkp_button_offset tfa-toggle-panel" data-target="#tfaPanelDisable">
						{translate key="plugins.generic.twoFactorAuthentication.profile.disable"}
					</button>
				{/if}
			</div>

			{if $tfaIsRequired}
				<p class="tfa-help">
					{translate key="plugins.generic.twoFactorAuthentication.profile.requiredCannotDisable"}
				</p>
			{/if}

			{* Panel: Regenerate Backup Codes *}
			<div id="tfaPanelRegenerate" class="tfa-collapsible-panel{if $tfaOpenPanel != 'regenerate'} tfa-hidden{/if}">
				<h4>{translate key="plugins.generic.twoFactorAuthentication.profile.regenerateCodes"}</h4>
				<p class="tfa-description">
					{translate key="plugins.generic.twoFactorAuthentication.profile.regenerateWarning"}
				</p>
				{if $tfaMethod == 'email'}
					<div class="tfa-email-reauth-bar">
						<span class="tfa-email-reauth-hint">{translate key="plugins.generic.twoFactorAuthentication.profile.emailReauthHint"}</span>
						<form class="pkp_form tfa-ajax-form tfa-inline-form" method="post" action="{$tfaUrls.sendReauthEmailCode|escape}">
							<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
							<input type="hidden" name="openPanel" value="regenerate" />
							<button type="submit" class="pkp_button">
								{translate key="plugins.generic.twoFactorAuthentication.profile.sendEmailCode"}
							</button>
						</form>
					</div>
				{/if}
				<form class="pkp_form tfa-ajax-form" method="post" action="{$tfaUrls.regenerateCodes|escape}">
					<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
					<div class="tfa-field-grid">
						<div class="tfa-field">
							<label for="tfaRegenPassword">{translate key="plugins.generic.twoFactorAuthentication.reauth.passwordLabel"}</label>
							<input type="password" name="currentPassword" id="tfaRegenPassword" autocomplete="current-password" required />
						</div>
						<div class="tfa-field">
							<label for="tfaRegenOtp">
								{if $tfaMethod == 'email'}
									{translate key="plugins.generic.twoFactorAuthentication.profile.currentEmailOtp"}
								{else}
									{translate key="plugins.generic.twoFactorAuthentication.reauth.otpLabel"}
								{/if}
							</label>
							<input type="text" name="currentOtp" id="tfaRegenOtp" class="tfa-code-input" inputmode="numeric" maxlength="8" placeholder="000000" required />
						</div>
					</div>
					<div class="tfa-actions">
						<button type="submit" class="pkp_button pkp_button_primary">
							{translate key="plugins.generic.twoFactorAuthentication.profile.regenerateCodes"}
						</button>
					</div>
				</form>
			</div>

			{* Panel: Reconfigure Authenticator / Switch to TOTP *}
			<div id="tfaPanelReconfigure" class="tfa-collapsible-panel{if $tfaOpenPanel != 'reconfigure'} tfa-hidden{/if}">
				<h4>
					{if $tfaMethod == 'email'}
						{translate key="plugins.generic.twoFactorAuthentication.profile.switchToTotp"}
					{else}
						{translate key="plugins.generic.twoFactorAuthentication.profile.reconfigure"}
					{/if}
				</h4>
				<p class="tfa-description">
					{translate key="plugins.generic.twoFactorAuthentication.profile.reconfigureWarning"}
				</p>
				{if $tfaMethod == 'email'}
					<div class="tfa-email-reauth-bar">
						<span class="tfa-email-reauth-hint">{translate key="plugins.generic.twoFactorAuthentication.profile.emailReauthHint"}</span>
						<form class="pkp_form tfa-ajax-form tfa-inline-form" method="post" action="{$tfaUrls.sendReauthEmailCode|escape}">
							<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
							<input type="hidden" name="openPanel" value="reconfigure" />
							<button type="submit" class="pkp_button">
								{translate key="plugins.generic.twoFactorAuthentication.profile.sendEmailCode"}
							</button>
						</form>
					</div>
				{/if}
				<form class="pkp_form tfa-ajax-form" method="post" action="{$tfaUrls.startReconfigure|escape}">
					<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
					<div class="tfa-field-grid">
						<div class="tfa-field">
							<label for="tfaReconfigPassword">{translate key="plugins.generic.twoFactorAuthentication.reauth.passwordLabel"}</label>
							<input type="password" name="currentPassword" id="tfaReconfigPassword" autocomplete="current-password" required />
						</div>
						<div class="tfa-field">
							<label for="tfaReconfigOtp">
								{if $tfaMethod == 'email'}
									{translate key="plugins.generic.twoFactorAuthentication.profile.currentEmailOtp"}
								{else}
									{translate key="plugins.generic.twoFactorAuthentication.reauth.otpLabel"}
								{/if}
							</label>
							<input type="text" name="currentOtp" id="tfaReconfigOtp" class="tfa-code-input" inputmode="numeric" maxlength="8" placeholder="000000" required />
						</div>
					</div>
					<div class="tfa-actions">
						<button type="submit" class="pkp_button pkp_button_primary">
							{translate key="plugins.generic.twoFactorAuthentication.profile.reconfigureContinue"}
						</button>
					</div>
				</form>
			</div>

			{* Panel: Disable 2FA *}
			{if !$tfaIsRequired}
				<div id="tfaPanelDisable" class="tfa-collapsible-panel{if $tfaOpenPanel != 'disable'} tfa-hidden{/if}">
					<h4>{translate key="plugins.generic.twoFactorAuthentication.profile.disable"}</h4>
					<p class="tfa-description">
						{translate key="plugins.generic.twoFactorAuthentication.profile.disableWarning"}
					</p>
					{if $tfaMethod == 'email'}
						<div class="tfa-email-reauth-bar">
							<span class="tfa-email-reauth-hint">{translate key="plugins.generic.twoFactorAuthentication.profile.emailReauthHint"}</span>
							<form class="pkp_form tfa-ajax-form tfa-inline-form" method="post" action="{$tfaUrls.sendReauthEmailCode|escape}">
								<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
								<input type="hidden" name="openPanel" value="disable" />
								<button type="submit" class="pkp_button">
									{translate key="plugins.generic.twoFactorAuthentication.profile.sendEmailCode"}
								</button>
							</form>
						</div>
					{/if}
					<form class="pkp_form tfa-ajax-form" method="post" action="{$tfaUrls.disable|escape}">
						<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
						<div class="tfa-field-grid">
							<div class="tfa-field">
								<label for="tfaDisablePassword">{translate key="plugins.generic.twoFactorAuthentication.reauth.passwordLabel"}</label>
								<input type="password" name="currentPassword" id="tfaDisablePassword" autocomplete="current-password" required />
							</div>
							<div class="tfa-field">
								<label for="tfaDisableOtp">
									{if $tfaMethod == 'email'}
										{translate key="plugins.generic.twoFactorAuthentication.profile.currentEmailOtp"}
									{else}
										{translate key="plugins.generic.twoFactorAuthentication.reauth.otpLabel"}
									{/if}
								</label>
								<input type="text" name="currentOtp" id="tfaDisableOtp" class="tfa-code-input" inputmode="numeric" maxlength="8" placeholder="000000" required />
							</div>
						</div>
						<div class="tfa-actions">
							<button type="submit" class="pkp_button pkp_button_offset">
								{translate key="plugins.generic.twoFactorAuthentication.profile.disable"}
							</button>
						</div>
					</form>
				</div>
			{/if}
		</div>
	{/if}

	{* Trusted Browsers List *}
	<div class="tfa-section">
		<div class="tfa-section-header">
			<h3>{translate key="plugins.generic.twoFactorAuthentication.profile.trustedBrowsers"}</h3>
			{if !empty($tfaTrustedDevices)}
				<form class="tfa-ajax-form tfa-inline-form" method="post" action="{$tfaUrls.revokeAllDevices|escape}" data-confirm="{translate key="plugins.generic.twoFactorAuthentication.profile.revokeAllConfirm"|escape}">
					<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
					<button type="submit" class="pkp_button pkp_button_offset">
						{translate key="plugins.generic.twoFactorAuthentication.profile.revokeAllTrustedBrowsers"}
					</button>
				</form>
			{/if}
		</div>

		{if empty($tfaTrustedDevices)}
			<p class="tfa-description">
				{translate key="plugins.generic.twoFactorAuthentication.profile.noTrustedBrowsers"}
			</p>
		{else}
			<div class="tfa-table-responsive">
				<table class="tfa-table">
					<thead>
						<tr>
							<th>{translate key="plugins.generic.twoFactorAuthentication.trustedBrowser.device"}</th>
							<th>{translate key="plugins.generic.twoFactorAuthentication.trustedBrowser.lastUsed"}</th>
							<th>{translate key="plugins.generic.twoFactorAuthentication.trustedBrowser.expiresAt"}</th>
							<th>{translate key="common.action"}</th>
						</tr>
					</thead>
					<tbody>
						{foreach from=$tfaTrustedDevices item=device}
							<tr>
								<td>
									{$device.device_name|escape}
									{if $device.is_current}
										<span class="tfa-badge tfa-badge-info">
											{translate key="plugins.generic.twoFactorAuthentication.trustedBrowser.currentBrowser"}
										</span>
									{/if}
								</td>
								<td>{$device.last_used_at|default:$device.created_at|escape}</td>
								<td>{$device.expires_at|escape}</td>
								<td>
									<form class="tfa-ajax-form tfa-inline-form" method="post" action="{$tfaUrls.revokeDevice|escape}">
										<input type="hidden" name="csrfToken" value="{$tfaCsrfToken|escape}" />
										<input type="hidden" name="trustedDeviceId" value="{$device.trusted_device_id|escape}" />
										<button type="submit" class="pkp_button">
											{translate key="plugins.generic.twoFactorAuthentication.profile.revokeTrustedBrowser"}
										</button>
									</form>
								</td>
							</tr>
						{/foreach}
					</tbody>
				</table>
			</div>
		{/if}
	</div>
</div>

<script type="text/javascript">
(function($) {ldelim}
	var $container = $('#tfaProfileContainer');
	if (!$container.length) {ldelim} return; {rdelim}

	$container.on('click', '.tfa-toggle-panel', function(e) {ldelim}
		e.preventDefault();
		var target = $(this).data('target');
		$container.find('.tfa-collapsible-panel').not(target).addClass('tfa-hidden');
		$container.find(target).toggleClass('tfa-hidden');
	{rdelim});

	$container.on('click', '.tfa-reload-btn', function(e) {ldelim}
		e.preventDefault();
		var url = $(this).data('url');
		$.getJSON(url, function(response) {ldelim}
			if (response && response.content) {ldelim}
				$container.replaceWith(response.content);
			{rdelim}
		{rdelim});
	{rdelim});

	$container.on('submit', '.tfa-ajax-form', function(e) {ldelim}
		e.preventDefault();
		var $form = $(this);
		var confirmMsg = $form.data('confirm');
		if (confirmMsg && !window.confirm(confirmMsg)) {ldelim}
			return;
		{rdelim}
		$form.find('button[type="submit"]').prop('disabled', true);
		$.ajax({ldelim}
			url: $form.attr('action'),
			type: 'POST',
			data: $form.serialize(),
			dataType: 'json',
			success: function(response) {ldelim}
				if (response && response.content) {ldelim}
					$container.replaceWith(response.content);
				{rdelim}
			{rdelim},
			error: function() {ldelim}
				$form.find('button[type="submit"]').prop('disabled', false);
			{rdelim}
		{rdelim});
	{rdelim});
{rdelim})(jQuery);
</script>
