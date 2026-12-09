{**
 * plugins/generic/twoFactorAuthentication/templates/settings.tpl
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * Site Administrator plugin settings & user management modal.
 *}
<div id="tfaAdminSettingsModal" class="tfa-backend-container tfa-admin-modal">
	<h2>{translate key="plugins.generic.twoFactorAuthentication.settings.title"}</h2>

	{* Encryption Key Status Banner *}
	<div id="tfaEncryptionKeyBanner">
		{if !$tfaStats.keyStatus.configured}
			<div class="tfa-alert tfa-alert-error" role="alert">
				<p class="tfa-description">{translate key="plugins.generic.twoFactorAuthentication.admin.encryptionMissingWarning"}</p>
				<form id="tfaGenerateKeyForm" class="tfa-inline-form" method="post" action="{$tfaAdminGenerateKeyUrl|escape}">
					<input type="hidden" name="csrfToken" value="{$tfaAdminCsrfToken|escape}" />
					<button type="submit" class="pkp_button pkp_button_primary">
						{translate key="plugins.generic.twoFactorAuthentication.admin.generateEncryptionKey"}
					</button>
				</form>
			</div>
		{elseif $tfaStats.keyStatus.isFallback}
			<div class="tfa-alert tfa-alert-warning" role="status">
				<p class="tfa-description">{translate key="plugins.generic.twoFactorAuthentication.admin.encryptionFallbackNotice"}</p>
				{if $tfaStats.enabledCount == 0}
					<form id="tfaGenerateKeyForm" class="tfa-inline-form" method="post" action="{$tfaAdminGenerateKeyUrl|escape}">
						<input type="hidden" name="csrfToken" value="{$tfaAdminCsrfToken|escape}" />
						<button type="submit" class="pkp_button">
							{translate key="plugins.generic.twoFactorAuthentication.admin.generateEncryptionKey"}
						</button>
					</form>
				{/if}
			</div>
		{else}
			<div class="tfa-alert tfa-alert-success" role="status">
				{translate key="plugins.generic.twoFactorAuthentication.admin.encryptionReadyNotice"}
			</div>
		{/if}
	</div>

	{* Statistics Overview *}
	<div class="tfa-stats-grid">
		<div class="tfa-stat-card">
			<span class="tfa-stat-value" id="tfaStatEnabledCount">{$tfaStats.enabledCount|escape}</span>
			<span class="tfa-stat-label">{translate key="plugins.generic.twoFactorAuthentication.admin.statEnabledUsers"}</span>
		</div>
		<div class="tfa-stat-card tfa-stat-card-warn">
			<span class="tfa-stat-value" id="tfaStatUnenrolledCount">{$tfaStats.requiredUnenrolledCount|escape}</span>
			<span class="tfa-stat-label">{translate key="plugins.generic.twoFactorAuthentication.admin.statRequiredUnenrolled"}</span>
		</div>
	</div>

	{* Section Tabs *}
	<div class="tfa-admin-nav" role="tablist">
		<button type="button" class="pkp_button pkp_button_primary tfa-admin-tab-btn" data-tab="#tfaAdminPolicyTab" role="tab" aria-selected="true">
			{translate key="plugins.generic.twoFactorAuthentication.admin.tabPolicy"}
		</button>
		<button type="button" class="pkp_button tfa-admin-tab-btn" data-tab="#tfaAdminUsersTab" role="tab" aria-selected="false">
			{translate key="plugins.generic.twoFactorAuthentication.admin.tabUsers"}
		</button>
	</div>

	<div id="tfaAdminSettingsFeedback" class="tfa-hidden"></div>

	{* Tab 1: Global Policy Settings *}
	<div id="tfaAdminPolicyTab" class="tfa-admin-tab-pane">
		<form id="tfaAdminSettingsForm" class="pkp_form" method="post" action="{$tfaAdminSaveUrl|escape}">
			<input type="hidden" name="csrfToken" value="{$tfaAdminCsrfToken|escape}" />

			<div class="tfa-section">
				<h3>{translate key="plugins.generic.twoFactorAuthentication.settings.requiredRoles"}</h3>
				<p class="tfa-description">
					{translate key="plugins.generic.twoFactorAuthentication.settings.requiredRolesDescription"}
				</p>

				<div class="tfa-role-grid">
					{foreach from=$tfaAllRoles key=roleId item=roleLocaleKey}
						<label class="tfa-role-checkbox">
							<input
								type="checkbox"
								name="requiredRoles[]"
								value="{$roleId|escape}"
								{if in_array($roleId, $tfaSettings.required_roles)}checked="checked"{/if}
							/>
							<span>{translate key=$roleLocaleKey}</span>
						</label>
					{/foreach}
				</div>
			</div>

			<div class="tfa-section">
				<h3>{translate key="plugins.generic.twoFactorAuthentication.settings.trustedBrowserDuration"}</h3>
				<p class="tfa-description">
					{translate key="plugins.generic.twoFactorAuthentication.settings.trustedBrowserDescription"}
				</p>

				<div class="tfa-field-grid">
					<div class="tfa-field">
						<select name="trustedBrowserDuration" id="tfaTrustedDuration" class="tfa-select-compact" aria-label="{translate key="plugins.generic.twoFactorAuthentication.settings.trustedBrowserDuration"}">
							<option value="0"{if $tfaSettings.trusted_browser_duration === '0' || $tfaSettings.trusted_browser_duration === 0} selected="selected"{/if}>
								{translate key="plugins.generic.twoFactorAuthentication.settings.durationDisabled"}
							</option>
							{foreach from=$tfaPresetDurations item=days}
								<option value="{$days|escape}"{if $tfaSettings.trusted_browser_duration == $days} selected="selected"{/if}>
									{translate key="plugins.generic.twoFactorAuthentication.settings.durationDays" days=$days}
								</option>
							{/foreach}
							<option value="custom"{if $tfaSettings.trusted_browser_duration == 'custom'} selected="selected"{/if}>
								{translate key="plugins.generic.twoFactorAuthentication.settings.durationCustom"}
							</option>
						</select>
					</div>

					<div class="tfa-field{if $tfaSettings.trusted_browser_duration != 'custom'} tfa-hidden{/if}" id="tfaCustomDaysGroup">
						<label for="tfaCustomDurationDays">
							{translate key="plugins.generic.twoFactorAuthentication.settings.customDurationDays"}
						</label>
						<input
							type="number"
							name="customDurationDays"
							id="tfaCustomDurationDays"
							class="tfa-select-compact"
							min="1"
							max="365"
							value="{$tfaSettings.custom_duration_days|escape}"
						/>
					</div>
				</div>

				<div class="tfa-field" style="margin-top: 0.75rem;">
					<label class="tfa-role-checkbox">
						<input
							type="checkbox"
							name="disableTrustedBrowserForAdmins"
							value="1"
							{if $tfaSettings.disable_trusted_browser_for_admins}checked="checked"{/if}
						/>
						<span>{translate key="plugins.generic.twoFactorAuthentication.settings.disableTrustedForAdmins"}</span>
					</label>
					<p class="tfa-help">
						{translate key="plugins.generic.twoFactorAuthentication.settings.disableTrustedForAdminsHelp"}
					</p>
				</div>
			</div>

			<div class="tfa-section">
				<h3>{translate key="plugins.generic.twoFactorAuthentication.settings.authenticationMethods"}</h3>
				<p class="tfa-description">
					{translate key="plugins.generic.twoFactorAuthentication.settings.authenticationMethodsDescription"}
				</p>

				<div class="tfa-field">
					<label class="tfa-role-checkbox">
						<input
							type="checkbox"
							name="enableEmailOtp"
							value="1"
							{if $tfaSettings.enable_email_otp}checked="checked"{/if}
						/>
						<span>{translate key="plugins.generic.twoFactorAuthentication.settings.enableEmailOtp"}</span>
					</label>
					<p class="tfa-help">
						{translate key="plugins.generic.twoFactorAuthentication.settings.enableEmailOtpHelp"}
					</p>
				</div>

				<div class="tfa-field" style="margin-top: 0.75rem;">
					<label class="tfa-role-checkbox">
						<input
							type="checkbox"
							name="requireTotpForAdmins"
							value="1"
							{if $tfaSettings.require_totp_for_admins}checked="checked"{/if}
						/>
						<span>{translate key="plugins.generic.twoFactorAuthentication.settings.requireTotpForAdmins"}</span>
					</label>
					<p class="tfa-help">
						{translate key="plugins.generic.twoFactorAuthentication.settings.requireTotpForAdminsHelp"}
					</p>
				</div>

				<div class="tfa-field" style="margin-top: 0.75rem;">
					<label class="tfa-role-checkbox">
						<input
							type="checkbox"
							name="allowApiTokenFor2faUsers"
							value="1"
							{if $tfaSettings.allow_api_token_for_2fa_users}checked="checked"{/if}
						/>
						<span>{translate key="plugins.generic.twoFactorAuthentication.settings.allowApiTokenFor2faUsers"}</span>
					</label>
					<p class="tfa-help">
						{translate key="plugins.generic.twoFactorAuthentication.settings.allowApiTokenFor2faUsersHelp"}
					</p>
				</div>
			</div>

			<div class="tfa-section">
				<h3>{translate key="plugins.generic.twoFactorAuthentication.settings.securityOptions"}</h3>

				<div class="tfa-field-grid">
					<div class="tfa-field">
						<label for="tfaMaxAttempts">
							{translate key="plugins.generic.twoFactorAuthentication.settings.maxAttempts"}
						</label>
						<input
							type="number"
							name="maxAttempts"
							id="tfaMaxAttempts"
							min="3"
							max="20"
							value="{$tfaSettings.max_attempts|escape}"
						/>
					</div>

					<div class="tfa-field">
						<label for="tfaLockoutWindow">
							{translate key="plugins.generic.twoFactorAuthentication.settings.lockoutWindowMinutes"}
						</label>
						<input
							type="number"
							name="lockoutWindowMinutes"
							id="tfaLockoutWindow"
							min="1"
							max="120"
							value="{$tfaSettings.lockout_window_minutes|escape}"
						/>
					</div>
				</div>

				<div class="tfa-field">
					<label for="tfaIssuerName">
						{translate key="plugins.generic.twoFactorAuthentication.settings.issuerName"}
					</label>
					<input
						type="text"
						name="issuerName"
						id="tfaIssuerName"
						maxlength="100"
						value="{$tfaSettings.issuer_name|escape}"
						placeholder="{translate key="plugins.generic.twoFactorAuthentication.settings.issuerNamePlaceholder"}"
					/>
					<p class="tfa-help">
						{translate key="plugins.generic.twoFactorAuthentication.settings.issuerNameHelp"}
					</p>
				</div>
			</div>

			<div class="tfa-form-footer">
				<button type="submit" class="pkp_button pkp_button_primary">
					{translate key="common.save"}
				</button>
			</div>
		</form>
	</div>

	{* Tab 2: Administrator User Management *}
	<div id="tfaAdminUsersTab" class="tfa-admin-tab-pane tfa-hidden">
		<div id="tfaAdminUserManagementContainer">
			{$tfaUserManagementHtml}
		</div>
	</div>
</div>

<script type="text/javascript">
(function($) {ldelim}
	var $modal = $('#tfaAdminSettingsModal');
	if (!$modal.length) {ldelim} return; {rdelim}

	function updateStats(response) {ldelim}
		if (response && typeof response.enabledCount !== 'undefined') {ldelim}
			$('#tfaStatEnabledCount').text(response.enabledCount);
		{rdelim}
		if (response && typeof response.requiredUnenrolledCount !== 'undefined') {ldelim}
			$('#tfaStatUnenrolledCount').text(response.requiredUnenrolledCount);
		{rdelim}
	{rdelim}

	$modal.on('click', '.tfa-admin-tab-btn', function(e) {ldelim}
		e.preventDefault();
		var $btn = $(this);
		var target = $btn.data('tab');
		$modal.find('.tfa-admin-tab-btn').removeClass('pkp_button_primary').attr('aria-selected', 'false');
		$btn.addClass('pkp_button_primary').attr('aria-selected', 'true');
		$modal.find('.tfa-admin-tab-pane').addClass('tfa-hidden');
		$modal.find(target).removeClass('tfa-hidden');
	{rdelim});

	$modal.on('change', '#tfaTrustedDuration', function() {ldelim}
		if ($(this).val() === 'custom') {ldelim}
			$('#tfaCustomDaysGroup').removeClass('tfa-hidden');
		{rdelim} else {ldelim}
			$('#tfaCustomDaysGroup').addClass('tfa-hidden');
		{rdelim}
	{rdelim});

	$modal.on('submit', '#tfaGenerateKeyForm', function(e) {ldelim}
		e.preventDefault();
		var $form = $(this);
		$form.find('button[type="submit"]').prop('disabled', true);
		$.ajax({ldelim}
			url: $form.attr('action'),
			type: 'POST',
			data: $form.serialize(),
			dataType: 'json',
			success: function(response) {ldelim}
				if (response && response.status) {ldelim}
					$('#tfaEncryptionKeyBanner').html(
						'<div class="tfa-alert tfa-alert-success" role="status">' +
						$('<div/>').text(response.message || response.content || '').html() +
						'</div>'
					);
				{rdelim} else {ldelim}
					$form.find('button[type="submit"]').prop('disabled', false);
					$('#tfaAdminSettingsFeedback')
						.removeClass('tfa-hidden tfa-alert-success')
						.addClass('tfa-alert tfa-alert-error')
						.text((response && response.content) ? response.content : '');
				{rdelim}
			{rdelim},
			error: function() {ldelim}
				$form.find('button[type="submit"]').prop('disabled', false);
			{rdelim}
		{rdelim});
	{rdelim});

	$modal.on('submit', '#tfaAdminSettingsForm', function(e) {ldelim}
		e.preventDefault();
		var $form = $(this);
		var $feedback = $('#tfaAdminSettingsFeedback');
		$form.find('button[type="submit"]').prop('disabled', true);
		$.ajax({ldelim}
			url: $form.attr('action'),
			type: 'POST',
			data: $form.serialize(),
			dataType: 'json',
			success: function(response) {ldelim}
				$form.find('button[type="submit"]').prop('disabled', false);
				if (response && response.status) {ldelim}
					$feedback
						.removeClass('tfa-hidden tfa-alert-error')
						.addClass('tfa-alert tfa-alert-success')
						.text(response.message || '');
					updateStats(response);
					if (response.content) {ldelim}
						$('#tfaAdminUserManagementContainer').html(response.content);
					{rdelim}
				{rdelim} else {ldelim}
					$feedback
						.removeClass('tfa-hidden tfa-alert-success')
						.addClass('tfa-alert tfa-alert-error')
						.text((response && response.content) ? response.content : '');
				{rdelim}
			{rdelim},
			error: function() {ldelim}
				$form.find('button[type="submit"]').prop('disabled', false);
			{rdelim}
		{rdelim});
	{rdelim});

	$modal.on('submit', '.tfa-admin-search-form', function(e) {ldelim}
		e.preventDefault();
		var $form = $(this);
		$.getJSON($form.attr('action'), $form.serialize(), function(response) {ldelim}
			if (response && response.content) {ldelim}
				$('#tfaAdminUserManagementContainer').html(response.content);
				updateStats(response);
			{rdelim}
		{rdelim});
	{rdelim});

	$modal.on('click', '.tfa-admin-page-btn', function(e) {ldelim}
		e.preventDefault();
		var $btn = $(this);
		var url = $btn.data('url');
		$.getJSON(url, {ldelim}
			search: $btn.data('search'),
			statusFilter: $btn.data('filter'),
			page: $btn.data('page')
		{rdelim}, function(response) {ldelim}
			if (response && response.content) {ldelim}
				$('#tfaAdminUserManagementContainer').html(response.content);
				updateStats(response);
			{rdelim}
		{rdelim});
	{rdelim});

	$modal.on('submit', '.tfa-admin-action-form', function(e) {ldelim}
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
				if (response && response.status && response.content) {ldelim}
					$('#tfaAdminUserManagementContainer').html(response.content);
					updateStats(response);
				{rdelim} else {ldelim}
					$form.find('button[type="submit"]').prop('disabled', false);
				{rdelim}
			{rdelim},
			error: function() {ldelim}
				$form.find('button[type="submit"]').prop('disabled', false);
			{rdelim}
		{rdelim});
	{rdelim});
{rdelim})(jQuery);
</script>
