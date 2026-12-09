{**
 * plugins/generic/twoFactorAuthentication/templates/backupCodes.tpl
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * One-time backup codes display and plain-text download page after enrollment.
 *}
{include file="frontend/components/header.tpl" pageTitle=$pageTitle}

<div class="page page_login tfa-page">
	{include file="frontend/components/breadcrumbs.tpl" currentTitleKey=$pageTitle}
	<h1>
		{translate key="plugins.generic.twoFactorAuthentication.backupCodes.title"}
	</h1>

	<div class="tfa-card">
		<div class="tfa-alert tfa-alert-success" role="status">
			{translate key="plugins.generic.twoFactorAuthentication.backupCodes.enabledBanner"}
		</div>

		<p class="tfa-description">
			{translate key="plugins.generic.twoFactorAuthentication.backupCodes.instructions"}
		</p>

		<div class="tfa-alert tfa-alert-warning">
			{translate key="plugins.generic.twoFactorAuthentication.backupCodes.oneTimeWarning"}
		</div>

		<ul class="tfa-backup-grid" aria-label="{translate key="plugins.generic.twoFactorAuthentication.backupCodes.title"}">
			{foreach from=$backupCodes item=code}
				<li class="tfa-backup-code"><code>{$code|escape}</code></li>
			{/foreach}
		</ul>

		<div class="tfa-actions">
			<form method="post" action="{$downloadUrl|escape}" class="tfa-inline-form">
				{csrf}
				<button type="submit" class="tfa-btn tfa-btn-secondary">
					{translate key="plugins.generic.twoFactorAuthentication.backupCodes.downloadTxt"}
				</button>
			</form>
			<a href="{$continueUrl|escape}" class="tfa-btn tfa-btn-primary">
				{translate key="plugins.generic.twoFactorAuthentication.backupCodes.continue"}
			</a>
		</div>
	</div>
</div>

{include file="frontend/components/footer.tpl"}
