{**
 * plugins/generic/twoFactorAuthentication/templates/verify.tpl
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * Two-Factor Authentication verification form during login.
 *}
{include file="frontend/components/header.tpl" pageTitle=$pageTitle}

<div class="page page_login tfa-page">
	{include file="frontend/components/breadcrumbs.tpl" currentTitleKey=$pageTitle}
	<h1>
		{translate key="plugins.generic.twoFactorAuthentication.verify.title"}
	</h1>

	<div class="tfa-card">
		<p class="tfa-description">
			{if $isEmailOtpMethod}
				{translate key="plugins.generic.twoFactorAuthentication.verify.enterEmailCode"}
			{else}
				{translate key="plugins.generic.twoFactorAuthentication.verify.enterCode"}
			{/if}
		</p>

		{if $infoMessage}
			<div class="tfa-alert tfa-alert-success" role="status">
				{translate key=$infoMessage}
			</div>
		{/if}

		<form class="cmp_form tfa-form" id="tfaVerifyForm" method="post" action="{$verifyUrl|escape}">
			{csrf}

			{if $error}
				<div class="pkp_form_error tfa-alert tfa-alert-error" role="alert">
					{translate key=$error}
				</div>
			{/if}

			<fieldset class="fields">
				<legend class="pkp_screen_reader">{translate key="plugins.generic.twoFactorAuthentication.verify.title"}</legend>

				<div class="tfa-field">
					<label for="tfaCode">
						<span class="label">
							{translate key="plugins.generic.twoFactorAuthentication.verify.codeLabel"}
							<span class="required" aria-hidden="true">*</span>
							<span class="pkp_screen_reader">{translate key="common.required"}</span>
						</span>
						<input
							type="text"
							name="tfaCode"
							id="tfaCode"
							class="tfa-code-input"
							autocomplete="one-time-code"
							inputmode="text"
							maxlength="16"
							placeholder="{translate key="plugins.generic.twoFactorAuthentication.verify.codePlaceholder"}"
							required
							aria-required="true"
							autofocus
						/>
					</label>
					<p class="tfa-help">
						{translate key="plugins.generic.twoFactorAuthentication.verify.backupCodeHint"}
					</p>
				</div>

				{if $allowTrustedBrowser}
					<div class="remember checkbox tfa-checkbox-row">
						<label for="trustBrowser">
							<input type="checkbox" name="trustBrowser" id="trustBrowser" value="1" />
							<span class="label">
								{translate key="plugins.generic.twoFactorAuthentication.verify.trustBrowser" days=$trustedBrowserDays}
							</span>
						</label>
					</div>
				{/if}

				<div class="buttons tfa-actions">
					<button class="submit tfa-btn tfa-btn-primary" type="submit">
						{translate key="plugins.generic.twoFactorAuthentication.verify.submit"}
					</button>
					<a href="{$cancelUrl|escape}" class="tfa-link-secondary">
						{translate key="plugins.generic.twoFactorAuthentication.verify.cancelAndReturn"}
					</a>
				</div>
			</fieldset>
		</form>

		{if $isEmailOtpMethod}
			<form class="cmp_form tfa-form" id="tfaResendEmailCodeForm" method="post" action="{$resendEmailCodeUrl|escape}" style="margin-top: 1rem;">
				{csrf}
				<button class="tfa-btn" type="submit">
					{translate key="plugins.generic.twoFactorAuthentication.verify.resendEmailCode"}
				</button>
			</form>
		{/if}
	</div>
</div>

{include file="frontend/components/footer.tpl"}
