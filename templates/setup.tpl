{**
 * plugins/generic/twoFactorAuthentication/templates/setup.tpl
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * Mandatory Two-Factor Authentication enrollment page before accessing OJS.
 *}
{include file="frontend/components/header.tpl" pageTitle=$pageTitle}

<div class="page page_login tfa-page">
	{include file="frontend/components/breadcrumbs.tpl" currentTitleKey=$pageTitle}
	<h1>
		{translate key="plugins.generic.twoFactorAuthentication.setup.title"}
	</h1>

	<div class="tfa-card">
		{if $isMandatoryEnrollment}
			<div class="tfa-alert tfa-alert-info" role="status">
				{translate key="plugins.generic.twoFactorAuthentication.setup.mandatoryNotice"}
			</div>
		{/if}

		{if $error}
			<div class="pkp_form_error tfa-alert tfa-alert-error" role="alert">
				{translate key=$error}
			</div>
		{/if}

		{if $qrSvg}
			<div class="tfa-setup-steps">
				<div class="tfa-setup-step">
					<h2>{translate key="plugins.generic.twoFactorAuthentication.setup.step1Title"}</h2>
					<p class="tfa-description">
						{translate key="plugins.generic.twoFactorAuthentication.setup.scanQrCode"}
					</p>

					<div class="tfa-qr-wrapper">
						<div class="tfa-qr-box">
							{$qrSvg}
						</div>
					</div>

					<div class="tfa-manual-secret">
						<span class="tfa-manual-secret-label">
							{translate key="plugins.generic.twoFactorAuthentication.setup.manualSecret"}:
						</span>
						<code class="tfa-secret-code">{$manualSecret|escape}</code>
						<p class="tfa-help">
							{translate key="plugins.generic.twoFactorAuthentication.setup.manualSecretHelp"}
						</p>
					</div>
				</div>

				<div class="tfa-setup-step">
					<h2>{translate key="plugins.generic.twoFactorAuthentication.setup.step2Title"}</h2>
					<form class="cmp_form tfa-form" id="tfaEnrollForm" method="post" action="{$completeEnrollUrl|escape}">
						{csrf}

						<fieldset class="fields">
							<legend class="pkp_screen_reader">{translate key="plugins.generic.twoFactorAuthentication.setup.step2Title"}</legend>

							<div class="tfa-field">
								<label for="tfaEnrollCode">
									<span class="label">
										{translate key="plugins.generic.twoFactorAuthentication.setup.otpInputLabel"}
										<span class="required" aria-hidden="true">*</span>
										<span class="pkp_screen_reader">{translate key="common.required"}</span>
									</span>
									<input
										type="text"
										name="tfaCode"
										id="tfaEnrollCode"
										class="tfa-code-input"
										autocomplete="one-time-code"
										inputmode="numeric"
										pattern="[0-9\s\-]*"
										maxlength="8"
										placeholder="000000"
										required
										aria-required="true"
										autofocus
									/>
								</label>
							</div>

							<div class="buttons tfa-actions">
								<button class="submit tfa-btn tfa-btn-primary" type="submit">
									{translate key="plugins.generic.twoFactorAuthentication.setup.verifyAndEnable"}
								</button>
								<a href="{$cancelUrl|escape}" class="tfa-link-secondary">
									{translate key="plugins.generic.twoFactorAuthentication.verify.cancelAndReturn"}
								</a>
							</div>
						</fieldset>
					</form>
				</div>
			</div>

			{if $allowEmailOtp}
				<div class="tfa-setup-step" style="margin-top: 1.5rem; padding-top: 1.25rem; border-top: 1px solid #ddd;">
					<h2>{translate key="plugins.generic.twoFactorAuthentication.setup.emailOtpAlternativeTitle"}</h2>
					<p class="tfa-description">
						{translate key="plugins.generic.twoFactorAuthentication.setup.emailOtpAlternativeDescription"}
					</p>
					<form class="cmp_form tfa-form" id="tfaEnableEmailOtpForm" method="post" action="{$enableEmailOtpUrl|escape}">
						{csrf}
						<div class="buttons tfa-actions">
							<button class="submit tfa-btn" type="submit">
								{translate key="plugins.generic.twoFactorAuthentication.setup.useEmailOtp"}
							</button>
						</div>
					</form>
				</div>
			{/if}
		{else}
			<div class="buttons tfa-actions">
				<a href="{$cancelUrl|escape}" class="tfa-link-secondary">
					{translate key="plugins.generic.twoFactorAuthentication.verify.cancelAndReturn"}
				</a>
			</div>
		{/if}
	</div>
</div>

{include file="frontend/components/footer.tpl"}
