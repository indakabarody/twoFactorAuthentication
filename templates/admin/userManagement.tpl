{**
 * plugins/generic/twoFactorAuthentication/templates/admin/userManagement.tpl
 *
 * Copyright (c) 2026 Indaka Barody.
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * Site Administrator user 2FA status search, filter, and reset/revoke table.
 *}
<div class="tfa-section">
	<h3>{translate key="plugins.generic.twoFactorAuthentication.admin.userManagementTitle"}</h3>

	{if $tfaAdminFeedback}
		<div class="tfa-alert tfa-alert-success" role="status">
			{translate key=$tfaAdminFeedback}
		</div>
	{/if}

	<form class="pkp_form tfa-admin-search-form tfa-search-bar" method="get" action="{$tfaAdminUrls.fetchUsers|escape}">
		<input
			type="text"
			name="search"
			value="{$tfaAdminSearch|escape}"
			placeholder="{translate key="plugins.generic.twoFactorAuthentication.admin.searchPlaceholder"}"
			aria-label="{translate key="plugins.generic.twoFactorAuthentication.admin.searchPlaceholder"}"
		/>
		<select name="statusFilter" aria-label="{translate key="plugins.generic.twoFactorAuthentication.admin.filterLabel"}">
			<option value="all"{if $tfaAdminStatusFilter == 'all'} selected="selected"{/if}>
				{translate key="plugins.generic.twoFactorAuthentication.admin.filterAll"}
			</option>
			<option value="enabled"{if $tfaAdminStatusFilter == 'enabled'} selected="selected"{/if}>
				{translate key="plugins.generic.twoFactorAuthentication.admin.filterEnabled"}
			</option>
			<option value="disabled"{if $tfaAdminStatusFilter == 'disabled'} selected="selected"{/if}>
				{translate key="plugins.generic.twoFactorAuthentication.admin.filterDisabled"}
			</option>
			<option value="required_unenrolled"{if $tfaAdminStatusFilter == 'required_unenrolled'} selected="selected"{/if}>
				{translate key="plugins.generic.twoFactorAuthentication.admin.filterRequiredUnenrolled"}
			</option>
		</select>
		<input type="hidden" name="page" value="1" />
		<button type="submit" class="pkp_button">
			{translate key="common.search"}
		</button>
	</form>

	{if empty($tfaAdminUsers)}
		<p class="tfa-description">
			{translate key="plugins.generic.twoFactorAuthentication.admin.noUsersFound"}
		</p>
	{else}
		<div class="tfa-table-responsive">
			<table class="tfa-table">
				<thead>
					<tr>
						<th>{translate key="plugins.generic.twoFactorAuthentication.admin.colUser"}</th>
						<th>{translate key="plugins.generic.twoFactorAuthentication.admin.colRoles"}</th>
						<th>{translate key="plugins.generic.twoFactorAuthentication.admin.colStatus"}</th>
						<th>{translate key="plugins.generic.twoFactorAuthentication.admin.colDetails"}</th>
						<th>{translate key="common.action"}</th>
					</tr>
				</thead>
				<tbody>
					{foreach from=$tfaAdminUsers item=item}
						<tr>
							<td>
								<strong>{$item.full_name|escape}</strong><br />
								<span class="tfa-muted">{$item.username|escape} &middot; {$item.email|escape}</span>
							</td>
							<td>
								<span class="tfa-muted">{$item.role_labels|default:"-"|escape}</span>
							</td>
							<td>
								{if $item.is_enabled}
									<span class="tfa-badge tfa-badge-success">
										{translate key="plugins.generic.twoFactorAuthentication.status.enabled"}
									</span>
								{elseif $item.is_required}
									<span class="tfa-badge tfa-badge-warn">
										{translate key="plugins.generic.twoFactorAuthentication.status.requiredNotEnrolled"}
									</span>
								{else}
									<span class="tfa-badge tfa-badge-neutral">
										{translate key="plugins.generic.twoFactorAuthentication.status.disabled"}
									</span>
								{/if}
							</td>
							<td>
								{if $item.is_enabled}
									<span class="tfa-muted">
										{translate key="plugins.generic.twoFactorAuthentication.admin.codesRemaining" count=$item.remaining_backup_codes}
										<br />
										{translate key="plugins.generic.twoFactorAuthentication.admin.trustedDevicesCount" count=$item.trusted_devices_count}
									</span>
								{else}
									<span class="tfa-muted">&mdash;</span>
								{/if}
							</td>
							<td>
								<div class="tfa-table-actions">
									{if $item.is_enabled}
										<form
											class="tfa-admin-action-form tfa-inline-form"
											method="post"
											action="{$tfaAdminUrls.resetUser|escape}"
											data-confirm="{translate key="plugins.generic.twoFactorAuthentication.admin.resetConfirm" username=$item.username|escape}"
										>
											<input type="hidden" name="csrfToken" value="{$tfaAdminCsrfToken|escape}" />
											<input type="hidden" name="targetUserId" value="{$item.user_id|escape}" />
											<input type="hidden" name="search" value="{$tfaAdminSearch|escape}" />
											<input type="hidden" name="statusFilter" value="{$tfaAdminStatusFilter|escape}" />
											<input type="hidden" name="page" value="{$tfaAdminPage|escape}" />
											<button type="submit" class="pkp_button pkp_button_offset">
												{translate key="plugins.generic.twoFactorAuthentication.admin.reset"}
											</button>
										</form>
									{/if}
									{if $item.trusted_devices_count > 0}
										<form
											class="tfa-admin-action-form tfa-inline-form"
											method="post"
											action="{$tfaAdminUrls.revokeUserDevices|escape}"
											data-confirm="{translate key="plugins.generic.twoFactorAuthentication.admin.revokeDevicesConfirm" username=$item.username|escape}"
										>
											<input type="hidden" name="csrfToken" value="{$tfaAdminCsrfToken|escape}" />
											<input type="hidden" name="targetUserId" value="{$item.user_id|escape}" />
											<input type="hidden" name="search" value="{$tfaAdminSearch|escape}" />
											<input type="hidden" name="statusFilter" value="{$tfaAdminStatusFilter|escape}" />
											<input type="hidden" name="page" value="{$tfaAdminPage|escape}" />
											<button type="submit" class="pkp_button">
												{translate key="plugins.generic.twoFactorAuthentication.admin.revokeDevices"}
											</button>
										</form>
									{/if}
									{if !$item.is_enabled && $item.trusted_devices_count == 0}
										<span class="tfa-muted">&mdash;</span>
									{/if}
								</div>
							</td>
						</tr>
					{/foreach}
				</tbody>
			</table>
		</div>

		{if $tfaAdminTotalPages > 1}
			<div class="tfa-pagination">
				<span class="tfa-muted">
					{translate key="plugins.generic.twoFactorAuthentication.admin.paginationSummary" page=$tfaAdminPage totalPages=$tfaAdminTotalPages totalUsers=$tfaAdminTotalUsers}
				</span>
				<div class="tfa-pagination-buttons">
					{if $tfaAdminPage > 1}
						<button
							type="button"
							class="pkp_button tfa-admin-page-btn"
							data-url="{$tfaAdminUrls.fetchUsers|escape}"
							data-search="{$tfaAdminSearch|escape}"
							data-filter="{$tfaAdminStatusFilter|escape}"
							data-page="{($tfaAdminPage - 1)|escape}"
						>
							{translate key="plugins.generic.twoFactorAuthentication.admin.prevPage"}
						</button>
					{/if}
					{if $tfaAdminPage < $tfaAdminTotalPages}
						<button
							type="button"
							class="pkp_button tfa-admin-page-btn"
							data-url="{$tfaAdminUrls.fetchUsers|escape}"
							data-search="{$tfaAdminSearch|escape}"
							data-filter="{$tfaAdminStatusFilter|escape}"
							data-page="{($tfaAdminPage + 1)|escape}"
						>
							{translate key="plugins.generic.twoFactorAuthentication.admin.nextPage"}
						</button>
					{/if}
				</div>
			</div>
		{/if}
	{/if}
</div>
