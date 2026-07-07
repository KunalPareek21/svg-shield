<?php
/**
 * Settings page template.
 *
 * @var array<string, mixed> $settings Current plugin settings.
 */

defined( 'ABSPATH' ) || exit;
?>
<div class="wrap svg-shield-wrap">
	<?php $this->render_page_header( __( 'SVG Shield — Settings', 'svg-shield' ) ); ?>

	<?php $this->display_notices(); ?>

	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<?php wp_nonce_field( 'svg_shield_save_settings' ); ?>
		<input type="hidden" name="action" value="svg_shield_save_settings">

		<!-- Upload Security -->
		<div class="svg-shield-settings-section">
			<h2><?php esc_html_e( 'Upload Security', 'svg-shield' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Sanitize on Upload', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="sanitize_on_upload" value="1"
								<?php checked( $settings['sanitize_on_upload'] ?? true ); ?>>
							<?php esc_html_e( 'Automatically sanitize SVG files when uploaded', 'svg-shield' ); ?>
						</label>
						<p class="description"><?php esc_html_e( 'Removes unsafe elements and attributes from uploaded SVGs.', 'svg-shield' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Block Dangerous Files', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="block_dangerous" value="1"
								<?php checked( $settings['block_dangerous'] ?? true ); ?>>
							<?php esc_html_e( 'Block and quarantine SVGs with dangerous threats', 'svg-shield' ); ?>
						</label>
						<p class="description"><?php esc_html_e( 'Recommended: Always enabled for maximum security.', 'svg-shield' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Backup Originals', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="backup_originals" value="1"
								<?php checked( $settings['backup_originals'] ?? true ); ?>>
							<?php esc_html_e( 'Create a backup before sanitizing or quarantining files', 'svg-shield' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Optimize SVGs', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="optimize_on_upload" value="1"
								<?php checked( $settings['optimize_on_upload'] ?? false ); ?>>
							<?php esc_html_e( 'Optimize SVG files after upload (removes metadata, reduces size)', 'svg-shield' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Maximum File Size', 'svg-shield' ); ?></th>
					<td>
						<input type="number" name="max_file_size_kb" class="small-text"
							value="<?php echo esc_attr( (string) ( $settings['max_file_size_kb'] ?? 2048 ) ); ?>"
							min="1" max="10240" step="1">
						<?php esc_html_e( 'KB', 'svg-shield' ); ?>
						<p class="description"><?php esc_html_e( 'Maximum allowed SVG upload size in kilobytes.', 'svg-shield' ); ?></p>
					</td>
				</tr>
			</table>
		</div>

		<!-- Automatic Scanning -->
		<div class="svg-shield-settings-section">
			<h2><?php esc_html_e( 'Automatic Scanning', 'svg-shield' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Enable Scheduled Scans', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="auto_scan_enabled" value="1"
								<?php checked( $settings['auto_scan_enabled'] ?? true ); ?>>
							<?php esc_html_e( 'Automatically scan all SVG files on a schedule', 'svg-shield' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Scan Frequency', 'svg-shield' ); ?></th>
					<td>
						<select name="scan_schedule">
							<?php
							$schedules = [
								'daily'   => __( 'Daily', 'svg-shield' ),
								'weekly'  => __( 'Weekly', 'svg-shield' ),
								'monthly' => __( 'Monthly', 'svg-shield' ),
							];
							foreach ( $schedules as $value => $label ) {
								printf(
									'<option value="%s"%s>%s</option>',
									esc_attr( $value ),
									selected( $settings['scan_schedule'] ?? 'weekly', $value, false ),
									esc_html( $label )
								);
							}
							?>
						</select>
					</td>
				</tr>
			</table>
		</div>

		<!-- Email Notifications -->
		<div class="svg-shield-settings-section">
			<h2><?php esc_html_e( 'Email Notifications', 'svg-shield' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Enable Email Alerts', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="admin_email_alerts" value="1"
								<?php checked( $settings['admin_email_alerts'] ?? true ); ?>>
							<?php esc_html_e( 'Send email notifications to the admin', 'svg-shield' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Alert On', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="alert_on_dangerous" value="1"
								<?php checked( $settings['alert_on_dangerous'] ?? true ); ?>>
							<?php esc_html_e( 'Dangerous file uploads/detections', 'svg-shield' ); ?>
						</label>
						<br>
						<label>
							<input type="checkbox" name="alert_on_suspicious" value="1"
								<?php checked( $settings['alert_on_suspicious'] ?? false ); ?>>
							<?php esc_html_e( 'Suspicious file uploads (generates high volume on busy sites)', 'svg-shield' ); ?>
						</label>
					</td>
				</tr>
			</table>
		</div>

		<!-- Logging -->
		<div class="svg-shield-settings-section">
			<h2><?php esc_html_e( 'Logging', 'svg-shield' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Log All Uploads', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="log_all_uploads" value="1"
								<?php checked( $settings['log_all_uploads'] ?? true ); ?>>
							<?php esc_html_e( 'Log every SVG upload event (including clean files)', 'svg-shield' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Log Retention', 'svg-shield' ); ?></th>
					<td>
						<input type="number" name="log_retention_days" class="small-text"
							value="<?php echo esc_attr( (string) ( $settings['log_retention_days'] ?? 90 ) ); ?>"
							min="1" max="3650" step="1">
						<?php esc_html_e( 'days', 'svg-shield' ); ?>
						<p class="description"><?php esc_html_e( 'Log entries older than this will be automatically deleted. Set to 0 for unlimited.', 'svg-shield' ); ?></p>
					</td>
				</tr>
			</table>
		</div>

		<!-- Advanced -->
		<div class="svg-shield-settings-section">
			<h2><?php esc_html_e( 'Advanced', 'svg-shield' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'SVG Thumbnails', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="show_svg_thumbnails" value="1"
								<?php checked( $settings['show_svg_thumbnails'] ?? true ); ?>>
							<?php esc_html_e( 'Show SVG file previews in the Media Library', 'svg-shield' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Dry Run Mode', 'svg-shield' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="dry_run_mode" value="1"
								<?php checked( $settings['dry_run_mode'] ?? false ); ?>>
							<?php esc_html_e( 'Report threats without modifying files (testing only)', 'svg-shield' ); ?>
						</label>
						<p class="description" style="color:#b32d2e;"><?php esc_html_e( 'Warning: Dry run mode disables protection. Do not enable on production sites.', 'svg-shield' ); ?></p>
					</td>
				</tr>
			</table>
		</div>

		<?php submit_button( __( 'Save Settings', 'svg-shield' ) ); ?>
	</form>
</div>
