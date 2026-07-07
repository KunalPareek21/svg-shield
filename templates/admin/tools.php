<?php
/**
 * Tools page template.
 *
 * @var array<int, array<string,mixed>> $backups Available backup files.
 */

defined( 'ABSPATH' ) || exit;
?>
<div class="wrap svg-shield-wrap">
	<?php $this->render_page_header( __( 'SVG Shield — Tools', 'svg-shield' ) ); ?>

	<?php $this->display_notices(); ?>

	<!-- Clear Logs -->
	<div class="svg-shield-tool-card">
		<h2><?php esc_html_e( 'Clear Security Log', 'svg-shield' ); ?></h2>
		<p><?php esc_html_e( 'Permanently delete all security log entries from the database. This action cannot be undone.', 'svg-shield' ); ?></p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"
			onsubmit="return confirm('<?php esc_attr_e( 'Are you sure you want to clear all logs? This cannot be undone.', 'svg-shield' ); ?>')">
			<?php wp_nonce_field( 'svg_shield_run_tools' ); ?>
			<input type="hidden" name="action" value="svg_shield_run_tools">
			<input type="hidden" name="tool_action" value="clear_logs">
			<button type="submit" class="button button-secondary">
				<?php esc_html_e( 'Clear All Logs', 'svg-shield' ); ?>
			</button>
		</form>
	</div>

	<!-- Reset Settings -->
	<div class="svg-shield-tool-card">
		<h2><?php esc_html_e( 'Reset Settings', 'svg-shield' ); ?></h2>
		<p><?php esc_html_e( 'Reset all SVG Shield settings to their factory defaults.', 'svg-shield' ); ?></p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"
			onsubmit="return confirm('<?php esc_attr_e( 'Reset all settings to defaults?', 'svg-shield' ); ?>')">
			<?php wp_nonce_field( 'svg_shield_run_tools' ); ?>
			<input type="hidden" name="action" value="svg_shield_run_tools">
			<input type="hidden" name="tool_action" value="reset_settings">
			<button type="submit" class="button button-secondary">
				<?php esc_html_e( 'Reset to Defaults', 'svg-shield' ); ?>
			</button>
		</form>
	</div>

	<!-- Backup Files -->
	<div class="svg-shield-tool-card">
		<h2><?php esc_html_e( 'Backup Files', 'svg-shield' ); ?></h2>
		<?php if ( empty( $backups ) ) : ?>
			<p><?php esc_html_e( 'No backup files found. Backups are created automatically when SVG files are sanitized.', 'svg-shield' ); ?></p>
		<?php else : ?>
			<p>
				<?php
				printf(
					/* translators: %d: backup count */
					esc_html(
						_n( '%d backup file on disk.', '%d backup files on disk.', count( $backups ), 'svg-shield' )
					),
					count( $backups )
				);
				?>
			</p>
			<table class="svg-shield-table widefat fixed striped" role="table">
				<thead>
					<tr>
						<th scope="col"><?php esc_html_e( 'Filename', 'svg-shield' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Size', 'svg-shield' ); ?></th>
						<th scope="col"><?php esc_html_e( 'Created', 'svg-shield' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $backups as $backup ) : ?>
						<tr>
							<td><code><?php echo esc_html( $backup['name'] ); ?></code></td>
							<td><?php echo esc_html( size_format( $backup['size'] ) ); ?></td>
							<td><?php echo esc_html( $backup['date'] ); ?></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
	</div>

	<!-- System Info -->
	<div class="svg-shield-tool-card">
		<h2><?php esc_html_e( 'System Information', 'svg-shield' ); ?></h2>
		<table class="svg-shield-table widefat fixed" role="table">
			<tbody>
				<tr>
					<th scope="row"><?php esc_html_e( 'Plugin Version', 'svg-shield' ); ?></th>
					<td><?php echo esc_html( SVG_SHIELD_VERSION ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'PHP Version', 'svg-shield' ); ?></th>
					<td><?php echo esc_html( PHP_VERSION ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'WordPress Version', 'svg-shield' ); ?></th>
					<td><?php echo esc_html( get_bloginfo( 'version' ) ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'DOMDocument', 'svg-shield' ); ?></th>
					<td>
						<?php echo class_exists( 'DOMDocument' ) ? esc_html__( 'Available', 'svg-shield' ) : '<span style="color:#d63638">' . esc_html__( 'Not Available (required)', 'svg-shield' ) . '</span>'; ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'libxml Version', 'svg-shield' ); ?></th>
					<td><?php echo defined( 'LIBXML_VERSION' ) ? esc_html( LIBXML_VERSION ) : esc_html__( 'Unknown', 'svg-shield' ); ?></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Uploads Directory', 'svg-shield' ); ?></th>
					<td>
						<?php
						$upload_dir = wp_upload_dir();
						echo is_writable( $upload_dir['basedir'] )
							? esc_html__( 'Writable', 'svg-shield' )
							: '<span style="color:#d63638">' . esc_html__( 'Not writable', 'svg-shield' ) . '</span>';
						?>
					</td>
				</tr>
			</tbody>
		</table>
	</div>

</div>
