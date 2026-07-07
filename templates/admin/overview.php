<?php
/**
 * Overview/Dashboard template.
 *
 * Available variables:
 * @var array<string, int>  $stats           Log summary stats.
 * @var array<string, mixed> $quarantine_data Quarantine summary.
 * @var int                  $svg_count       Total SVG files in library.
 * @var bool                 $scan_running    Whether a bulk scan is running.
 */

defined( 'ABSPATH' ) || exit;
?>
<div class="wrap svg-shield-wrap">
	<?php $this->render_page_header( __( 'SVG Shield — Overview', 'svg-shield' ) ); ?>

	<?php $this->display_notices(); ?>

	<div class="svg-shield-stats-grid">

		<!-- Total SVG Files -->
		<div class="svg-shield-stat-card">
			<div class="svg-shield-stat-icon svg-shield-stat-icon--primary" aria-hidden="true">&#128196;</div>
			<div class="svg-shield-stat-body">
				<span class="svg-shield-stat-value"><?php echo esc_html( number_format_i18n( $svg_count ) ); ?></span>
				<span class="svg-shield-stat-label"><?php esc_html_e( 'SVG Files in Library', 'svg-shield' ); ?></span>
			</div>
		</div>

		<!-- Total Log Events -->
		<div class="svg-shield-stat-card">
			<div class="svg-shield-stat-icon svg-shield-stat-icon--info" aria-hidden="true">&#128221;</div>
			<div class="svg-shield-stat-body">
				<span class="svg-shield-stat-value"><?php echo esc_html( number_format_i18n( $stats['total'] ?? 0 ) ); ?></span>
				<span class="svg-shield-stat-label"><?php esc_html_e( 'Security Events Logged', 'svg-shield' ); ?></span>
			</div>
		</div>

		<!-- Warnings -->
		<div class="svg-shield-stat-card">
			<div class="svg-shield-stat-icon svg-shield-stat-icon--warning" aria-hidden="true">&#9888;</div>
			<div class="svg-shield-stat-body">
				<span class="svg-shield-stat-value"><?php echo esc_html( number_format_i18n( $stats['warning'] ?? 0 ) ); ?></span>
				<span class="svg-shield-stat-label"><?php esc_html_e( 'Suspicious Files', 'svg-shield' ); ?></span>
			</div>
		</div>

		<!-- Critical Threats -->
		<div class="svg-shield-stat-card">
			<div class="svg-shield-stat-icon svg-shield-stat-icon--danger" aria-hidden="true">&#128683;</div>
			<div class="svg-shield-stat-body">
				<span class="svg-shield-stat-value"><?php echo esc_html( number_format_i18n( $stats['critical'] ?? 0 ) ); ?></span>
				<span class="svg-shield-stat-label"><?php esc_html_e( 'Dangerous Files Blocked', 'svg-shield' ); ?></span>
			</div>
		</div>

	</div><!-- .svg-shield-stats-grid -->

	<div class="svg-shield-panels">

		<!-- Quick Actions -->
		<div class="svg-shield-panel">
			<h2 class="svg-shield-panel__title"><?php esc_html_e( 'Quick Actions', 'svg-shield' ); ?></h2>
			<div class="svg-shield-panel__body">
				<?php if ( $scan_running ) : ?>
					<div class="notice notice-info inline">
						<p><?php esc_html_e( 'A security scan is currently running in the background.', 'svg-shield' ); ?></p>
					</div>
				<?php endif; ?>

				<a href="<?php echo esc_url( admin_url( 'admin.php?page=svg-shield-scanner' ) ); ?>"
				   class="button button-primary svg-shield-btn">
					<?php esc_html_e( 'Run Security Scan', 'svg-shield' ); ?>
				</a>

				<a href="<?php echo esc_url( admin_url( 'admin.php?page=svg-shield-logs' ) ); ?>"
				   class="button svg-shield-btn">
					<?php esc_html_e( 'View Logs', 'svg-shield' ); ?>
				</a>

				<a href="<?php echo esc_url( admin_url( 'admin.php?page=svg-shield-quarantine' ) ); ?>"
				   class="button svg-shield-btn">
					<?php esc_html_e( 'Review Quarantine', 'svg-shield' ); ?>
				</a>
			</div>
		</div><!-- .svg-shield-panel -->

		<!-- Recent Quarantine -->
		<div class="svg-shield-panel">
			<h2 class="svg-shield-panel__title"><?php esc_html_e( 'Recently Quarantined', 'svg-shield' ); ?></h2>
			<div class="svg-shield-panel__body">
				<?php if ( empty( $quarantine_data['entries'] ) ) : ?>
					<p class="svg-shield-empty"><?php esc_html_e( 'No quarantined files. Your library is clean!', 'svg-shield' ); ?></p>
				<?php else : ?>
					<table class="svg-shield-table widefat fixed striped" role="table">
						<thead>
							<tr>
								<th scope="col"><?php esc_html_e( 'File', 'svg-shield' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Threat', 'svg-shield' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Date', 'svg-shield' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( $quarantine_data['entries'] as $entry ) : ?>
								<tr>
									<td><?php echo esc_html( basename( $entry['original_path'] ) ); ?></td>
									<td>
										<span class="svg-shield-badge svg-shield-badge--<?php echo esc_attr( $entry['threat_level'] ); ?>">
											<?php echo esc_html( ucfirst( $entry['threat_level'] ) ); ?>
										</span>
									</td>
									<td><?php echo esc_html( mysql2date( get_option( 'date_format' ), $entry['quarantined_at'] ) ); ?></td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
					<p>
						<a href="<?php echo esc_url( admin_url( 'admin.php?page=svg-shield-quarantine' ) ); ?>">
							<?php esc_html_e( 'View all quarantined files →', 'svg-shield' ); ?>
						</a>
					</p>
				<?php endif; ?>
			</div>
		</div><!-- .svg-shield-panel -->

	</div><!-- .svg-shield-panels -->

	<!-- Plugin Info -->
	<div class="svg-shield-footer-info">
		<p>
			<?php
			printf(
				/* translators: %s: plugin version */
				esc_html__( 'SVG Shield v%s — Security-First SVG Management for WordPress.', 'svg-shield' ),
				esc_html( SVG_SHIELD_VERSION )
			);
			?>
		</p>
	</div>

</div><!-- .svg-shield-wrap -->
