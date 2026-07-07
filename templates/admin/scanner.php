<?php
/**
 * Security Scanner page template.
 *
 * @var bool                $scan_running   Whether a scan is currently running.
 * @var array<string,mixed>|false $scan_progress Scan progress data.
 * @var int                 $svg_count      Total SVGs in library.
 */

defined( 'ABSPATH' ) || exit;
?>
<div class="wrap svg-shield-wrap">
	<?php $this->render_page_header( __( 'SVG Shield — Security Scanner', 'svg-shield' ) ); ?>

	<?php $this->display_notices(); ?>

	<div class="svg-shield-scanner-panel">

		<div class="svg-shield-panel">
			<h2 class="svg-shield-panel__title"><?php esc_html_e( 'Bulk Security Scan', 'svg-shield' ); ?></h2>
			<div class="svg-shield-panel__body">

				<p>
					<?php
					printf(
						/* translators: %d: SVG count */
						esc_html(
							_n(
								'Your Media Library contains %d SVG file.',
								'Your Media Library contains %d SVG files.',
								$svg_count,
								'svg-shield'
							)
						),
						(int) $svg_count
					);
					?>
				</p>

				<?php if ( $scan_running && $scan_progress ) : ?>
					<div class="svg-shield-progress-container" aria-live="polite" aria-label="<?php esc_attr_e( 'Scan progress', 'svg-shield' ); ?>">
						<div class="svg-shield-progress-bar" role="progressbar"
							aria-valuemin="0"
							aria-valuemax="<?php echo esc_attr( (string) ( $scan_progress['total'] ?? 100 ) ); ?>"
							aria-valuenow="<?php echo esc_attr( (string) ( $scan_progress['processed'] ?? 0 ) ); ?>">
							<div class="svg-shield-progress-bar__fill" style="width: <?php
								$pct = $scan_progress['total'] > 0
									? round( ( $scan_progress['processed'] / $scan_progress['total'] ) * 100 )
									: 0;
								echo esc_attr( $pct . '%' );
							?>"></div>
						</div>
						<p class="svg-shield-progress-text">
							<?php
							printf(
								/* translators: 1: processed count, 2: total count */
								esc_html__( 'Scanning: %1$d of %2$d files processed', 'svg-shield' ),
								(int) ( $scan_progress['processed'] ?? 0 ),
								(int) ( $scan_progress['total'] ?? 0 )
							);
							?>
						</p>
						<div class="svg-shield-scan-counts">
							<span class="svg-shield-badge svg-shield-badge--safe">
								<?php
								printf(
									/* translators: %d: safe count */
									esc_html__( '%d Safe', 'svg-shield' ),
									(int) ( $scan_progress['safe'] ?? 0 )
								);
								?>
							</span>
							<span class="svg-shield-badge svg-shield-badge--suspicious">
								<?php
								printf(
									/* translators: %d: suspicious count */
									esc_html__( '%d Suspicious', 'svg-shield' ),
									(int) ( $scan_progress['suspicious'] ?? 0 )
								);
								?>
							</span>
							<span class="svg-shield-badge svg-shield-badge--dangerous">
								<?php
								printf(
									/* translators: %d: dangerous count */
									esc_html__( '%d Dangerous', 'svg-shield' ),
									(int) ( $scan_progress['dangerous'] ?? 0 )
								);
								?>
							</span>
						</div>
					</div>
				<?php endif; ?>

				<!-- Scan Options -->
				<div class="svg-shield-scan-options" <?php echo $scan_running ? 'hidden' : ''; ?>>
					<fieldset>
						<legend class="svg-shield-fieldset-legend"><?php esc_html_e( 'Scan Options', 'svg-shield' ); ?></legend>

						<label class="svg-shield-checkbox-label">
							<input type="checkbox" id="svg-shield-dry-run" value="1">
							<?php esc_html_e( 'Dry Run (report only, no file modifications)', 'svg-shield' ); ?>
						</label>

						<label class="svg-shield-checkbox-label">
							<input type="checkbox" id="svg-shield-auto-remediate" value="1" checked>
							<?php esc_html_e( 'Auto-remediate detected threats (sanitize / quarantine)', 'svg-shield' ); ?>
						</label>
					</fieldset>
				</div>

				<!-- Action Buttons -->
				<div class="svg-shield-scan-actions">
					<?php if ( ! $scan_running ) : ?>
						<button type="button" id="svg-shield-start-scan" class="button button-primary"
							data-svg-count="<?php echo esc_attr( (string) $svg_count ); ?>">
							<?php esc_html_e( 'Start Security Scan', 'svg-shield' ); ?>
						</button>
					<?php else : ?>
						<button type="button" id="svg-shield-cancel-scan" class="button button-secondary">
							<?php esc_html_e( 'Cancel Scan', 'svg-shield' ); ?>
						</button>
					<?php endif; ?>
				</div>

				<!-- Scan Results Container (populated by JS) -->
				<div id="svg-shield-scan-results" class="svg-shield-scan-results" aria-live="polite" hidden></div>

			</div>
		</div>

	</div>

	<!-- Scan Results Table (for completed scan - JS-rendered) -->
	<div id="svg-shield-scan-complete-results" hidden>
		<h2><?php esc_html_e( 'Scan Results', 'svg-shield' ); ?></h2>
		<table class="svg-shield-table widefat fixed striped" role="table">
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'File', 'svg-shield' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Threat Level', 'svg-shield' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Findings', 'svg-shield' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Action Taken', 'svg-shield' ); ?></th>
				</tr>
			</thead>
			<tbody id="svg-shield-scan-results-body"></tbody>
		</table>
	</div>

</div>
