<?php
/**
 * Quarantine management template.
 *
 * @var array<int, array<string,mixed>> $entries   Quarantine entries.
 * @var int                             $total     Total entries count.
 * @var int                             $page      Current page.
 * @var int                             $per_page  Entries per page.
 * @var string                          $status    Current status filter.
 */

defined( 'ABSPATH' ) || exit;
?>
<div class="wrap svg-shield-wrap">
	<?php $this->render_page_header( __( 'SVG Shield — Quarantine', 'svg-shield' ) ); ?>

	<?php $this->display_notices(); ?>

	<?php if ( ! empty( $entries ) ) : ?>
		<p class="svg-shield-quarantine-desc">
			<?php
			esc_html_e(
				'Quarantined files are stored in a protected directory and cannot be accessed publicly. Review each file and either restore (false positive) or permanently delete.',
				'svg-shield'
			);
			?>
		</p>

		<table class="svg-shield-table widefat fixed striped" role="table">
			<thead>
				<tr>
					<th scope="col" class="column-filename"><?php esc_html_e( 'Original File', 'svg-shield' ); ?></th>
					<th scope="col" class="column-threat"><?php esc_html_e( 'Threat Level', 'svg-shield' ); ?></th>
					<th scope="col" class="column-date"><?php esc_html_e( 'Quarantined', 'svg-shield' ); ?></th>
					<th scope="col" class="column-actions"><?php esc_html_e( 'Actions', 'svg-shield' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $entries as $entry ) : ?>
					<tr id="quarantine-row-<?php echo esc_attr( (string) $entry['id'] ); ?>">
						<td>
							<strong><?php echo esc_html( basename( (string) $entry['original_path'] ) ); ?></strong>
							<div class="row-actions">
								<span class="file-path">
									<?php echo esc_html( $entry['original_path'] ); ?>
								</span>
							</div>
						</td>
						<td>
							<span class="svg-shield-badge svg-shield-badge--<?php echo esc_attr( (string) $entry['threat_level'] ); ?>">
								<?php echo esc_html( ucfirst( (string) $entry['threat_level'] ) ); ?>
							</span>
						</td>
						<td>
							<?php echo esc_html( mysql2date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (string) $entry['quarantined_at'] ) ); ?>
						</td>
						<td>
							<button type="button" class="button button-small svg-shield-restore-btn"
								data-quarantine-id="<?php echo esc_attr( (string) $entry['id'] ); ?>"
								aria-label="<?php echo esc_attr( sprintf( __( 'Restore %s', 'svg-shield' ), basename( (string) $entry['original_path'] ) ) ); ?>">
								<?php esc_html_e( 'Restore', 'svg-shield' ); ?>
							</button>
							<button type="button" class="button button-small button-link-delete svg-shield-delete-btn"
								data-quarantine-id="<?php echo esc_attr( (string) $entry['id'] ); ?>"
								aria-label="<?php echo esc_attr( sprintf( __( 'Delete %s permanently', 'svg-shield' ), basename( (string) $entry['original_path'] ) ) ); ?>">
								<?php esc_html_e( 'Delete Permanently', 'svg-shield' ); ?>
							</button>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>

		<!-- Pagination -->
		<?php
		$total_pages = (int) ceil( $total / $per_page );
		if ( $total_pages > 1 ) {
			$pagination = paginate_links(
				[
					'base'      => add_query_arg( 'paged', '%#%' ),
					'format'    => '',
					'prev_text' => __( '&laquo; Previous', 'svg-shield' ),
					'next_text' => __( 'Next &raquo;', 'svg-shield' ),
					'total'     => $total_pages,
					'current'   => $page,
				]
			);

			if ( $pagination ) {
				echo '<div class="tablenav bottom"><div class="tablenav-pages">';
				echo wp_kses_post( $pagination );
				echo '</div></div>';
			}
		}
		?>

	<?php else : ?>
		<div class="svg-shield-empty-state">
			<p class="svg-shield-empty-icon" aria-hidden="true">&#10004;</p>
			<h2><?php esc_html_e( 'No quarantined files.', 'svg-shield' ); ?></h2>
			<p><?php esc_html_e( 'Great news! No dangerous SVG files have been quarantined.', 'svg-shield' ); ?></p>
		</div>
	<?php endif; ?>

</div>
