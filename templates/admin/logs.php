<?php
/**
 * Logs page template.
 *
 * @var array<int, array<string,mixed>> $entries    Log entries.
 * @var int                             $total      Total entry count.
 * @var int                             $page       Current page.
 * @var int                             $per_page   Entries per page.
 * @var string                          $severity   Current severity filter.
 * @var string                          $event_type Current event type filter.
 * @var string                          $search     Current search term.
 * @var array<string, int>              $stats      Summary stats.
 */

defined( 'ABSPATH' ) || exit;
?>
<div class="wrap svg-shield-wrap">
	<?php $this->render_page_header( __( 'SVG Shield — Security Log', 'svg-shield' ) ); ?>

	<?php $this->display_notices(); ?>

	<!-- Stats Row -->
	<div class="svg-shield-log-stats">
		<span class="svg-shield-log-stat">
			<?php
			printf(
				/* translators: %d: total log entries */
				esc_html__( 'Total: %d', 'svg-shield' ),
				(int) ( $stats['total'] ?? 0 )
			);
			?>
		</span>
		<span class="svg-shield-log-stat svg-shield-log-stat--warning">
			<?php
			printf(
				/* translators: %d: warning count */
				esc_html__( 'Warnings: %d', 'svg-shield' ),
				(int) ( $stats['warning'] ?? 0 )
			);
			?>
		</span>
		<span class="svg-shield-log-stat svg-shield-log-stat--critical">
			<?php
			printf(
				/* translators: %d: critical count */
				esc_html__( 'Critical: %d', 'svg-shield' ),
				(int) ( $stats['critical'] ?? 0 )
			);
			?>
		</span>
	</div>

	<!-- Filters -->
	<form method="get" class="svg-shield-log-filters" role="search">
		<input type="hidden" name="page" value="svg-shield-logs">

		<select name="severity" aria-label="<?php esc_attr_e( 'Filter by severity', 'svg-shield' ); ?>">
			<option value=""><?php esc_html_e( '— All Severities —', 'svg-shield' ); ?></option>
			<?php
			foreach ( [ 'info', 'warning', 'critical', 'error' ] as $sev ) {
				printf(
					'<option value="%s"%s>%s</option>',
					esc_attr( $sev ),
					selected( $severity, $sev, false ),
					esc_html( ucfirst( $sev ) )
				);
			}
			?>
		</select>

		<input type="search" name="s" value="<?php echo esc_attr( $search ); ?>"
			placeholder="<?php esc_attr_e( 'Search logs...', 'svg-shield' ); ?>"
			aria-label="<?php esc_attr_e( 'Search log entries', 'svg-shield' ); ?>">

		<button type="submit" class="button"><?php esc_html_e( 'Filter', 'svg-shield' ); ?></button>

		<?php if ( $severity || $search ) : ?>
			<a href="<?php echo esc_url( admin_url( 'admin.php?page=svg-shield-logs' ) ); ?>" class="button">
				<?php esc_html_e( 'Clear', 'svg-shield' ); ?>
			</a>
		<?php endif; ?>
	</form>

	<?php if ( ! empty( $entries ) ) : ?>
		<table class="svg-shield-table widefat fixed striped" role="table">
			<thead>
				<tr>
					<th scope="col" class="column-severity"><?php esc_html_e( 'Level', 'svg-shield' ); ?></th>
					<th scope="col" class="column-event"><?php esc_html_e( 'Event', 'svg-shield' ); ?></th>
					<th scope="col" class="column-file"><?php esc_html_e( 'File', 'svg-shield' ); ?></th>
					<th scope="col" class="column-message"><?php esc_html_e( 'Message', 'svg-shield' ); ?></th>
					<th scope="col" class="column-user"><?php esc_html_e( 'User', 'svg-shield' ); ?></th>
					<th scope="col" class="column-date"><?php esc_html_e( 'Date', 'svg-shield' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $entries as $entry ) : ?>
					<tr class="svg-shield-log-row svg-shield-log-row--<?php echo esc_attr( (string) $entry['severity'] ); ?>">
						<td>
							<span class="svg-shield-badge svg-shield-badge--<?php echo esc_attr( (string) $entry['severity'] ); ?>">
								<?php echo esc_html( strtoupper( (string) $entry['severity'] ) ); ?>
							</span>
						</td>
						<td><code><?php echo esc_html( (string) $entry['event_type'] ); ?></code></td>
						<td>
							<?php if ( ! empty( $entry['file_path'] ) ) : ?>
								<span title="<?php echo esc_attr( (string) $entry['file_path'] ); ?>">
									<?php echo esc_html( basename( (string) $entry['file_path'] ) ); ?>
								</span>
							<?php else : ?>
								<span class="svg-shield-na">—</span>
							<?php endif; ?>
						</td>
						<td><?php echo esc_html( wp_trim_words( (string) $entry['message'], 15 ) ); ?></td>
						<td>
							<?php
							$user = $entry['user_id'] ? get_user_by( 'id', (int) $entry['user_id'] ) : false;
							echo $user ? esc_html( $user->user_login ) : esc_html__( 'System', 'svg-shield' );
							?>
						</td>
						<td><?php echo esc_html( mysql2date( get_option( 'date_format' ) . ' H:i', (string) $entry['created_at'] ) ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>

		<!-- Pagination -->
		<?php
		$total_pages = (int) ceil( $total / $per_page );
		if ( $total_pages > 1 ) :
			$pagination = paginate_links(
				[
					'base'      => add_query_arg( 'paged', '%#%' ),
					'format'    => '',
					'prev_text' => __( '&laquo;', 'svg-shield' ),
					'next_text' => __( '&raquo;', 'svg-shield' ),
					'total'     => $total_pages,
					'current'   => $page,
				]
			);
			?>
			<div class="tablenav bottom">
				<div class="tablenav-pages">
					<?php echo wp_kses_post( $pagination ); ?>
				</div>
			</div>
		<?php endif; ?>

	<?php else : ?>
		<div class="svg-shield-empty-state">
			<p><?php esc_html_e( 'No log entries found.', 'svg-shield' ); ?></p>
		</div>
	<?php endif; ?>

</div>
