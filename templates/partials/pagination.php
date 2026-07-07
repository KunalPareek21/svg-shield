<?php
/**
 * Reusable pagination partial.
 *
 * Renders WordPress-native paginate_links() output with consistent styling.
 *
 * @var int    $total      Total number of items.
 * @var int    $per_page   Items per page.
 * @var int    $page       Current page number.
 * @var string $base_url   Base URL for page links (default: current URL).
 */

defined( 'ABSPATH' ) || exit;

$total    = (int) ( $total    ?? 0 );
$per_page = (int) ( $per_page ?? 25 );
$page     = (int) ( $page     ?? 1 );
$base_url = $base_url ?? '';

$total_pages = $per_page > 0 ? (int) ceil( $total / $per_page ) : 0;

if ( $total_pages <= 1 ) {
	return;
}

$base_href = $base_url ?: add_query_arg( [] );

$pagination = paginate_links(
	[
		'base'      => add_query_arg( 'paged', '%#%', $base_href ),
		'format'    => '',
		'prev_text' => __( '&laquo; Previous', 'svg-shield' ),
		'next_text' => __( 'Next &raquo;', 'svg-shield' ),
		'total'     => $total_pages,
		'current'   => $page,
		'type'      => 'plain',
	]
);

if ( ! $pagination ) {
	return;
}
?>
<nav class="tablenav bottom" aria-label="<?php esc_attr_e( 'Table navigation', 'svg-shield' ); ?>">
	<div class="tablenav-pages">
		<span class="displaying-num">
			<?php
			printf(
				/* translators: %d: total item count */
				esc_html( _n( '%d item', '%d items', $total, 'svg-shield' ) ),
				(int) $total
			);
			?>
		</span>
		<span class="pagination-links">
			<?php echo wp_kses_post( $pagination ); ?>
		</span>
	</div>
</nav>
