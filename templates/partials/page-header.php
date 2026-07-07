<?php
/**
 * Reusable page header partial.
 *
 * Renders the consistent SVG Shield page header with title and optional
 * action button.
 *
 * Variables passed from calling template or render_template():
 *
 * @var string      $header_title  Page title text.
 * @var string|null $action_url    Optional URL for header action button.
 * @var string|null $action_label  Optional label for header action button.
 * @var string|null $action_class  Optional CSS class for action button (default: 'button button-primary').
 */

defined( 'ABSPATH' ) || exit;

$header_title  = $header_title ?? '';
$action_url    = $action_url   ?? '';
$action_label  = $action_label ?? '';
$action_class  = $action_class ?? 'button button-primary';
?>
<div class="svg-shield-header">
	<h1 class="svg-shield-title">
		<span class="svg-shield-logo" aria-hidden="true">
			<svg xmlns="http://www.w3.org/2000/svg" width="22" height="22" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true" focusable="false">
				<path d="M10 1L2 5v6c0 5.5 3.8 9.7 8 10 4.2-.3 8-4.5 8-10V5L10 1z" fill-rule="evenodd" clip-rule="evenodd"/>
				<path d="M8.5 12.5l-2-2 1.1-1.1 1 1 2.8-2.8 1.1 1L8.5 12.5z" fill="#fff"/>
			</svg>
		</span>
		<?php echo esc_html( $header_title ); ?>
	</h1>

	<?php if ( $action_url && $action_label ) : ?>
		<a href="<?php echo esc_url( $action_url ); ?>" class="<?php echo esc_attr( $action_class ); ?>">
			<?php echo esc_html( $action_label ); ?>
		</a>
	<?php endif; ?>
</div>
