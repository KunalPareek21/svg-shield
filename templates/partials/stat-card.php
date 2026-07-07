<?php
/**
 * Reusable stat card partial.
 *
 * Renders a single statistics card for the overview dashboard.
 *
 * @var string $icon   Emoji or HTML character for icon.
 * @var string $value  The statistic value (number or text).
 * @var string $label  Descriptive label text.
 * @var string $variant Icon color variant: 'primary' | 'info' | 'warning' | 'danger'.
 * @var string $link   Optional URL to link the card.
 */

defined( 'ABSPATH' ) || exit;

$icon    = $icon    ?? '';
$value   = $value   ?? '0';
$label   = $label   ?? '';
$variant = $variant ?? 'primary';
$link    = $link    ?? '';

$allowed_variants = [ 'primary', 'info', 'warning', 'danger' ];
if ( ! in_array( $variant, $allowed_variants, true ) ) {
	$variant = 'primary';
}
?>
<div class="svg-shield-stat-card">
	<div class="svg-shield-stat-icon svg-shield-stat-icon--<?php echo esc_attr( $variant ); ?>" aria-hidden="true">
		<?php echo $icon; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pre-validated ?>
	</div>
	<div class="svg-shield-stat-body">
		<?php if ( $link ) : ?>
			<a href="<?php echo esc_url( $link ); ?>" class="svg-shield-stat-link">
				<span class="svg-shield-stat-value"><?php echo esc_html( $value ); ?></span>
			</a>
		<?php else : ?>
			<span class="svg-shield-stat-value"><?php echo esc_html( $value ); ?></span>
		<?php endif; ?>
		<span class="svg-shield-stat-label"><?php echo esc_html( $label ); ?></span>
	</div>
</div>
