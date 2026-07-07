<?php
/**
 * Reusable badge/pill partial.
 *
 * Renders a colored badge for threat levels, severity, or status.
 *
 * @var string $level   Badge variant: 'safe' | 'suspicious' | 'dangerous' | 'warning' | 'critical' | 'error' | 'info'
 * @var string $label   Badge text (will be escaped).
 * @var bool   $uppercase  Whether to display text in uppercase (default true).
 */

defined( 'ABSPATH' ) || exit;

$level     = $level     ?? 'info';
$label     = $label     ?? $level;
$uppercase = $uppercase ?? false;

$allowed = [ 'safe', 'suspicious', 'dangerous', 'warning', 'critical', 'error', 'info' ];
if ( ! in_array( $level, $allowed, true ) ) {
	$level = 'info';
}

$display_label = $uppercase ? strtoupper( $label ) : ucfirst( $label );
?>
<span class="svg-shield-badge svg-shield-badge--<?php echo esc_attr( $level ); ?>">
	<?php echo esc_html( $display_label ); ?>
</span>
