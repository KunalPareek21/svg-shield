<?php
/**
 * Reusable empty state partial.
 *
 * Renders a centered empty state with icon, heading, and message.
 *
 * @var string      $icon     Emoji or character for the icon (default: ✓).
 * @var string      $heading  Heading text.
 * @var string      $message  Descriptive body text.
 * @var string|null $action_url   Optional action button URL.
 * @var string|null $action_label Optional action button label.
 */

defined( 'ABSPATH' ) || exit;

$icon         = $icon         ?? '&#10004;';
$heading      = $heading      ?? __( 'Nothing here yet.', 'svg-shield' );
$message      = $message      ?? '';
$action_url   = $action_url   ?? '';
$action_label = $action_label ?? '';
?>
<div class="svg-shield-empty-state">
	<p class="svg-shield-empty-icon" aria-hidden="true">
		<?php echo $icon; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
	</p>
	<h2><?php echo esc_html( $heading ); ?></h2>
	<?php if ( $message ) : ?>
		<p><?php echo esc_html( $message ); ?></p>
	<?php endif; ?>
	<?php if ( $action_url && $action_label ) : ?>
		<p>
			<a href="<?php echo esc_url( $action_url ); ?>" class="button button-primary">
				<?php echo esc_html( $action_label ); ?>
			</a>
		</p>
	<?php endif; ?>
</div>
