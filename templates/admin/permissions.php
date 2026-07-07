<?php
/**
 * Permissions page template.
 *
 * @var array<string, array{name: string, allowed: bool}> $roles WordPress roles.
 */

defined( 'ABSPATH' ) || exit;
?>
<div class="wrap svg-shield-wrap">
	<?php $this->render_page_header( __( 'SVG Shield — Upload Permissions', 'svg-shield' ) ); ?>

	<?php $this->display_notices(); ?>

	<p><?php esc_html_e( 'Select which user roles are permitted to upload SVG files. Administrators are always allowed and cannot be removed.', 'svg-shield' ); ?></p>

	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<?php wp_nonce_field( 'svg_shield_save_permissions' ); ?>
		<input type="hidden" name="action" value="svg_shield_save_permissions">

		<table class="svg-shield-table widefat fixed" role="table">
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'Role', 'svg-shield' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Can Upload SVGs', 'svg-shield' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $roles as $role_slug => $role_data ) : ?>
					<tr>
						<th scope="row"><?php echo esc_html( $role_data['name'] ); ?></th>
						<td>
							<label>
								<input type="checkbox"
									name="allowed_roles[]"
									value="<?php echo esc_attr( $role_slug ); ?>"
									<?php checked( $role_data['allowed'] ); ?>
									<?php disabled( 'administrator' === $role_slug ); ?>>
								<?php if ( 'administrator' === $role_slug ) : ?>
									<em><?php esc_html_e( '(always allowed)', 'svg-shield' ); ?></em>
								<?php else : ?>
									<?php esc_html_e( 'Allow', 'svg-shield' ); ?>
								<?php endif; ?>
							</label>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>

		<?php submit_button( __( 'Save Permissions', 'svg-shield' ) ); ?>
	</form>
</div>
