<?php
/**
 * Permissions admin page - role-based SVG upload access control.
 *
 * @package SVGShield\Admin\Pages
 */

declare(strict_types=1);

namespace SVGShield\Admin\Pages;

use SVGShield\Admin\AdminPage;
use SVGShield\Uploads\CapabilityChecker;

/**
 * Allows admins to configure which WordPress user roles can upload SVG files.
 */
class PermissionsPage extends AdminPage {

	/**
	 * Render the permissions page.
	 *
	 * @return void
	 */
	public function render(): void {
		/** @var CapabilityChecker $checker */
		$checker = $this->container->get( CapabilityChecker::class );
		$roles   = $checker->get_roles_with_status();

		$this->display_notices();
		$this->render_template( 'permissions', [ 'roles' => $roles ] );
	}

	/**
	 * Handle permissions form save.
	 *
	 * @return void
	 */
	public function handle_save(): void {
		/** @var CapabilityChecker $checker */
		$checker = $this->container->get( CapabilityChecker::class );

		$allowed = isset( $_POST['allowed_roles'] ) && is_array( $_POST['allowed_roles'] )
			? array_map( 'sanitize_key', (array) $_POST['allowed_roles'] )
			: [ 'administrator' ];

		$checker->set_allowed_roles( $allowed );

		$this->add_success_notice( __( 'Upload permissions saved.', 'svg-shield' ), 'permissions_saved' );
		$this->redirect_to( 'permissions', [ 'updated' => '1' ] );
	}
}
