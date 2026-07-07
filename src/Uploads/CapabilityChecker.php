<?php
/**
 * CapabilityChecker - role-based SVG upload permission management.
 *
 * @package SVGShield\Uploads
 */

declare(strict_types=1);

namespace SVGShield\Uploads;

use SVGShield\Utils\OptionManager;

/**
 * Checks whether the current user has permission to upload SVG files.
 *
 * WordPress does not distinguish upload permissions by file type.
 * This class enforces fine-grained role-based access for SVG specifically.
 */
class CapabilityChecker {

	/**
	 * @param OptionManager $options Plugin option manager.
	 */
	public function __construct( private readonly OptionManager $options ) {}

	/**
	 * Whether the current user can upload SVG files.
	 *
	 * Checks against the configured list of allowed roles.
	 * Administrators are always allowed (cannot be removed by settings).
	 *
	 * @param int|null $user_id Optional user ID. Defaults to current user.
	 * @return bool
	 */
	public function current_user_can_upload_svg( ?int $user_id = null ): bool {
		$user = $user_id ? get_user_by( 'id', $user_id ) : wp_get_current_user();

		if ( ! $user || ! $user->exists() ) {
			return false;
		}

		// Administrators always have access.
		if ( user_can( $user, 'manage_options' ) ) {
			return true;
		}

		$allowed_roles = $this->options->get( 'allowed_roles', [ 'administrator' ] );

		// Check if any of the user's roles are in the allowed list.
		$user_roles = (array) $user->roles;
		$overlap    = array_intersect( $user_roles, $allowed_roles );

		return ! empty( $overlap );
	}

	/**
	 * Get list of all WordPress roles with their permission status.
	 *
	 * @return array<string, array{name: string, allowed: bool}>
	 */
	public function get_roles_with_status(): array {
		$wp_roles     = wp_roles();
		$allowed_roles = $this->options->get( 'allowed_roles', [ 'administrator' ] );
		$result       = [];

		foreach ( $wp_roles->roles as $role_slug => $role_data ) {
			$result[ $role_slug ] = [
				'name'    => translate_user_role( $role_data['name'] ),
				'allowed' => in_array( $role_slug, $allowed_roles, true ),
			];
		}

		return $result;
	}

	/**
	 * Update the list of roles allowed to upload SVGs.
	 *
	 * Administrators are always included regardless of input.
	 *
	 * @param string[] $roles Array of role slugs to allow.
	 * @return void
	 */
	public function set_allowed_roles( array $roles ): void {
		// Sanitize and ensure 'administrator' is always included.
		$sanitized = array_map( 'sanitize_key', $roles );

		if ( ! in_array( 'administrator', $sanitized, true ) ) {
			$sanitized[] = 'administrator';
		}

		$this->options->set( 'allowed_roles', array_values( array_unique( $sanitized ) ) );
	}
}
