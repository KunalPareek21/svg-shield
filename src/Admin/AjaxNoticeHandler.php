<?php
/**
 * AjaxNoticeHandler - dismissible admin notice handler.
 *
 * @package SVGShield\Admin
 */

declare(strict_types=1);

namespace SVGShield\Admin;

use SVGShield\Core\Container;

/**
 * Handles AJAX requests for dismissing admin notices.
 */
class AjaxNoticeHandler {

	/**
	 * @param Container $container DI container.
	 */
	public function __construct( private readonly Container $container ) {}

	/**
	 * Handle notice dismissal.
	 *
	 * @return void
	 */
	public function handle_dismiss(): void {
		check_ajax_referer( 'svg_shield_nonce', 'nonce' );

		if ( ! is_user_logged_in() ) {
			wp_send_json_error( [ 'message' => __( 'Not logged in.', 'svg-shield' ) ], 403 );
			return;
		}

		$notice_key = sanitize_key( $_POST['notice_key'] ?? '' );
		if ( $notice_key ) {
			delete_transient( 'svg_shield_admin_notice_' . $notice_key );
			update_user_meta( get_current_user_id(), 'svg_shield_dismissed_' . $notice_key, '1' );
		}

		wp_send_json_success();
	}
}
