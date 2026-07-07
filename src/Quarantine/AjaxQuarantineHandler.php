<?php
/**
 * AjaxQuarantineHandler - handles quarantine AJAX requests.
 *
 * @package SVGShield\Quarantine
 */

declare(strict_types=1);

namespace SVGShield\Quarantine;

use SVGShield\Core\Container;

/**
 * Processes admin AJAX actions for quarantine management.
 */
class AjaxQuarantineHandler {

	/**
	 * @param Container $container DI container.
	 */
	public function __construct( private readonly Container $container ) {}

	/**
	 * Handle quarantine action (quarantine a specific file by attachment ID).
	 *
	 * @return void
	 */
	public function handle_quarantine(): void {
		check_ajax_referer( 'svg_shield_nonce', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( [ 'message' => __( 'Insufficient permissions.', 'svg-shield' ) ], 403 );
			return;
		}

		$quarantine_id = isset( $_POST['quarantine_id'] ) ? absint( $_POST['quarantine_id'] ) : 0;
		$action        = isset( $_POST['quarantine_action'] )
			? sanitize_text_field( wp_unslash( $_POST['quarantine_action'] ) )
			: '';

		/** @var QuarantineManager $quarantine */
		$quarantine = $this->container->get( QuarantineManager::class );

		switch ( $action ) {
			case 'restore':
				$result = $quarantine->restore_file( $quarantine_id );
				break;

			case 'delete':
				$result = $quarantine->delete_permanently( $quarantine_id );
				break;

			default:
				wp_send_json_error( [ 'message' => __( 'Unknown quarantine action.', 'svg-shield' ) ], 400 );
				return;
		}

		if ( $result['success'] ) {
			wp_send_json_success( $result );
		} else {
			wp_send_json_error( $result, 500 );
		}
	}

	/**
	 * Handle restore action.
	 *
	 * @return void
	 */
	public function handle_restore(): void {
		$this->handle_quarantine();
	}
}
