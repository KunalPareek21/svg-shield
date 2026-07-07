<?php
/**
 * AjaxLogHandler - AJAX handler for log management.
 *
 * @package SVGShield\Admin
 */

declare(strict_types=1);

namespace SVGShield\Admin;

use SVGShield\Core\Container;
use SVGShield\Logging\LogRepository;

/**
 * Handles AJAX requests for log viewing and clearing.
 */
class AjaxLogHandler {

	/**
	 * @param Container $container DI container.
	 */
	public function __construct( private readonly Container $container ) {}

	/**
	 * Handle get_log_entries AJAX request.
	 *
	 * @return void
	 */
	public function handle_get_logs(): void {
		check_ajax_referer( 'svg_shield_nonce', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( [ 'message' => __( 'Insufficient permissions.', 'svg-shield' ) ], 403 );
			return;
		}

		/** @var LogRepository $repo */
		$repo = $this->container->get( LogRepository::class );
		$data = $repo->get_entries(
			[
				'per_page'   => absint( $_POST['per_page'] ?? 25 ),
				'page'       => absint( $_POST['page'] ?? 1 ),
				'severity'   => sanitize_text_field( wp_unslash( $_POST['severity'] ?? '' ) ),
				'event_type' => sanitize_text_field( wp_unslash( $_POST['event_type'] ?? '' ) ),
				'search'     => sanitize_text_field( wp_unslash( $_POST['s'] ?? '' ) ),
			]
		);

		wp_send_json_success( $data );
	}

	/**
	 * Handle clear_logs AJAX request.
	 *
	 * @return void
	 */
	public function handle_clear_logs(): void {
		check_ajax_referer( 'svg_shield_nonce', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( [ 'message' => __( 'Insufficient permissions.', 'svg-shield' ) ], 403 );
			return;
		}

		/** @var LogRepository $repo */
		$repo = $this->container->get( LogRepository::class );
		$repo->truncate();

		wp_send_json_success( [ 'message' => __( 'Log cleared.', 'svg-shield' ) ] );
	}
}
