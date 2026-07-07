<?php
/**
 * AjaxScanHandler - handles AJAX requests for scan operations.
 *
 * @package SVGShield\Scanner
 */

declare(strict_types=1);

namespace SVGShield\Scanner;

use SVGShield\Core\Container;

/**
 * Processes admin AJAX requests for single-file and bulk scanning.
 */
class AjaxScanHandler {

	/**
	 * @param Container $container DI container.
	 */
	public function __construct( private readonly Container $container ) {}

	/**
	 * Handle: svg_shield_scan_file
	 * Scans a single SVG file by attachment ID.
	 *
	 * @return void
	 */
	public function handle_scan_file(): void {
		check_ajax_referer( 'svg_shield_nonce', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( [ 'message' => __( 'Insufficient permissions.', 'svg-shield' ) ], 403 );
			return;
		}

		$attachment_id = isset( $_POST['attachment_id'] ) ? absint( $_POST['attachment_id'] ) : 0;
		if ( ! $attachment_id ) {
			wp_send_json_error( [ 'message' => __( 'Invalid attachment ID.', 'svg-shield' ) ], 400 );
			return;
		}

		$file_path = get_attached_file( $attachment_id );
		if ( ! $file_path || ! file_exists( $file_path ) ) {
			wp_send_json_error( [ 'message' => __( 'File not found.', 'svg-shield' ) ], 404 );
			return;
		}

		/** @var SecurityScanner $scanner */
		$scanner = $this->container->get( SecurityScanner::class );
		$result  = $scanner->scan( $file_path );

		wp_send_json_success( $result->to_array() );
	}

	/**
	 * Handle: svg_shield_bulk_scan
	 * Starts or advances a bulk scan session.
	 *
	 * @return void
	 */
	public function handle_bulk_scan(): void {
		check_ajax_referer( 'svg_shield_nonce', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( [ 'message' => __( 'Insufficient permissions.', 'svg-shield' ) ], 403 );
			return;
		}

		/** @var BulkScanner $bulk */
		$bulk   = $this->container->get( BulkScanner::class );
		$action = isset( $_POST['scan_action'] ) ? sanitize_text_field( wp_unslash( $_POST['scan_action'] ) ) : 'start';

		if ( 'start' === $action ) {
			$dry_run        = isset( $_POST['dry_run'] ) && '1' === $_POST['dry_run'];
			$auto_remediate = isset( $_POST['auto_remediate'] ) && '1' === $_POST['auto_remediate'];
			$session        = $bulk->start_scan_session( $dry_run, $auto_remediate );
			wp_send_json_success( $session );
			return;
		}

		if ( 'chunk' === $action ) {
			$chunk = $bulk->process_next_chunk();
			wp_send_json_success( $chunk );
			return;
		}

		if ( 'progress' === $action ) {
			$progress = $bulk->get_progress();
			wp_send_json_success( $progress ?: [ 'status' => 'idle' ] );
			return;
		}

		if ( 'cancel' === $action ) {
			$bulk->cancel_scan();
			wp_send_json_success( [ 'message' => __( 'Scan cancelled.', 'svg-shield' ) ] );
			return;
		}

		wp_send_json_error( [ 'message' => __( 'Unknown scan action.', 'svg-shield' ) ], 400 );
	}
}
