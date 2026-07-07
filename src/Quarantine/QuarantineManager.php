<?php
/**
 * QuarantineManager - moves dangerous SVG files to a protected quarantine area.
 *
 * @package SVGShield\Quarantine
 */

declare(strict_types=1);

namespace SVGShield\Quarantine;

use SVGShield\Logging\Logger;
use SVGShield\Security\ThreatResult;
use SVGShield\Utils\FileHelper;

/**
 * Manages the quarantine lifecycle:
 * - Move dangerous files to protected directory.
 * - Record quarantine in database.
 * - Support admin review and restoration.
 * - Permanent deletion after review.
 */
class QuarantineManager {

	/** @var string Quarantine directory relative to uploads. */
	private const QUARANTINE_DIR = 'svg-shield-quarantine';

	/** @var string Database table name (without prefix). */
	private const TABLE = 'svg_shield_quarantine';

	/**
	 * @param BackupManager $backup      Backup manager.
	 * @param Logger        $logger      Plugin logger.
	 * @param FileHelper    $file_helper File utility helper.
	 */
	public function __construct(
		private readonly BackupManager $backup,
		private readonly Logger $logger,
		private readonly FileHelper $file_helper
	) {}

	/**
	 * Quarantine a dangerous SVG file.
	 *
	 * Process:
	 * 1. Create backup copy of original file.
	 * 2. Move file to quarantine directory.
	 * 3. Record quarantine entry in database.
	 *
	 * @param string          $file_path     Absolute path to file to quarantine.
	 * @param ThreatResult    $scan_result   Scan result driving the quarantine.
	 * @param int             $attachment_id Optional WordPress attachment ID.
	 * @return array{success: bool, id: int|null, quarantine_path: string, message: string}
	 */
	public function quarantine_file(
		string $file_path,
		ThreatResult $scan_result,
		int $attachment_id = 0
	): array {
		if ( ! file_exists( $file_path ) ) {
			return [
				'success'         => false,
				'id'              => null,
				'quarantine_path' => '',
				'message'         => __( 'File not found.', 'svg-shield' ),
			];
		}

		// Step 1: Backup.
		$backup_result = $this->backup->backup_file( $file_path );
		$backup_path   = $backup_result['backup_path'];

		// Step 2: Move to quarantine.
		$quarantine_dir = $this->get_quarantine_dir();
		if ( ! $quarantine_dir ) {
			return [
				'success'         => false,
				'id'              => null,
				'quarantine_path' => '',
				'message'         => __( 'Could not create quarantine directory.', 'svg-shield' ),
			];
		}

		$timestamp       = gmdate( 'Ymd_His' );
		$safe_name       = sanitize_file_name( $timestamp . '_' . basename( $file_path ) );
		$quarantine_path = trailingslashit( $quarantine_dir ) . $safe_name;

		// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged
		$moved = rename( $file_path, $quarantine_path );
		if ( ! $moved ) {
			// rename() may fail cross-device — fall back to copy + delete.
			$copied  = copy( $file_path, $quarantine_path );
			$deleted = $copied && unlink( $file_path );
			if ( ! $copied || ! $deleted ) {
				// Clean up partial copy if unlink failed.
				if ( $copied && ! $deleted && file_exists( $quarantine_path ) ) {
					unlink( $quarantine_path );
				}
				return [
					'success'         => false,
					'id'              => null,
					'quarantine_path' => '',
					'message'         => __( 'Failed to move file to quarantine.', 'svg-shield' ),
				];
			}
		}
		// phpcs:enable WordPress.PHP.NoSilencedErrors.Discouraged

		// Step 3: Record in database.
		$record_id = $this->record_quarantine(
			$file_path,
			$quarantine_path,
			$backup_path,
			$scan_result
		);

		// Step 4: If WordPress attachment - update post to point to quarantine or remove.
		if ( $attachment_id ) {
			// Mark attachment as quarantined with meta.
			update_post_meta( $attachment_id, '_svg_shield_quarantined', '1' );
			update_post_meta( $attachment_id, '_svg_shield_quarantine_id', $record_id );
		}

		$this->logger->critical(
			'file_quarantined',
			$file_path,
			sprintf(
				'File quarantined: %s (threat: %s)',
				basename( $file_path ),
				$scan_result->level->value
			),
			[
				'original_path'   => $file_path,
				'quarantine_path' => $quarantine_path,
				'backup_path'     => $backup_path,
				'threat_level'    => $scan_result->level->value,
				'quarantine_id'   => $record_id,
			]
		);

		return [
			'success'         => true,
			'id'              => $record_id,
			'quarantine_path' => $quarantine_path,
			'message'         => sprintf(
				/* translators: %s: filename */
				__( 'File %s has been quarantined.', 'svg-shield' ),
				basename( $file_path )
			),
		];
	}

	/**
	 * Restore a quarantined file to its original location.
	 *
	 * Used when admin reviews and approves a quarantined file
	 * (e.g. false positive scenario).
	 *
	 * @param int $quarantine_id Database record ID.
	 * @return array{success: bool, message: string}
	 */
	public function restore_file( int $quarantine_id ): array {
		global $wpdb;

		$record = $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->prepare(
				"SELECT * FROM {$wpdb->prefix}" . self::TABLE . " WHERE id = %d", // phpcs:ignore
				$quarantine_id
			),
			ARRAY_A
		);

		if ( ! $record ) {
			return [
				'success' => false,
				'message' => __( 'Quarantine record not found.', 'svg-shield' ),
			];
		}

		$quarantine_path = $record['quarantine_path'];
		$original_path   = $record['original_path'];

		if ( ! file_exists( $quarantine_path ) ) {
			return [
				'success' => false,
				'message' => __( 'Quarantined file not found on disk.', 'svg-shield' ),
			];
		}

		// Validate the destination path is inside the uploads directory.
		$upload_base = wp_upload_dir()['basedir'];
		if ( ! str_starts_with( $original_path, $upload_base ) ) {
			return [
				'success' => false,
				'message' => __( 'Restore path is outside uploads directory.', 'svg-shield' ),
			];
		}

		// Ensure parent directory exists.
		wp_mkdir_p( dirname( $original_path ) );

		if ( ! rename( $quarantine_path, $original_path ) ) {
			return [
				'success' => false,
				'message' => __( 'Failed to restore file.', 'svg-shield' ),
			];
		}

		// Update database record.
		$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->prefix . self::TABLE,
			[
				'status'      => 'restored',
				'reviewed_by' => get_current_user_id(),
				'reviewed_at' => current_time( 'mysql' ),
			],
			[ 'id' => $quarantine_id ],
			[ '%s', '%d', '%s' ],
			[ '%d' ]
		);

		$this->logger->warning(
			'file_restored',
			$original_path,
			sprintf(
				'Quarantined file restored by admin: %s',
				basename( $original_path )
			),
			[ 'quarantine_id' => $quarantine_id, 'restored_by' => get_current_user_id() ]
		);

		return [
			'success' => true,
			'message' => __( 'File restored successfully.', 'svg-shield' ),
		];
	}

	/**
	 * Permanently delete a quarantined file.
	 *
	 * @param int $quarantine_id Database record ID.
	 * @return array{success: bool, message: string}
	 */
	public function delete_permanently( int $quarantine_id ): array {
		global $wpdb;

		$record = $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->prepare(
				"SELECT * FROM {$wpdb->prefix}" . self::TABLE . " WHERE id = %d", // phpcs:ignore
				$quarantine_id
			),
			ARRAY_A
		);

		if ( ! $record ) {
			return [
				'success' => false,
				'message' => __( 'Quarantine record not found.', 'svg-shield' ),
			];
		}

		// Delete quarantine file.
		if ( file_exists( $record['quarantine_path'] ) ) {
			wp_delete_file( $record['quarantine_path'] );
		}

		// Update record status.
		$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->prefix . self::TABLE,
			[
				'status'      => 'deleted',
				'reviewed_by' => get_current_user_id(),
				'reviewed_at' => current_time( 'mysql' ),
			],
			[ 'id' => $quarantine_id ],
			[ '%s', '%d', '%s' ],
			[ '%d' ]
		);

		$this->logger->info(
			'quarantine_deleted',
			$record['original_path'],
			sprintf( 'Quarantined file permanently deleted: %s', basename( $record['original_path'] ) ),
			[ 'quarantine_id' => $quarantine_id ]
		);

		return [
			'success' => true,
			'message' => __( 'Quarantined file permanently deleted.', 'svg-shield' ),
		];
	}

	/**
	 * Get paginated list of quarantined files.
	 *
	 * @param array<string, mixed> $args Query args (per_page, page, status).
	 * @return array{entries: array<mixed>, total: int}
	 */
	public function get_quarantined_files( array $args = [] ): array {
		global $wpdb;

		$per_page = (int) ( $args['per_page'] ?? 20 );
		$page     = max( 1, (int) ( $args['page'] ?? 1 ) );
		$status   = sanitize_text_field( $args['status'] ?? 'quarantined' );
		$offset   = ( $page - 1 ) * $per_page;
		$table    = $wpdb->prefix . self::TABLE;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$total = (int) $wpdb->get_var(
			$wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE status = %s", $status ) // phpcs:ignore
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$entries = $wpdb->get_results(
			$wpdb->prepare( "SELECT * FROM {$table} WHERE status = %s ORDER BY quarantined_at DESC LIMIT %d OFFSET %d", $status, $per_page, $offset ), // phpcs:ignore
			ARRAY_A
		);

		return [
			'entries' => $entries ?: [],
			'total'   => $total,
		];
	}

	/**
	 * Record a quarantine event in the database.
	 *
	 * @param string       $original_path   Original file path.
	 * @param string       $quarantine_path Quarantine destination.
	 * @param string       $backup_path     Backup file path.
	 * @param ThreatResult $scan_result     Scan result data.
	 * @return int|null Inserted record ID or null on failure.
	 */
	private function record_quarantine(
		string $original_path,
		string $quarantine_path,
		string $backup_path,
		ThreatResult $scan_result
	): ?int {
		global $wpdb;

		$result = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->prefix . self::TABLE,
			[
				'original_path'   => $original_path,
				'quarantine_path' => $quarantine_path,
				'backup_path'     => $backup_path,
				'file_hash'       => $scan_result->file_hash,
				'threat_level'    => $scan_result->level->value,
				'threats'         => wp_json_encode( $scan_result->to_array() ),
				'status'          => 'quarantined',
				'quarantined_at'  => current_time( 'mysql' ),
			],
			[ '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
		);

		return $result ? (int) $wpdb->insert_id : null;
	}

	/**
	 * Get or create the quarantine directory.
	 *
	 * @return string|false Absolute path or false on failure.
	 */
	private function get_quarantine_dir(): string|false {
		$upload_dir    = wp_upload_dir();
		$quarantine_dir = trailingslashit( $upload_dir['basedir'] ) . self::QUARANTINE_DIR;

		if ( ! file_exists( $quarantine_dir ) ) {
			if ( ! wp_mkdir_p( $quarantine_dir ) ) {
				return false;
			}
		}

		return $quarantine_dir;
	}
}
