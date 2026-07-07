<?php
/**
 * BackupManager - creates and manages file backups before modification.
 *
 * @package SVGShield\Quarantine
 */

declare(strict_types=1);

namespace SVGShield\Quarantine;

use SVGShield\Logging\Logger;
use SVGShield\Utils\FileHelper;

/**
 * Backs up SVG files before sanitization or quarantine.
 *
 * Backup naming: {original_name}_{timestamp}_{hash}.svg.bak
 * Backup location: wp-content/uploads/svg-shield-backups/
 */
class BackupManager {

	/** @var string Backup directory relative to uploads. */
	private const BACKUP_DIR = 'svg-shield-backups';

	/**
	 * @param Logger     $logger     Plugin logger.
	 * @param FileHelper $file_helper File utility helper.
	 */
	public function __construct(
		private readonly Logger $logger,
		private readonly FileHelper $file_helper
	) {}

	/**
	 * Create a backup of a file.
	 *
	 * @param string $file_path Absolute path to file to backup.
	 * @return array{success: bool, backup_path: string, message: string}
	 */
	public function backup_file( string $file_path ): array {
		if ( ! file_exists( $file_path ) ) {
			return [
				'success'     => false,
				'backup_path' => '',
				'message'     => __( 'Source file not found.', 'svg-shield' ),
			];
		}

		$backup_dir = $this->get_backup_dir();
		if ( ! $backup_dir ) {
			return [
				'success'     => false,
				'backup_path' => '',
				'message'     => __( 'Could not create backup directory.', 'svg-shield' ),
			];
		}

		$content     = file_get_contents( $file_path ); // phpcs:ignore
		$file_hash   = $content ? substr( hash( 'sha256', $content ), 0, 8 ) : wp_generate_password( 8, false );
		$timestamp   = gmdate( 'Ymd_His' );
		$base_name   = pathinfo( $file_path, PATHINFO_FILENAME );
		$extension   = pathinfo( $file_path, PATHINFO_EXTENSION );
		$backup_name = sanitize_file_name( "{$base_name}_{$timestamp}_{$file_hash}.{$extension}.bak" );
		$backup_path = trailingslashit( $backup_dir ) . $backup_name;

		if ( ! @copy( $file_path, $backup_path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			$this->logger->error(
				'backup_failed',
				$file_path,
				sprintf( 'Failed to create backup at: %s', $backup_path ),
				[ 'backup_path' => $backup_path ]
			);

			return [
				'success'     => false,
				'backup_path' => '',
				'message'     => __( 'File copy failed during backup.', 'svg-shield' ),
			];
		}

		$this->logger->info(
			'backup_created',
			$file_path,
			sprintf( 'Backup created: %s', $backup_name ),
			[ 'backup_path' => $backup_path ]
		);

		return [
			'success'     => true,
			'backup_path' => $backup_path,
			'message'     => sprintf(
				/* translators: %s: backup filename */
				__( 'Backup created: %s', 'svg-shield' ),
				$backup_name
			),
		];
	}

	/**
	 * Restore a file from backup.
	 *
	 * @param string $backup_path   Path to backup file.
	 * @param string $restore_to    Path to restore the file to.
	 * @return array{success: bool, message: string}
	 */
	public function restore_from_backup( string $backup_path, string $restore_to ): array {
		if ( ! file_exists( $backup_path ) ) {
			return [
				'success' => false,
				'message' => __( 'Backup file not found.', 'svg-shield' ),
			];
		}

		// Validate backup is in the backup directory (path traversal prevention).
		$backup_dir = $this->get_backup_dir();
		if ( ! $backup_dir || ! str_starts_with( realpath( $backup_path ) ?: '', $backup_dir ) ) {
			return [
				'success' => false,
				'message' => __( 'Invalid backup path.', 'svg-shield' ),
			];
		}

		if ( ! @copy( $backup_path, $restore_to ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			return [
				'success' => false,
				'message' => __( 'File copy failed during restore.', 'svg-shield' ),
			];
		}

		$this->logger->info(
			'backup_restored',
			$restore_to,
			sprintf( 'File restored from backup: %s', basename( $backup_path ) ),
			[ 'backup_path' => $backup_path, 'restored_to' => $restore_to ]
		);

		return [
			'success' => true,
			'message' => __( 'File restored successfully from backup.', 'svg-shield' ),
		];
	}

	/**
	 * List all available backups.
	 *
	 * @return array<int, array{name: string, path: string, size: int, date: string}>
	 */
	public function list_backups(): array {
		$backup_dir = $this->get_backup_dir();
		if ( ! $backup_dir || ! is_dir( $backup_dir ) ) {
			return [];
		}

		$files   = glob( trailingslashit( $backup_dir ) . '*.bak' ) ?: [];
		$backups = [];

		foreach ( $files as $file ) {
			$backups[] = [
				'name' => basename( $file ),
				'path' => $file,
				'size' => (int) filesize( $file ),
				'date' => gmdate( 'Y-m-d H:i:s', (int) filemtime( $file ) ),
			];
		}

		// Sort by date descending.
		usort( $backups, fn( $a, $b ) => strcmp( $b['date'], $a['date'] ) );

		return $backups;
	}

	/**
	 * Get or create the backup directory.
	 *
	 * @return string|false Absolute path to backup directory, or false on failure.
	 */
	public function get_backup_dir(): string|false {
		$upload_dir = wp_upload_dir();
		$backup_dir = trailingslashit( $upload_dir['basedir'] ) . self::BACKUP_DIR;

		if ( ! file_exists( $backup_dir ) ) {
			if ( ! wp_mkdir_p( $backup_dir ) ) {
				return false;
			}
		}

		return $backup_dir;
	}
}
