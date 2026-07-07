<?php
/**
 * BulkScanner - scans multiple SVG files from the Media Library or filesystem.
 *
 * Designed for chunked execution to avoid PHP timeouts on large libraries.
 *
 * @package SVGShield\Scanner
 */

declare(strict_types=1);

namespace SVGShield\Scanner;

use SVGShield\Logging\Logger;
use SVGShield\Quarantine\QuarantineManager;
use SVGShield\Sanitization\SanitizerEngine;
use SVGShield\Security\ThreatLevel;
use SVGShield\Security\ThreatResult;

/**
 * Manages bulk scanning of SVG files with chunking, progress tracking,
 * and optional auto-remediation (sanitize/quarantine).
 */
class BulkScanner {

	/** Maximum files to process per chunk (adjustable for server limits). */
	private const CHUNK_SIZE = 10;

	/** Transient key for scan progress. */
	private const PROGRESS_TRANSIENT = 'svg_shield_scan_progress';

	/** Transient key for scan running status. */
	private const RUNNING_TRANSIENT = 'svg_shield_scan_running';

	/**
	 * @param SecurityScanner  $scanner    File scanner.
	 * @param SanitizerEngine  $sanitizer  Auto-sanitization engine.
	 * @param QuarantineManager $quarantine Quarantine manager.
	 * @param Logger           $logger     Plugin logger.
	 */
	public function __construct(
		private readonly SecurityScanner $scanner,
		private readonly SanitizerEngine $sanitizer,
		private readonly QuarantineManager $quarantine,
		private readonly Logger $logger
	) {}

	/**
	 * Retrieve all SVG attachment IDs from the Media Library.
	 *
	 * Handles multisite by scanning the current site's uploads.
	 *
	 * @return int[] Array of attachment post IDs.
	 */
	public function get_all_svg_attachment_ids(): array {
		$args = [
			'post_type'      => 'attachment',
			'post_mime_type' => 'image/svg+xml',
			'post_status'    => 'inherit',
			'posts_per_page' => -1,
			'fields'         => 'ids',
			'no_found_rows'  => true,
		];

		$query = new \WP_Query( $args );

		return array_map( 'intval', $query->posts );
	}

	/**
	 * Start a new bulk scan session.
	 *
	 * Stores attachment IDs in a transient queue and returns session metadata.
	 *
	 * @param bool $dry_run      If true, report findings without modifying files.
	 * @param bool $auto_remediate If true, automatically sanitize/quarantine threats.
	 * @return array{session_id: string, total: int, status: string}
	 */
	public function start_scan_session( bool $dry_run = false, bool $auto_remediate = false ): array {
		$attachment_ids = $this->get_all_svg_attachment_ids();
		$session_id     = wp_generate_uuid4();
		$total          = count( $attachment_ids );

		set_transient(
			self::PROGRESS_TRANSIENT,
			[
				'session_id'       => $session_id,
				'total'            => $total,
				'processed'        => 0,
				'safe'             => 0,
				'suspicious'       => 0,
				'dangerous'        => 0,
				'errors'           => 0,
				'dry_run'          => $dry_run,
				'auto_remediate'   => $auto_remediate,
				'remaining_ids'    => $attachment_ids,
				'results'          => [],
				'started_at'       => current_time( 'mysql' ),
			],
			// Expire after 2 hours to prevent stale scan data.
			7200
		);

		set_transient( self::RUNNING_TRANSIENT, true, 7200 );

		$this->logger->info(
			'bulk_scan_started',
			'',
			sprintf( 'Bulk scan session %s started. Total SVGs: %d', $session_id, $total ),
			[
				'session_id'    => $session_id,
				'total'         => $total,
				'dry_run'       => $dry_run,
				'auto_remediate' => $auto_remediate,
			]
		);

		return [
			'session_id' => $session_id,
			'total'      => $total,
			'status'     => 'started',
		];
	}

	/**
	 * Process the next chunk of SVG files in the current scan session.
	 *
	 * Returns progress data so the caller (AJAX/cron) can continue.
	 *
	 * @return array{processed: int, total: int, complete: bool, chunk_results: array<mixed>}
	 */
	public function process_next_chunk(): array {
		$progress = get_transient( self::PROGRESS_TRANSIENT );

		if ( false === $progress || empty( $progress['remaining_ids'] ) ) {
			return [
				'processed'     => 0,
				'total'         => 0,
				'complete'      => true,
				'chunk_results' => [],
			];
		}

		$chunk          = array_splice( $progress['remaining_ids'], 0, self::CHUNK_SIZE );
		$chunk_results  = [];

		foreach ( $chunk as $attachment_id ) {
			$result = $this->scan_attachment( (int) $attachment_id, $progress );
			$chunk_results[] = $result;

			// Update counters.
			$progress['processed']++;
			if ( isset( $result['threat_level'] ) ) {
				$level = $result['threat_level'];
				if ( isset( $progress[ $level ] ) ) {
					$progress[ $level ]++;
				}
			}
		}

		$complete = empty( $progress['remaining_ids'] );

		// Persist updated progress.
		set_transient( self::PROGRESS_TRANSIENT, $progress, 7200 );

		if ( $complete ) {
			$this->finalise_scan( $progress );
		}

		return [
			'processed'     => $progress['processed'],
			'total'         => $progress['total'],
			'complete'      => $complete,
			'chunk_results' => $chunk_results,
			'safe'          => $progress['safe'],
			'suspicious'    => $progress['suspicious'],
			'dangerous'     => $progress['dangerous'],
		];
	}

	/**
	 * Scan a single attachment and optionally remediate threats.
	 *
	 * @param int                 $attachment_id WordPress attachment ID.
	 * @param array<string,mixed> $progress      Current scan session state.
	 * @return array<string, mixed>
	 */
	private function scan_attachment( int $attachment_id, array &$progress ): array {
		$file_path = get_attached_file( $attachment_id );

		if ( ! $file_path || ! file_exists( $file_path ) ) {
			$progress['errors']++;
			return [
				'attachment_id' => $attachment_id,
				'status'        => 'error',
				'message'       => __( 'File not found.', 'svg-shield' ),
			];
		}

		$result  = $this->scanner->scan( $file_path, ! $progress['dry_run'] );
		$outcome = [
			'attachment_id' => $attachment_id,
			'file_path'     => $file_path,
			'file_name'     => basename( $file_path ),
			'threat_level'  => $result->level->value,
			'findings'      => count( $result->findings ),
			'action'        => 'none',
			'status'        => 'scanned',
		];

		if ( $progress['dry_run'] ) {
			// Dry run: report only, no file modifications.
			$outcome['action'] = 'reported';
			return $outcome;
		}

		if ( $progress['auto_remediate'] && $result->has_threats() ) {
			$outcome = $this->remediate( $attachment_id, $file_path, $result, $outcome );
		}

		return $outcome;
	}

	/**
	 * Apply automatic remediation based on threat level.
	 *
	 * SUSPICIOUS → sanitize in place.
	 * DANGEROUS  → quarantine immediately.
	 *
	 * @param int                  $attachment_id Attachment post ID.
	 * @param string               $file_path     Absolute path to file.
	 * @param ThreatResult         $result        Scan result.
	 * @param array<string, mixed> $outcome       Outcome data to update.
	 * @return array<string, mixed>
	 */
	private function remediate( int $attachment_id, string $file_path, ThreatResult $result, array $outcome ): array {
		if ( $result->level === ThreatLevel::DANGEROUS ) {
			$quarantine_result = $this->quarantine->quarantine_file( $file_path, $result, $attachment_id );
			$outcome['action'] = 'quarantined';
			$outcome['quarantine_id'] = $quarantine_result['id'] ?? null;
		} elseif ( $result->level === ThreatLevel::SUSPICIOUS ) {
			$sanitize_result   = $this->sanitizer->sanitize_file( $file_path );
			$outcome['action'] = $sanitize_result['success'] ? 'sanitized' : 'sanitize_failed';
		}

		return $outcome;
	}

	/**
	 * Finalise the scan session - clean up transients and log summary.
	 *
	 * @param array<string, mixed> $progress Final progress data.
	 * @return void
	 */
	private function finalise_scan( array $progress ): void {
		delete_transient( self::RUNNING_TRANSIENT );

		$this->logger->info(
			'bulk_scan_complete',
			'',
			sprintf(
				'Bulk scan complete. Scanned: %d | Safe: %d | Suspicious: %d | Dangerous: %d | Errors: %d',
				$progress['processed'],
				$progress['safe'],
				$progress['suspicious'],
				$progress['dangerous'],
				$progress['errors']
			),
			$progress
		);

		// Notify admin if dangerous files were found.
		if ( $progress['dangerous'] > 0 || $progress['suspicious'] > 0 ) {
			$this->send_admin_notification( $progress );
		}
	}

	/**
	 * Send admin email notification about bulk scan findings.
	 *
	 * @param array<string, mixed> $progress Scan progress data.
	 * @return void
	 */
	private function send_admin_notification( array $progress ): void {
		$to      = get_option( 'admin_email' );
		$subject = sprintf(
			/* translators: %s: Site name */
			__( '[%s] SVG Shield: Security issues found during scan', 'svg-shield' ),
			get_bloginfo( 'name' )
		);

		$body = sprintf(
			/* translators: 1: scanned count, 2: safe, 3: suspicious, 4: dangerous */
			__(
				"SVG Shield has completed a bulk security scan.\n\n" .
				"Total Scanned: %1\$d\n" .
				"Safe: %2\$d\n" .
				"Suspicious: %3\$d\n" .
				"Dangerous: %4\$d\n\n" .
				"Please review the SVG Shield security log in your WordPress admin:\n%5\$s",
				'svg-shield'
			),
			$progress['processed'],
			$progress['safe'],
			$progress['suspicious'],
			$progress['dangerous'],
			admin_url( 'admin.php?page=svg-shield-logs' )
		);

		wp_mail( $to, $subject, $body );
	}

	/**
	 * Get current scan progress without advancing it.
	 *
	 * @return array<string, mixed>|false Progress data or false if no scan running.
	 */
	public function get_progress(): array|false {
		return get_transient( self::PROGRESS_TRANSIENT );
	}

	/**
	 * Whether a bulk scan session is currently running.
	 *
	 * @return bool
	 */
	public function is_running(): bool {
		return (bool) get_transient( self::RUNNING_TRANSIENT );
	}

	/**
	 * Cancel and clear a running scan session.
	 *
	 * @return void
	 */
	public function cancel_scan(): void {
		delete_transient( self::PROGRESS_TRANSIENT );
		delete_transient( self::RUNNING_TRANSIENT );
	}
}
