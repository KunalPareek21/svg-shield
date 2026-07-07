<?php
/**
 * ScanQueue - database-backed job queue for background scan processing.
 *
 * @package SVGShield\Background
 */

declare(strict_types=1);

namespace SVGShield\Background;

use SVGShield\Logging\Logger;
use SVGShield\Scanner\BulkScanner;

/**
 * Manages a simple database queue for background SVG scan jobs.
 *
 * Jobs are processed in batches by the WP-Cron worker.
 * Failed jobs are retried up to max_attempts before being marked failed.
 */
class ScanQueue {

	/** @var string Queue table name (without prefix). */
	private const TABLE = 'svg_shield_queue';

	/** @var int Maximum processing time per cron run (seconds). */
	private const MAX_EXECUTION_TIME = 30;

	/**
	 * @param BulkScanner $bulk_scanner Bulk scanner for processing queued jobs.
	 * @param Logger      $logger       Plugin logger.
	 */
	public function __construct(
		private readonly BulkScanner $bulk_scanner,
		private readonly Logger $logger
	) {}

	/**
	 * Add a scan job to the queue.
	 *
	 * @param string               $job_type  Job type identifier.
	 * @param array<string, mixed> $payload   Job data.
	 * @param int                  $max_retries Max retry attempts.
	 * @return int|false Inserted job ID or false on failure.
	 */
	public function enqueue( string $job_type, array $payload, int $max_retries = 3 ): int|false {
		global $wpdb;

		$result = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->prefix . self::TABLE,
			[
				'job_type'     => sanitize_text_field( $job_type ),
				'status'       => 'pending',
				'payload'      => wp_json_encode( $payload ),
				'attempts'     => 0,
				'max_attempts' => $max_retries,
				'scheduled_at' => current_time( 'mysql' ),
			],
			[ '%s', '%s', '%s', '%d', '%d', '%s' ]
		);

		return $result ? (int) $wpdb->insert_id : false;
	}

	/**
	 * Process pending jobs from the queue.
	 *
	 * Runs up to MAX_EXECUTION_TIME seconds per invocation to prevent timeouts.
	 *
	 * @return int Number of jobs processed.
	 */
	public function process_pending_jobs(): int {
		global $wpdb;

		$start_time    = microtime( true );
		$processed     = 0;
		$table         = $wpdb->prefix . self::TABLE;

		while ( ( microtime( true ) - $start_time ) < self::MAX_EXECUTION_TIME ) {
			// Get next pending job.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$job = $wpdb->get_row(
				"SELECT * FROM {$table} WHERE status = 'pending' AND attempts < max_attempts ORDER BY scheduled_at ASC LIMIT 1", // phpcs:ignore
				ARRAY_A
			);

			if ( ! $job ) {
				break; // No more pending jobs.
			}

			$this->process_job( $job );
			$processed++;
		}

		return $processed;
	}

	/**
	 * Process a single queue job.
	 *
	 * @param array<string, mixed> $job Job record from database.
	 * @return void
	 */
	private function process_job( array $job ): void {
		global $wpdb;

		$job_id  = (int) $job['id'];
		$table   = $wpdb->prefix . self::TABLE;
		$payload = json_decode( $job['payload'], true ) ?: [];

		// Mark as processing.
		$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$table,
			[
				'status'     => 'processing',
				'attempts'   => (int) $job['attempts'] + 1,
				'started_at' => current_time( 'mysql' ),
			],
			[ 'id' => $job_id ],
			[ '%s', '%d', '%s' ],
			[ '%d' ]
		);

		try {
			$this->dispatch_job( $job['job_type'], $payload );

			// Mark complete.
			$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$table,
				[
					'status'       => 'completed',
					'completed_at' => current_time( 'mysql' ),
				],
				[ 'id' => $job_id ],
				[ '%s', '%s' ],
				[ '%d' ]
			);
		} catch ( \Throwable $e ) {
			$attempts    = (int) $job['attempts'] + 1;
			$max_attempts = (int) $job['max_attempts'];
			$new_status  = $attempts >= $max_attempts ? 'failed' : 'pending';

			$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
				$table,
				[
					'status' => $new_status,
					'error'  => substr( $e->getMessage(), 0, 500 ),
				],
				[ 'id' => $job_id ],
				[ '%s', '%s' ],
				[ '%d' ]
			);

			$this->logger->error(
				'queue_job_failed',
				'',
				sprintf( 'Queue job %d (%s) failed: %s', $job_id, $job['job_type'], $e->getMessage() ),
				[ 'job_id' => $job_id, 'job_type' => $job['job_type'], 'attempts' => $attempts ]
			);
		}
	}

	/**
	 * Dispatch a job to the appropriate handler.
	 *
	 * @param string               $job_type Job type identifier.
	 * @param array<string, mixed> $payload  Job payload.
	 * @return void
	 *
	 * @throws \InvalidArgumentException For unknown job types.
	 */
	private function dispatch_job( string $job_type, array $payload ): void {
		match ( $job_type ) {
			'bulk_scan_chunk' => $this->bulk_scanner->process_next_chunk(),
			default           => throw new \InvalidArgumentException(
				sprintf( 'Unknown queue job type: %s', $job_type )
			),
		};
	}

	/**
	 * Clean up old completed/failed jobs.
	 *
	 * @param int $days Keep jobs for this many days.
	 * @return int Deleted count.
	 */
	public function cleanup_old_jobs( int $days = 7 ): int {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$result = $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->prefix}" . self::TABLE . " WHERE status IN ('completed', 'failed') AND scheduled_at < DATE_SUB(NOW(), INTERVAL %d DAY)", // phpcs:ignore
				$days
			)
		);

		return (int) $result;
	}
}
