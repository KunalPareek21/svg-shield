<?php
/**
 * CronManager - registers and handles WP-Cron events for background processing.
 *
 * @package SVGShield\Background
 */

declare(strict_types=1);

namespace SVGShield\Background;

use SVGShield\Logging\Logger;
use SVGShield\Logging\LogRepository;
use SVGShield\Scanner\BulkScanner;
use SVGShield\Utils\OptionManager;

/**
 * Registers WP-Cron events and dispatches cron callbacks.
 *
 * Events:
 * - svg_shield_scheduled_scan  : Periodic security audit of all SVGs.
 * - svg_shield_process_queue   : Process background job queue.
 * - svg_shield_cleanup_logs    : Prune old log entries.
 */
class CronManager {

	/**
	 * @param ScanQueue     $queue        Job queue processor.
	 * @param BulkScanner   $bulk_scanner Bulk scan runner.
	 * @param OptionManager $options      Plugin options.
	 * @param Logger        $logger       Plugin logger.
	 * @param LogRepository $log_repo     Log repository for cleanup.
	 */
	public function __construct(
		private readonly ScanQueue $queue,
		private readonly BulkScanner $bulk_scanner,
		private readonly OptionManager $options,
		private readonly Logger $logger,
		private readonly LogRepository $log_repo
	) {}

	/**
	 * Register all WP-Cron hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		// Add custom cron intervals.
		add_filter( 'cron_schedules', [ $this, 'add_cron_schedules' ] );

		// Bind cron event callbacks.
		add_action( 'svg_shield_scheduled_scan', [ $this, 'run_scheduled_scan' ] );
		add_action( 'svg_shield_process_queue', [ $this, 'process_queue' ] );
		add_action( 'svg_shield_cleanup_logs', [ $this, 'cleanup_logs' ] );

		// Re-schedule if settings changed.
		add_action( 'update_option_svg_shield_settings', [ $this, 'reschedule_scan' ], 10, 2 );
	}

	/**
	 * Add custom WP-Cron schedules (weekly is not built into WordPress).
	 *
	 * @param array<string, array<string, string|int>> $schedules Existing schedules.
	 * @return array<string, array<string, string|int>>
	 */
	public function add_cron_schedules( array $schedules ): array {
		$schedules['weekly'] = [
			'interval' => WEEK_IN_SECONDS,
			'display'  => __( 'Once Weekly', 'svg-shield' ),
		];

		$schedules['monthly'] = [
			'interval' => 30 * DAY_IN_SECONDS,
			'display'  => __( 'Once Monthly', 'svg-shield' ),
		];

		return $schedules;
	}

	/**
	 * Run the scheduled security scan.
	 *
	 * Triggered by svg_shield_scheduled_scan cron event.
	 *
	 * @return void
	 */
	public function run_scheduled_scan(): void {
		if ( ! $this->options->get( 'auto_scan_enabled', true ) ) {
			return;
		}

		// Don't start if a scan is already running.
		if ( $this->bulk_scanner->is_running() ) {
			$this->logger->info(
				'scheduled_scan_skipped',
				'',
				'Scheduled scan skipped: a scan is already in progress.'
			);
			return;
		}

		$this->logger->info(
			'scheduled_scan_started',
			'',
			'Scheduled SVG security scan started.'
		);

		// Start with auto-remediation enabled for scheduled scans.
		$this->bulk_scanner->start_scan_session(
			false,  // not dry run.
			true    // auto-remediate threats.
		);

		// Enqueue chunk processing jobs.
		$this->queue->enqueue(
			'bulk_scan_chunk',
			[ 'source' => 'scheduled_scan', 'started_at' => time() ]
		);
	}

	/**
	 * Process the background job queue.
	 *
	 * Triggered by svg_shield_process_queue cron event.
	 *
	 * @return void
	 */
	public function process_queue(): void {
		// Process bulk scan chunks if active.
		if ( $this->bulk_scanner->is_running() ) {
			$result = $this->bulk_scanner->process_next_chunk();

			$this->logger->info(
				'queue_chunk_processed',
				'',
				sprintf(
					'Bulk scan chunk processed: %d/%d files.',
					$result['processed'],
					$result['total']
				),
				$result
			);
		}

		// Process other queued jobs.
		$processed = $this->queue->process_pending_jobs();

		if ( $processed > 0 ) {
			$this->logger->info(
				'queue_jobs_processed',
				'',
				sprintf( 'Queue: %d job(s) processed.', $processed )
			);
		}
	}

	/**
	 * Clean up old log entries based on retention policy.
	 *
	 * Triggered by svg_shield_cleanup_logs cron event.
	 *
	 * @return void
	 */
	public function cleanup_logs(): void {
		$retention_days = (int) $this->options->get( 'log_retention_days', 90 );

		if ( $retention_days <= 0 ) {
			return; // Unlimited retention.
		}

		$deleted = $this->log_repo->delete_old_entries( $retention_days );

		// Also clean old queue jobs.
		$this->queue->cleanup_old_jobs( 7 );

		if ( $deleted > 0 ) {
			$this->logger->info(
				'logs_cleaned',
				'',
				sprintf( 'Log cleanup: %d entries deleted (retention: %d days).', $deleted, $retention_days ),
				[ 'deleted' => $deleted, 'retention_days' => $retention_days ]
			);
		}
	}

	/**
	 * Reschedule the scan cron event when settings are updated.
	 *
	 * @param mixed $old_value Previous option value.
	 * @param mixed $new_value Updated option value.
	 * @return void
	 */
	public function reschedule_scan( mixed $old_value, mixed $new_value ): void {
		if ( ! is_array( $new_value ) ) {
			return;
		}

		$old_schedule = is_array( $old_value ) ? ( $old_value['scan_schedule'] ?? 'weekly' ) : 'weekly';
		$new_schedule = $new_value['scan_schedule'] ?? 'weekly';

		if ( $old_schedule === $new_schedule ) {
			return;
		}

		// Clear and reschedule with new interval.
		$timestamp = wp_next_scheduled( 'svg_shield_scheduled_scan' );
		if ( $timestamp ) {
			wp_unschedule_event( $timestamp, 'svg_shield_scheduled_scan' );
		}

		wp_schedule_event( time(), $new_schedule, 'svg_shield_scheduled_scan' );
	}
}
