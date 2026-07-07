<?php
/**
 * Logger - PSR-3 inspired logger for SVG Shield events.
 *
 * @package SVGShield\Logging
 */

declare(strict_types=1);

namespace SVGShield\Logging;

/**
 * Writes structured log entries to the database via LogRepository.
 *
 * Severity levels (matches WordPress and syslog conventions):
 * - info     : Normal operations (upload allowed, scan clean).
 * - warning  : Suspicious files, permission denials.
 * - critical : Dangerous files blocked, quarantine actions.
 * - error    : System errors (file I/O failures, parse errors).
 */
class Logger {

	/** @var string[] Valid severity levels. */
	private const VALID_SEVERITIES = [ 'info', 'warning', 'critical', 'error' ];

	/**
	 * @param LogRepository $repository Database persistence layer.
	 */
	public function __construct( private readonly LogRepository $repository ) {}

	/**
	 * Log an informational event.
	 *
	 * @param string               $event_type Machine-readable event type.
	 * @param string               $file_path  Related file path.
	 * @param string               $message    Human-readable message.
	 * @param array<string, mixed> $context    Structured context data.
	 * @return void
	 */
	public function info( string $event_type, string $file_path, string $message, array $context = [] ): void {
		$this->log( 'info', $event_type, $file_path, $message, $context );
	}

	/**
	 * Log a warning event.
	 *
	 * @param string               $event_type Machine-readable event type.
	 * @param string               $file_path  Related file path.
	 * @param string               $message    Human-readable message.
	 * @param array<string, mixed> $context    Structured context data.
	 * @return void
	 */
	public function warning( string $event_type, string $file_path, string $message, array $context = [] ): void {
		$this->log( 'warning', $event_type, $file_path, $message, $context );
	}

	/**
	 * Log a critical security event.
	 *
	 * @param string               $event_type Machine-readable event type.
	 * @param string               $file_path  Related file path.
	 * @param string               $message    Human-readable message.
	 * @param array<string, mixed> $context    Structured context data.
	 * @return void
	 */
	public function critical( string $event_type, string $file_path, string $message, array $context = [] ): void {
		$this->log( 'critical', $event_type, $file_path, $message, $context );
	}

	/**
	 * Log a system error.
	 *
	 * @param string               $event_type Machine-readable event type.
	 * @param string               $file_path  Related file path.
	 * @param string               $message    Human-readable message.
	 * @param array<string, mixed> $context    Structured context data.
	 * @return void
	 */
	public function error( string $event_type, string $file_path, string $message, array $context = [] ): void {
		$this->log( 'error', $event_type, $file_path, $message, $context );
	}

	/**
	 * Core log method - write entry to database.
	 *
	 * @param string               $severity   Log severity.
	 * @param string               $event_type Event identifier.
	 * @param string               $file_path  Related file path.
	 * @param string               $message    Log message.
	 * @param array<string, mixed> $context    Additional context.
	 * @return void
	 */
	private function log(
		string $severity,
		string $event_type,
		string $file_path,
		string $message,
		array $context
	): void {
		if ( ! in_array( $severity, self::VALID_SEVERITIES, true ) ) {
			$severity = 'info';
		}

		// Extract file hash from context if available.
		$file_hash = $context['file_hash'] ?? '';
		if ( ! $file_hash && $file_path && file_exists( $file_path ) ) {
			// Compute hash lazily for file-based log entries.
			$content   = file_get_contents( $file_path ); // phpcs:ignore
			$file_hash = $content ? hash( 'sha256', $content ) : '';
		}

		$this->repository->insert(
			[
				'event_type' => $event_type,
				'severity'   => $severity,
				'file_path'  => $file_path,
				'file_hash'  => (string) $file_hash,
				'user_id'    => get_current_user_id(),
				'message'    => $message,
				'context'    => $context,
			]
		);

		/**
		 * Action: svg_shield_log_entry
		 *
		 * Fires after each log entry is written. Allows external code
		 * (e.g. audit plugins) to act on SVG Shield events.
		 *
		 * @param string               $severity   Log severity.
		 * @param string               $event_type Event type.
		 * @param string               $file_path  Related file.
		 * @param string               $message    Log message.
		 * @param array<string, mixed> $context    Context data.
		 */
		do_action( 'svg_shield_log_entry', $severity, $event_type, $file_path, $message, $context );
	}
}
