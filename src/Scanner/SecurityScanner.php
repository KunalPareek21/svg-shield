<?php
/**
 * SecurityScanner - high-level scanner that coordinates threat detection with logging.
 *
 * @package SVGShield\Scanner
 */

declare(strict_types=1);

namespace SVGShield\Scanner;

use SVGShield\Logging\Logger;
use SVGShield\Security\ThreatLevel;
use SVGShield\Security\ThreatResult;

/**
 * Orchestrates SVG file scanning and connects results to the logging system.
 */
class SecurityScanner {

	/**
	 * @param ThreatDetector $detector Threat detection engine.
	 * @param Logger         $logger   Plugin logger.
	 */
	public function __construct(
		private readonly ThreatDetector $detector,
		private readonly Logger $logger
	) {}

	/**
	 * Scan a single SVG file and log the result.
	 *
	 * @param string $file_path Absolute path to SVG file.
	 * @param bool   $log       Whether to write result to log (false for dry-run).
	 * @return ThreatResult
	 */
	public function scan( string $file_path, bool $log = true ): ThreatResult {
		$result = $this->detector->scan_file( $file_path );

		if ( $log ) {
			$this->log_scan_result( $result );
		}

		return $result;
	}

	/**
	 * Scan raw SVG content (e.g. during upload before file is saved).
	 *
	 * @param string $content   SVG content string.
	 * @param string $file_path Identifier for logging (display name / temp path).
	 * @param bool   $log       Whether to log result.
	 * @return ThreatResult
	 */
	public function scan_content( string $content, string $file_path = '', bool $log = true ): ThreatResult {
		$result = $this->detector->scan_content( $content, $file_path );

		if ( $log ) {
			$this->log_scan_result( $result );
		}

		return $result;
	}

	/**
	 * Write scan result to the logging system with appropriate severity.
	 *
	 * @param ThreatResult $result Scan result.
	 * @return void
	 */
	private function log_scan_result( ThreatResult $result ): void {
		$context = [
			'file_path'   => $result->file_path,
			'file_hash'   => $result->file_hash,
			'threat_level' => $result->level->value,
			'findings'    => count( $result->findings ),
			'scan_time'   => round( $result->scan_time * 1000, 2 ) . 'ms',
		];

		match ( $result->level ) {
			ThreatLevel::SAFE        => $this->logger->info( 'scan_clean', $result->file_path, $result->summary(), $context ),
			ThreatLevel::SUSPICIOUS  => $this->logger->warning( 'scan_suspicious', $result->file_path, $result->summary(), $context ),
			ThreatLevel::DANGEROUS   => $this->logger->critical( 'scan_dangerous', $result->file_path, $result->summary(), $context ),
		};
	}
}
