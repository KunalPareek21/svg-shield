<?php
/**
 * ValidationReporter - generates human-readable validation reports.
 *
 * @package SVGShield\Validation
 */

declare(strict_types=1);

namespace SVGShield\Validation;

use SVGShield\Security\ThreatLevel;
use SVGShield\Security\ThreatResult;

/**
 * Generates structured validation reports for upload results.
 *
 * Reports are stored as transients and displayed as admin notices.
 * They are also returned in AJAX responses for JS-driven UI updates.
 */
class ValidationReporter {

	/**
	 * Generate a validation report from a scan result.
	 *
	 * @param string       $file_path   Original file path.
	 * @param ThreatResult $scan_result Scan result.
	 * @return array<string, mixed>
	 */
	public function generate( string $file_path, ThreatResult $scan_result ): array {
		$report = [
			'file_name'    => basename( $file_path ),
			'file_hash'    => $scan_result->file_hash,
			'threat_level' => $scan_result->level->value,
			'findings'     => array_map(
				fn( $f ) => $f->to_array(),
				$scan_result->findings
			),
			'scan_time'    => round( $scan_result->scan_time * 1000, 2 ) . 'ms',
			'message'      => $this->build_message( $scan_result ),
			'status'       => $this->determine_status( $scan_result ),
			'generated_at' => current_time( 'mysql' ),
		];

		return $report;
	}

	/**
	 * Build a human-readable message for the upload result.
	 *
	 * @param ThreatResult $result Scan result.
	 * @return string HTML-safe message string.
	 */
	private function build_message( ThreatResult $result ): string {
		$filename = esc_html( basename( $result->file_path ) );

		return match ( $result->level ) {
			ThreatLevel::SAFE        => sprintf(
				/* translators: %s: filename */
				__( '<strong>SVG Shield:</strong> "%s" passed security scan. No threats detected.', 'svg-shield' ),
				$filename
			),
			ThreatLevel::SUSPICIOUS  => sprintf(
				/* translators: 1: filename, 2: count */
				_n(
					'<strong>SVG Shield:</strong> "%1$s" was sanitized. %2$d suspicious element removed.',
					'<strong>SVG Shield:</strong> "%1$s" was sanitized. %2$d suspicious elements removed.',
					count( $result->findings ),
					'svg-shield'
				),
				$filename,
				count( $result->findings )
			),
			ThreatLevel::DANGEROUS   => sprintf(
				/* translators: 1: filename, 2: count */
				_n(
					'<strong>SVG Shield:</strong> "%1$s" was blocked. %2$d malicious threat detected. File quarantined.',
					'<strong>SVG Shield:</strong> "%1$s" was blocked. %2$d malicious threats detected. File quarantined.',
					count( $result->findings ),
					'svg-shield'
				),
				$filename,
				count( $result->findings )
			),
		};
	}

	/**
	 * Determine the upload outcome status string.
	 *
	 * @param ThreatResult $result Scan result.
	 * @return string
	 */
	private function determine_status( ThreatResult $result ): string {
		return match ( $result->level ) {
			ThreatLevel::SAFE       => 'allowed',
			ThreatLevel::SUSPICIOUS => 'sanitized',
			ThreatLevel::DANGEROUS  => 'blocked',
		};
	}
}
