<?php
/**
 * ThreatResult - immutable value object returned by the ThreatDetector.
 *
 * @package SVGShield\Security
 */

declare(strict_types=1);

namespace SVGShield\Security;

/**
 * Encapsulates the full result of a threat detection scan.
 *
 * Immutable after construction - all analysis data is set at instantiation.
 */
final class ThreatResult {

	/**
	 * @param ThreatLevel    $level      Overall assessed threat level.
	 * @param ThreatFinding[] $findings  Individual detected threats.
	 * @param string          $file_path Absolute path to scanned file.
	 * @param string          $file_hash SHA-256 hash of scanned content.
	 * @param float           $scan_time Seconds taken for scan.
	 */
	public function __construct(
		public readonly ThreatLevel $level,
		public readonly array $findings,
		public readonly string $file_path,
		public readonly string $file_hash,
		public readonly float $scan_time
	) {}

	/**
	 * Whether ANY threats were detected.
	 *
	 * @return bool
	 */
	public function has_threats(): bool {
		return ! empty( $this->findings );
	}

	/**
	 * Return only findings above a minimum severity.
	 *
	 * @param string $min_severity 'low'|'medium'|'high'|'critical'
	 * @return ThreatFinding[]
	 */
	public function findings_above( string $min_severity ): array {
		$order = [ 'low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4 ];
		$min   = $order[ $min_severity ] ?? 1;

		return array_filter(
			$this->findings,
			fn( ThreatFinding $f ) => ( $order[ $f->severity ] ?? 1 ) >= $min
		);
	}

	/**
	 * Generate a plain-text summary of detected threats.
	 *
	 * @return string
	 */
	public function summary(): string {
		if ( ! $this->has_threats() ) {
			return __( 'No threats detected. File is clean.', 'svg-shield' );
		}

		$lines = [
			sprintf(
				/* translators: 1: number of threats, 2: threat level */
				_n(
					'%1$d threat detected. Threat level: %2$s.',
					'%1$d threats detected. Threat level: %2$s.',
					count( $this->findings ),
					'svg-shield'
				),
				count( $this->findings ),
				$this->level->label()
			),
		];

		foreach ( $this->findings as $finding ) {
			$lines[] = sprintf( '  [%s] %s', strtoupper( $finding->severity ), $finding->description );
		}

		return implode( "\n", $lines );
	}

	/**
	 * Serialize to array for database storage or JSON response.
	 *
	 * @return array<string, mixed>
	 */
	public function to_array(): array {
		return [
			'level'      => $this->level->value,
			'has_threats' => $this->has_threats(),
			'findings'   => array_map( fn( ThreatFinding $f ) => $f->to_array(), $this->findings ),
			'file_path'  => $this->file_path,
			'file_hash'  => $this->file_hash,
			'scan_time'  => $this->scan_time,
			'summary'    => $this->summary(),
		];
	}
}
