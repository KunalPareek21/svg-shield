<?php
/**
 * ThreatFinding - individual detected security issue in an SVG file.
 *
 * @package SVGShield\Security
 */

declare(strict_types=1);

namespace SVGShield\Security;

/**
 * Represents a single detected security issue.
 */
final class ThreatFinding {

	/**
	 * @param string $type        Machine-readable threat type identifier.
	 * @param string $severity    'low'|'medium'|'high'|'critical'
	 * @param string $description Human-readable description of the threat.
	 * @param string $element     The SVG element or attribute involved.
	 * @param string $context     Excerpt of offending content (sanitized for display).
	 */
	public function __construct(
		public readonly string $type,
		public readonly string $severity,
		public readonly string $description,
		public readonly string $element = '',
		public readonly string $context = ''
	) {}

	/**
	 * Serialize to array.
	 *
	 * @return array<string, string>
	 */
	public function to_array(): array {
		return [
			'type'        => $this->type,
			'severity'    => $this->severity,
			'description' => $this->description,
			'element'     => $this->element,
			'context'     => $this->context,
		];
	}
}
