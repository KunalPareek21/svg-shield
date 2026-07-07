<?php
/**
 * ThreatLevel enum - classifies SVG security threat severity.
 *
 * @package SVGShield\Security
 */

declare(strict_types=1);

namespace SVGShield\Security;

/**
 * Represents the assessed threat level of an SVG file.
 */
enum ThreatLevel: string {
	/** No security threats detected. File is safe to use. */
	case SAFE = 'safe';

	/** Minor issues detected. File is sanitized and allowed. */
	case SUSPICIOUS = 'suspicious';

	/** Active malicious content. File is blocked and quarantined. */
	case DANGEROUS = 'dangerous';

	/**
	 * Return a human-readable label.
	 *
	 * @return string
	 */
	public function label(): string {
		return match( $this ) {
			self::SAFE        => __( 'Safe', 'svg-shield' ),
			self::SUSPICIOUS  => __( 'Suspicious', 'svg-shield' ),
			self::DANGEROUS   => __( 'Dangerous', 'svg-shield' ),
		};
	}

	/**
	 * Return a CSS badge class for admin UI display.
	 *
	 * @return string
	 */
	public function badge_class(): string {
		return match( $this ) {
			self::SAFE        => 'svg-shield-badge--safe',
			self::SUSPICIOUS  => 'svg-shield-badge--suspicious',
			self::DANGEROUS   => 'svg-shield-badge--dangerous',
		};
	}

	/**
	 * Whether this threat level requires blocking the file.
	 *
	 * @return bool
	 */
	public function requires_block(): bool {
		return self::DANGEROUS === $this;
	}

	/**
	 * Whether this threat level requires sanitization.
	 *
	 * @return bool
	 */
	public function requires_sanitization(): bool {
		return self::SUSPICIOUS === $this || self::DANGEROUS === $this;
	}
}
