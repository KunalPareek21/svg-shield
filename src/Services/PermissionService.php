<?php
/**
 * PermissionService - registers WordPress capability hooks for SVG management.
 *
 * @package SVGShield\Services
 */

declare(strict_types=1);

namespace SVGShield\Services;

use SVGShield\Utils\OptionManager;

/**
 * Extends WordPress's capability system for SVG-specific permissions.
 */
class PermissionService {

	/**
	 * @param OptionManager $options Plugin options.
	 */
	public function __construct( private readonly OptionManager $options ) {}

	/**
	 * Register WordPress capability hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		// Nothing to hook here beyond what CapabilityChecker does at upload time.
		// Kept as extension point for future capability-based features.
	}
}
