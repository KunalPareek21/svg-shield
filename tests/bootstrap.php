<?php
/**
 * PHPUnit test bootstrap.
 *
 * @package SVGShield\Tests
 */

declare(strict_types=1);

// Load Composer autoloader.
require_once dirname( __DIR__ ) . '/vendor/autoload.php';

// Define WordPress constants needed by tests (mocked).
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', '/tmp/wordpress/' );
}

if ( ! defined( 'SVG_SHIELD_VERSION' ) ) {
	define( 'SVG_SHIELD_VERSION', '1.0.0-test' );
}

if ( ! defined( 'SVG_SHIELD_DIR' ) ) {
	define( 'SVG_SHIELD_DIR', dirname( __DIR__ ) . '/' );
}

if ( ! defined( 'SVG_SHIELD_BASENAME' ) ) {
	define( 'SVG_SHIELD_BASENAME', 'svg-shield/svg-shield.php' );
}

// Initialize Brain\Monkey for WordPress function stubs.
// Individual tests call Monkey\setUp() and Monkey\tearDown() as needed.
