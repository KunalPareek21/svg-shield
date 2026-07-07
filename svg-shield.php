<?php
/**
 * SVG Shield - Security-First SVG Upload & Management for WordPress
 *
 * @package           SVGShield
 * @author            SVG Shield Contributors
 * @copyright         2024 SVG Shield Contributors
 * @license           GPL-2.0-or-later
 *
 * @wordpress-plugin
 * Plugin Name:       SVG Shield
 * Plugin URI:        https://github.com/svg-shield/svg-shield
 * Description:       Enterprise-grade SVG upload security, sanitization, scanning, and management for WordPress. Safely enable SVG uploads with automatic threat detection, quarantine, and audit logging.
 * Version:           1.0.1
 * Requires at least: 6.0
 * Requires PHP:      8.0
 * Author:            SVG Shield Contributors
 * Author URI:        https://github.com/svg-shield
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       svg-shield
 * Domain Path:       /languages
 * Network:           true
 */

declare(strict_types=1);

// Prevent direct file access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Plugin version constant.
define( 'SVG_SHIELD_VERSION', '1.0.1' );

// Plugin directory path (with trailing slash).
define( 'SVG_SHIELD_DIR', plugin_dir_path( __FILE__ ) );

// Plugin URL (with trailing slash).
define( 'SVG_SHIELD_URL', plugin_dir_url( __FILE__ ) );

// Plugin basename for WordPress hooks.
define( 'SVG_SHIELD_BASENAME', plugin_basename( __FILE__ ) );

// Minimum required PHP version.
define( 'SVG_SHIELD_MIN_PHP', '8.0' );

// Minimum required WordPress version.
define( 'SVG_SHIELD_MIN_WP', '6.0' );

// Database table version for schema migrations.
define( 'SVG_SHIELD_DB_VERSION', '1.0.0' );

/**
 * Check PHP version compatibility before loading plugin.
 * Gracefully degrades on incompatible environments.
 */
if ( version_compare( PHP_VERSION, SVG_SHIELD_MIN_PHP, '<' ) ) {
	add_action(
		'admin_notices',
		function (): void {
			$message = sprintf(
				/* translators: 1: Plugin name, 2: Required PHP version, 3: Current PHP version */
				esc_html__(
					'%1$s requires PHP %2$s or higher. Your current PHP version is %3$s. Please upgrade PHP to use this plugin.',
					'svg-shield'
				),
				'<strong>SVG Shield</strong>',
				SVG_SHIELD_MIN_PHP,
				PHP_VERSION
			);
			printf( '<div class="notice notice-error"><p>%s</p></div>', wp_kses_post( $message ) );
		}
	);
	return;
}

/**
 * Autoloader via Composer or fallback PSR-4 implementation.
 */
if ( file_exists( SVG_SHIELD_DIR . 'vendor/autoload.php' ) ) {
	require_once SVG_SHIELD_DIR . 'vendor/autoload.php';
} else {
	// Fallback PSR-4 autoloader when Composer is not installed.
	spl_autoload_register(
		function ( string $class ): void {
			$prefix    = 'SVGShield\\';
			$base_dir  = SVG_SHIELD_DIR . 'src/';
			$len       = strlen( $prefix );

			if ( strncmp( $prefix, $class, $len ) !== 0 ) {
				return;
			}

			$relative_class = substr( $class, $len );
			$file           = $base_dir . str_replace( '\\', '/', $relative_class ) . '.php';

			if ( file_exists( $file ) ) {
				require $file;
			}
		}
	);
}

/**
 * Retrieve the main plugin instance (singleton).
 *
 * @return \SVGShield\Core\Plugin
 */
function svg_shield(): \SVGShield\Core\Plugin {
	return \SVGShield\Core\Plugin::get_instance();
}

/**
 * Activation hook - runs database migrations, sets defaults, schedules cron.
 */
register_activation_hook(
	__FILE__,
	function ( bool $network_wide ): void {
		require_once SVG_SHIELD_DIR . 'src/Core/Activator.php';
		\SVGShield\Core\Activator::activate( $network_wide );
	}
);

/**
 * Deactivation hook - clears cron events, flushes transients.
 */
register_deactivation_hook(
	__FILE__,
	function (): void {
		require_once SVG_SHIELD_DIR . 'src/Core/Deactivator.php';
		\SVGShield\Core\Deactivator::deactivate();
	}
);

/**
 * Bootstrap the plugin on plugins_loaded to ensure all WordPress APIs
 * are available and allow other plugins to interact with SVG Shield.
 */
add_action( 'plugins_loaded', 'svg_shield_bootstrap', 5 );

/**
 * Initialize the plugin instance.
 *
 * Priority 5 ensures SVG Shield loads before most other plugins
 * so its upload filters are registered first.
 *
 * @return void
 */
function svg_shield_bootstrap(): void {
	svg_shield()->boot();
}
