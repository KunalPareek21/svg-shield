<?php
/**
 * Plugin Deactivator - cleans up cron events and transients on deactivation.
 *
 * @package SVGShield\Core
 */

declare(strict_types=1);

namespace SVGShield\Core;

/**
 * Runs on plugin deactivation (register_deactivation_hook).
 *
 * Note: Does NOT delete database tables or user data on deactivation.
 * Data removal is handled by uninstall.php on full deletion.
 */
class Deactivator {

	/**
	 * Run deactivation cleanup.
	 *
	 * @return void
	 */
	public static function deactivate(): void {
		static::clear_cron_events();
		static::clear_transients();
	}

	/**
	 * Remove all scheduled WP-Cron events registered by this plugin.
	 *
	 * @return void
	 */
	private static function clear_cron_events(): void {
		$events = [
			'svg_shield_scheduled_scan',
			'svg_shield_process_queue',
			'svg_shield_cleanup_logs',
		];

		foreach ( $events as $event ) {
			$timestamp = wp_next_scheduled( $event );
			if ( $timestamp ) {
				wp_unschedule_event( $timestamp, $event );
			}
		}
	}

	/**
	 * Remove all plugin transients to free object cache.
	 *
	 * @return void
	 */
	private static function clear_transients(): void {
		delete_transient( 'svg_shield_scan_running' );
		delete_transient( 'svg_shield_scan_progress' );
		delete_transient( 'svg_shield_media_count' );
	}
}
