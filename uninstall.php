<?php
/**
 * SVG Shield Uninstall Handler
 *
 * Runs when the plugin is DELETED (not just deactivated) from WordPress.
 *
 * Removes:
 * - Plugin database tables (per-site on multisite)
 * - Plugin options
 * - Transients
 *
 * Does NOT remove:
 * - Sanitized SVG files (user content)
 * - WordPress media attachments
 *
 * @package SVGShield
 */

// Security: Only run when called by WordPress uninstall system.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

/** Plugin option keys to delete. */
$svg_shield_options = [
	'svg_shield_settings',
	'svg_shield_db_version',
	'svg_shield_version',
	'svg_shield_activated_at',
];

/** Plugin transient keys to delete. */
$svg_shield_transients = [
	'svg_shield_scan_running',
	'svg_shield_scan_progress',
	'svg_shield_media_count',
	'svg_shield_last_upload_report',
];

/** Plugin table suffixes (without prefix). */
$svg_shield_table_suffixes = [
	'svg_shield_logs',
	'svg_shield_quarantine',
	'svg_shield_queue',
];

/** Cron events to clear. */
$svg_shield_cron_events = [
	'svg_shield_scheduled_scan',
	'svg_shield_process_queue',
	'svg_shield_cleanup_logs',
];

/**
 * Clean up a single site: drop tables, delete options and transients.
 *
 * @param wpdb   $wpdb_ref    WordPress database object (reflects current blog).
 * @param array  $table_suffixes Table name suffixes.
 * @param array  $options     Option keys to delete.
 * @param array  $transients  Transient keys to delete.
 * @return void
 */
$svg_shield_cleanup_site = function (
	\wpdb $wpdb_ref,
	array $table_suffixes,
	array $options,
	array $transients
): void {
	// Drop tables for this site.
	foreach ( $table_suffixes as $suffix ) {
		$table = $wpdb_ref->prefix . $suffix;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb_ref->query( "DROP TABLE IF EXISTS `{$table}`" );
	}

	// Delete options.
	foreach ( $options as $option ) {
		delete_option( $option );
	}

	// Delete transients.
	foreach ( $transients as $transient ) {
		delete_transient( $transient );
	}
};

if ( is_multisite() ) {
	// On multisite each site has its own prefixed tables and options.
	$sites = get_sites( [ 'fields' => 'ids', 'number' => 0 ] );
	foreach ( $sites as $blog_id ) {
		switch_to_blog( (int) $blog_id );
		// After switch_to_blog $wpdb->prefix is updated to the current site's prefix.
		$svg_shield_cleanup_site( $wpdb, $svg_shield_table_suffixes, $svg_shield_options, $svg_shield_transients );
		restore_current_blog();
	}
} else {
	$svg_shield_cleanup_site( $wpdb, $svg_shield_table_suffixes, $svg_shield_options, $svg_shield_transients );
}

// Clear scheduled cron events (global, not per-site).
foreach ( $svg_shield_cron_events as $event ) {
	wp_clear_scheduled_hook( $event );
}
