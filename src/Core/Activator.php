<?php
/**
 * Plugin Activator - handles database schema, defaults, and cron on activation.
 *
 * @package SVGShield\Core
 */

declare(strict_types=1);

namespace SVGShield\Core;

/**
 * Runs on plugin activation (register_activation_hook).
 *
 * Responsibilities:
 * - Create custom database tables.
 * - Set default plugin options.
 * - Create quarantine/backup directories.
 * - Schedule recurring WP-Cron events.
 * - Handle multisite network activation.
 */
class Activator {

	/**
	 * Run activation routines.
	 *
	 * @param bool $network_wide Whether activated network-wide on multisite.
	 * @return void
	 */
	public static function activate( bool $network_wide ): void {
		if ( $network_wide && is_multisite() ) {
			// Activate on all sites in the network.
			$sites = get_sites( [ 'fields' => 'ids', 'number' => 0 ] );
			foreach ( $sites as $blog_id ) {
				switch_to_blog( (int) $blog_id );
				static::activate_single_site();
				restore_current_blog();
			}
		} else {
			static::activate_single_site();
		}
	}

	/**
	 * Activate for a single site.
	 *
	 * @return void
	 */
	private static function activate_single_site(): void {
		static::create_tables();
		static::set_default_options();
		static::create_directories();
		static::schedule_cron_events();
		static::record_activation();
	}

	/**
	 * Create plugin database tables using dbDelta for safe upgrades.
	 *
	 * @return void
	 */
	private static function create_tables(): void {
		global $wpdb;

		$charset_collate = $wpdb->get_charset_collate();

		// Security scan log table.
		$logs_table = $wpdb->prefix . 'svg_shield_logs';

		// Quarantine registry table.
		$quarantine_table = $wpdb->prefix . 'svg_shield_quarantine';

		// Scan queue table for background processing.
		$queue_table = $wpdb->prefix . 'svg_shield_queue';

		$sql = [];

		$sql[] = "CREATE TABLE {$logs_table} (
			id          BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			event_type  VARCHAR(50)         NOT NULL DEFAULT '',
			severity    VARCHAR(20)         NOT NULL DEFAULT 'info',
			file_path   TEXT                NOT NULL,
			file_hash   VARCHAR(64)         NOT NULL DEFAULT '',
			user_id     BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
			message     TEXT                NOT NULL,
			context     LONGTEXT            NOT NULL,
			created_at  DATETIME            NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY  (id),
			KEY event_type (event_type),
			KEY severity   (severity),
			KEY created_at (created_at)
		) {$charset_collate};";

		$sql[] = "CREATE TABLE {$quarantine_table} (
			id              BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			original_path   TEXT                NOT NULL,
			quarantine_path TEXT                NOT NULL,
			backup_path     TEXT                NOT NULL,
			file_hash       VARCHAR(64)         NOT NULL DEFAULT '',
			threat_level    VARCHAR(20)         NOT NULL DEFAULT 'unknown',
			threats         LONGTEXT            NOT NULL,
			status          VARCHAR(20)         NOT NULL DEFAULT 'quarantined',
			reviewed_by     BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
			quarantined_at  DATETIME            NOT NULL DEFAULT CURRENT_TIMESTAMP,
			reviewed_at     DATETIME                        NULL DEFAULT NULL,
			PRIMARY KEY  (id),
			KEY status       (status),
			KEY threat_level (threat_level),
			KEY file_hash    (file_hash)
		) {$charset_collate};";

		$sql[] = "CREATE TABLE {$queue_table} (
			id           BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			job_type     VARCHAR(50)         NOT NULL DEFAULT 'scan',
			status       VARCHAR(20)         NOT NULL DEFAULT 'pending',
			payload      LONGTEXT            NOT NULL,
			attempts     TINYINT(3) UNSIGNED NOT NULL DEFAULT 0,
			max_attempts TINYINT(3) UNSIGNED NOT NULL DEFAULT 3,
			error        TEXT                            NULL DEFAULT NULL,
			scheduled_at DATETIME            NOT NULL DEFAULT CURRENT_TIMESTAMP,
			started_at   DATETIME                        NULL DEFAULT NULL,
			completed_at DATETIME                        NULL DEFAULT NULL,
			PRIMARY KEY (id),
			KEY status       (status),
			KEY job_type     (job_type),
			KEY scheduled_at (scheduled_at)
		) {$charset_collate};";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		foreach ( $sql as $statement ) {
			dbDelta( $statement );
		}

		update_option( 'svg_shield_db_version', SVG_SHIELD_DB_VERSION );
	}

	/**
	 * Set plugin default options if not already configured.
	 *
	 * @return void
	 */
	private static function set_default_options(): void {
		$defaults = [
			'svg_shield_settings' => [
				// Upload permissions.
				'allowed_roles'          => [ 'administrator' ],
				'block_dangerous'        => true,
				'sanitize_suspicious'    => true,

				// Sanitization.
				'sanitize_on_upload'     => true,
				'backup_originals'       => true,
				'optimize_on_upload'     => false,

				// Scanner.
				'auto_scan_enabled'      => true,
				'scan_schedule'          => 'weekly',
				'scan_existing_on_first' => false,

				// Notifications.
				'admin_email_alerts'     => true,
				'alert_on_dangerous'     => true,
				'alert_on_suspicious'    => false,

				// Logging.
				'log_retention_days'     => 90,
				'log_all_uploads'        => true,

				// Preview.
				'show_svg_thumbnails'    => true,

				// Advanced.
				'dry_run_mode'           => false,
				'max_file_size_kb'       => 2048,
			],
		];

		foreach ( $defaults as $option_name => $default_value ) {
			if ( false === get_option( $option_name ) ) {
				add_option( $option_name, $default_value, '', 'no' );
			}
		}
	}

	/**
	 * Create quarantine and backup directories with protective .htaccess.
	 *
	 * @return void
	 */
	private static function create_directories(): void {
		$upload_dir = wp_upload_dir();
		$base       = trailingslashit( $upload_dir['basedir'] );

		$directories = [
			$base . 'svg-shield-quarantine',
			$base . 'svg-shield-backups',
		];

		foreach ( $directories as $dir ) {
			if ( ! file_exists( $dir ) ) {
				wp_mkdir_p( $dir );
			}

			// Protect directory from direct web access.
			$htaccess = $dir . '/.htaccess';
			if ( ! file_exists( $htaccess ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
				file_put_contents(
					$htaccess,
					"# SVG Shield: Block direct file access to security-sensitive directories.\n" .
					"Options -Indexes\n" .
					"<FilesMatch \".*\">\n" .
					"    Require all denied\n" .
					"</FilesMatch>\n"
				);
			}

			// Nginx does not use .htaccess - add an index.php fallback.
			$index = $dir . '/index.php';
			if ( ! file_exists( $index ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
				file_put_contents( $index, '<?php // Silence is golden.' );
			}
		}
	}

	/**
	 * Schedule recurring WP-Cron events.
	 *
	 * @return void
	 */
	private static function schedule_cron_events(): void {
		if ( ! wp_next_scheduled( 'svg_shield_scheduled_scan' ) ) {
			wp_schedule_event( time(), 'weekly', 'svg_shield_scheduled_scan' );
		}

		if ( ! wp_next_scheduled( 'svg_shield_process_queue' ) ) {
			wp_schedule_event( time(), 'hourly', 'svg_shield_process_queue' );
		}

		if ( ! wp_next_scheduled( 'svg_shield_cleanup_logs' ) ) {
			// Daily log cleanup.
			wp_schedule_event( time(), 'daily', 'svg_shield_cleanup_logs' );
		}
	}

	/**
	 * Record activation timestamp and version for upgrade tracking.
	 *
	 * @return void
	 */
	private static function record_activation(): void {
		update_option( 'svg_shield_activated_at', current_time( 'mysql' ) );
		update_option( 'svg_shield_version', SVG_SHIELD_VERSION );
	}
}
