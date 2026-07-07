<?php
/**
 * Settings admin page - full plugin configuration.
 *
 * @package SVGShield\Admin\Pages
 */

declare(strict_types=1);

namespace SVGShield\Admin\Pages;

use SVGShield\Admin\AdminPage;
use SVGShield\Utils\OptionManager;

/**
 * Renders the full settings form and handles save actions.
 */
class SettingsPage extends AdminPage {

	/**
	 * Render the settings page.
	 *
	 * @return void
	 */
	public function render(): void {
		/** @var OptionManager $options */
		$options  = $this->container->get( OptionManager::class );
		$settings = $options->all();

		$this->display_notices();
		$this->render_template( 'settings', [ 'settings' => $settings ] );
	}

	/**
	 * Handle settings form submission.
	 *
	 * @return void
	 */
	public function handle_save(): void {
		check_admin_referer( 'svg_shield_save_settings' );

		/** @var OptionManager $options */
		$options = $this->container->get( OptionManager::class );

		// wp_unslash the entire $_POST array before processing to handle magic-quote escaping.
		$post      = wp_unslash( $_POST ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$sanitized = $this->sanitize_settings( $post );
		$options->update( $sanitized );

		$this->add_success_notice( __( 'Settings saved.', 'svg-shield' ), 'saved' );
		$this->redirect_to( 'settings', [ 'updated' => '1' ] );
	}

	/**
	 * Sanitize posted settings values.
	 *
	 * @param array<string, mixed> $post Raw (unslashed) $_POST data.
	 * @return array<string, mixed>
	 */
	private function sanitize_settings( array $post ): array {
		$allowed_schedules = [ 'daily', 'weekly', 'monthly' ];
		$raw_schedule      = sanitize_key( $post['scan_schedule'] ?? 'weekly' );

		return [
			// Upload.
			'sanitize_on_upload'  => ! empty( $post['sanitize_on_upload'] ),
			'backup_originals'    => ! empty( $post['backup_originals'] ),
			'optimize_on_upload'  => ! empty( $post['optimize_on_upload'] ),
			'block_dangerous'     => ! empty( $post['block_dangerous'] ),
			'sanitize_suspicious' => ! empty( $post['sanitize_suspicious'] ),

			// Scanner.
			'auto_scan_enabled'   => ! empty( $post['auto_scan_enabled'] ),
			'scan_schedule'       => in_array( $raw_schedule, $allowed_schedules, true )
				? $raw_schedule
				: 'weekly',

			// Notifications.
			'admin_email_alerts'  => ! empty( $post['admin_email_alerts'] ),
			'alert_on_dangerous'  => ! empty( $post['alert_on_dangerous'] ),
			'alert_on_suspicious' => ! empty( $post['alert_on_suspicious'] ),

			// Logging.
			'log_retention_days'  => max( 1, absint( $post['log_retention_days'] ?? 90 ) ),
			'log_all_uploads'     => ! empty( $post['log_all_uploads'] ),

			// Preview.
			'show_svg_thumbnails' => ! empty( $post['show_svg_thumbnails'] ),

			// Advanced.
			'dry_run_mode'        => ! empty( $post['dry_run_mode'] ),
			'max_file_size_kb'    => max( 1, absint( $post['max_file_size_kb'] ?? 2048 ) ),
		];
	}
}
