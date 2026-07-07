<?php
/**
 * Tools admin page - maintenance and utility actions.
 *
 * @package SVGShield\Admin\Pages
 */

declare(strict_types=1);

namespace SVGShield\Admin\Pages;

use SVGShield\Admin\AdminPage;
use SVGShield\Logging\LogRepository;
use SVGShield\Quarantine\BackupManager;
use SVGShield\Utils\OptionManager;

/**
 * Tools page provides admin maintenance actions:
 * - Clear security log
 * - Reset settings to defaults
 * - Export log as CSV
 * - List backups
 */
class ToolsPage extends AdminPage {

	/**
	 * Render the tools page.
	 *
	 * @return void
	 */
	public function render(): void {
		/** @var BackupManager $backup */
		$backup  = $this->container->get( BackupManager::class );
		$backups = $backup->list_backups();

		$this->display_notices();
		$this->render_template( 'tools', [ 'backups' => $backups ] );
	}

	/**
	 * Handle tool form actions.
	 *
	 * @return void
	 */
	public function handle_action(): void {
		check_admin_referer( 'svg_shield_run_tools' );

		$tool = sanitize_key( wp_unslash( $_POST['tool_action'] ?? '' ) );

		match ( $tool ) {
			'clear_logs'      => $this->clear_logs(),
			'reset_settings'  => $this->reset_settings(),
			default           => $this->add_error_notice( __( 'Unknown tool action.', 'svg-shield' ) ),
		};

		$this->redirect_to( 'tools' );
	}

	/**
	 * Clear all log entries.
	 *
	 * @return void
	 */
	private function clear_logs(): void {
		/** @var LogRepository $repo */
		$repo = $this->container->get( LogRepository::class );
		$repo->truncate();
		$this->add_success_notice( __( 'Security log cleared.', 'svg-shield' ), 'logs_cleared' );
	}

	/**
	 * Reset all settings to plugin defaults.
	 *
	 * @return void
	 */
	private function reset_settings(): void {
		/** @var OptionManager $options */
		$options = $this->container->get( OptionManager::class );
		$options->reset_to_defaults();
		$this->add_success_notice( __( 'Settings reset to defaults.', 'svg-shield' ), 'settings_reset' );
	}
}
