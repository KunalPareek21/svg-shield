<?php
/**
 * AdminController - registers all admin menu pages and assets.
 *
 * @package SVGShield\Admin
 */

declare(strict_types=1);

namespace SVGShield\Admin;

use SVGShield\Core\Container;

/**
 * Sets up the WordPress admin menu structure and enqueueing for SVG Shield.
 *
 * Menu Structure:
 * - SVG Shield (main) → Overview dashboard
 *   - Permissions
 *   - Security Scanner
 *   - Quarantine
 *   - Logs
 *   - Settings
 *   - Tools
 */
class AdminController {

	/** @var array<string, AdminPage> Registered admin page instances. */
	private array $pages = [];

	/**
	 * @param Container $container DI container.
	 */
	public function __construct( private readonly Container $container ) {}

	/**
	 * Register all admin hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'admin_menu', [ $this, 'register_menu_pages' ] );
		add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_admin_assets' ] );

		// Register admin_post_ actions for secure, authenticated form submissions.
		add_action( 'admin_post_svg_shield_save_settings', [ $this, 'handle_save_settings' ] );
		add_action( 'admin_post_svg_shield_save_permissions', [ $this, 'handle_save_permissions' ] );
		add_action( 'admin_post_svg_shield_run_tools', [ $this, 'handle_run_tools' ] );

		add_filter( 'set_screen_option_svg_shield_per_page', [ $this, 'save_screen_option' ], 10, 3 );
	}

	/**
	 * Handle settings form submission via admin_post.
	 *
	 * @return void
	 */
	public function handle_save_settings(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'svg-shield' ) );
		}
		check_admin_referer( 'svg_shield_save_settings' );
		$this->ensure_pages_loaded();
		$this->pages['settings']->handle_save();
	}

	/**
	 * Handle permissions form submission via admin_post.
	 *
	 * @return void
	 */
	public function handle_save_permissions(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'svg-shield' ) );
		}
		check_admin_referer( 'svg_shield_save_permissions' );
		$this->ensure_pages_loaded();
		$this->pages['permissions']->handle_save();
	}

	/**
	 * Handle tools form submission via admin_post.
	 *
	 * @return void
	 */
	public function handle_run_tools(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'svg-shield' ) );
		}
		check_admin_referer( 'svg_shield_run_tools' );
		$this->ensure_pages_loaded();
		$this->pages['tools']->handle_action();
	}

	/**
	 * Register admin menu and sub-pages.
	 *
	 * @return void
	 */
	public function register_menu_pages(): void {
		// Register all page instances.
		$this->pages = [
			'overview'   => new Pages\OverviewPage( $this->container ),
			'permissions' => new Pages\PermissionsPage( $this->container ),
			'scanner'    => new Pages\ScannerPage( $this->container ),
			'quarantine' => new Pages\QuarantinePage( $this->container ),
			'logs'       => new Pages\LogsPage( $this->container ),
			'settings'   => new Pages\SettingsPage( $this->container ),
			'tools'      => new Pages\ToolsPage( $this->container ),
		];

		// Top-level menu.
		$overview_hook = add_menu_page(
			__( 'SVG Shield', 'svg-shield' ),
			__( 'SVG Shield', 'svg-shield' ),
			'manage_options',
			'svg-shield',
			[ $this->pages['overview'], 'render' ],
			$this->get_menu_icon(),
			80
		);

		// Sub-pages.
		$sub_pages = [
			'svg-shield'            => [ __( 'Overview', 'svg-shield' ), $this->pages['overview'] ],
			'svg-shield-permissions' => [ __( 'Permissions', 'svg-shield' ), $this->pages['permissions'] ],
			'svg-shield-scanner'    => [ __( 'Security Scanner', 'svg-shield' ), $this->pages['scanner'] ],
			'svg-shield-quarantine' => [ __( 'Quarantine', 'svg-shield' ), $this->pages['quarantine'] ],
			'svg-shield-logs'       => [ __( 'Logs', 'svg-shield' ), $this->pages['logs'] ],
			'svg-shield-settings'   => [ __( 'Settings', 'svg-shield' ), $this->pages['settings'] ],
			'svg-shield-tools'      => [ __( 'Tools', 'svg-shield' ), $this->pages['tools'] ],
		];

		foreach ( $sub_pages as $slug => [ $title, $page ] ) {
			add_submenu_page(
				'svg-shield',
				sprintf( '%s - SVG Shield', $title ),
				$title,
				'manage_options',
				$slug,
				[ $page, 'render' ]
			);
		}

		// Add screen options on list pages.
		add_action( 'load-' . $overview_hook, [ $this, 'add_screen_options' ] );
	}

	/**
	 * Enqueue admin CSS and JS on SVG Shield pages only.
	 *
	 * @param string $hook Current admin page hook.
	 * @return void
	 */
	public function enqueue_admin_assets( string $hook ): void {
		// Only load on SVG Shield pages.
		if ( ! $this->is_svg_shield_page( $hook ) ) {
			return;
		}

		// Admin stylesheet.
		wp_enqueue_style(
			'svg-shield-admin',
			SVG_SHIELD_URL . 'assets/css/admin.css',
			[],
			SVG_SHIELD_VERSION
		);

		// Admin JavaScript (vanilla JS, no framework).
		wp_enqueue_script(
			'svg-shield-admin',
			SVG_SHIELD_URL . 'assets/js/admin.js',
			[ 'jquery' ],
			SVG_SHIELD_VERSION,
			true   // Load in footer.
		);

		// Pass data to JavaScript.
		wp_localize_script(
			'svg-shield-admin',
			'svgShieldData',
			[
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'svg_shield_nonce' ),
				'strings' => [
					'scanning'        => __( 'Scanning...', 'svg-shield' ),
					'scanComplete'    => __( 'Scan complete.', 'svg-shield' ),
					'scanError'       => __( 'Scan error. Please try again.', 'svg-shield' ),
					'scanCancelled'   => __( 'Scan cancelled.', 'svg-shield' ),
					'startScan'       => __( 'Start Scan', 'svg-shield' ),
					'noFiles'         => __( 'No SVG files found to scan.', 'svg-shield' ),
					'confirmDelete'   => __( 'Are you sure you want to permanently delete this file? This cannot be undone.', 'svg-shield' ),
					'confirmRestore'  => __( 'Restore this file to its original location?', 'svg-shield' ),
					'processing'      => __( 'Processing...', 'svg-shield' ),
					'success'         => __( 'Done!', 'svg-shield' ),
					'files'           => __( 'files', 'svg-shield' ),
					'of'              => __( 'of', 'svg-shield' ),
					'safe'            => __( 'Safe', 'svg-shield' ),
					'suspicious'      => __( 'Suspicious', 'svg-shield' ),
					'dangerous'       => __( 'Dangerous', 'svg-shield' ),
					'fileRestored'    => __( 'File restored successfully.', 'svg-shield' ),
					'fileDeleted'     => __( 'File permanently deleted.', 'svg-shield' ),
					'actionFailed'    => __( 'Action failed. Please try again.', 'svg-shield' ),
					'restore'         => __( 'Restore', 'svg-shield' ),
					'deletePermanently' => __( 'Delete Permanently', 'svg-shield' ),
				],
			]
		);
	}

	/**
	 * Ensure page instances are initialized.
	 *
	 * admin_post_ hooks fire before admin_menu, so pages may not be loaded yet.
	 *
	 * @return void
	 */
	private function ensure_pages_loaded(): void {
		if ( empty( $this->pages ) ) {
			$this->pages = [
				'overview'    => new Pages\OverviewPage( $this->container ),
				'permissions' => new Pages\PermissionsPage( $this->container ),
				'scanner'     => new Pages\ScannerPage( $this->container ),
				'quarantine'  => new Pages\QuarantinePage( $this->container ),
				'logs'        => new Pages\LogsPage( $this->container ),
				'settings'    => new Pages\SettingsPage( $this->container ),
				'tools'       => new Pages\ToolsPage( $this->container ),
			];
		}
	}

	/**
	 * Add screen options (items per page) for list tables.
	 *
	 * @return void
	 */
	public function add_screen_options(): void {
		add_screen_option(
			'per_page',
			[
				'label'   => __( 'Entries per page', 'svg-shield' ),
				'default' => 25,
				'option'  => 'svg_shield_per_page',
			]
		);
	}

	/**
	 * Save screen option values.
	 *
	 * @param mixed  $status Screen option status.
	 * @param string $option Option name.
	 * @param mixed  $value  Option value.
	 * @return mixed
	 */
	public function save_screen_option( mixed $status, string $option, mixed $value ): mixed {
		if ( 'svg_shield_per_page' === $option ) {
			return (int) $value;
		}

		return $status;
	}

	/**
	 * Whether the current admin page is an SVG Shield page.
	 *
	 * @param string $hook Admin page hook.
	 * @return bool
	 */
	private function is_svg_shield_page( string $hook ): bool {
		return str_contains( $hook, 'svg-shield' );
	}

	/**
	 * Get the inline SVG icon for the admin menu.
	 *
	 * Returns a base64-encoded SVG shield icon.
	 *
	 * @return string
	 */
	private function get_menu_icon(): string {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="#a0a5aa">'
			. '<path d="M10 1L2 5v6c0 5.5 3.8 9.7 8 10 4.2-.3 8-4.5 8-10V5L10 1z"'
			. ' fill-rule="evenodd" clip-rule="evenodd"/>'
			. '<path d="M8.5 12.5l-2-2 1.1-1.1 1 1 2.8-2.8 1.1 1L8.5 12.5z" fill="#fff"/>'
			. '</svg>';

		return 'data:image/svg+xml;base64,' . base64_encode( $svg ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}
}
