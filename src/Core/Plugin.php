<?php
/**
 * Main Plugin class - orchestrates all services via the service container.
 *
 * @package SVGShield\Core
 */

declare(strict_types=1);

namespace SVGShield\Core;

use SVGShield\Admin\AdminController;
use SVGShield\Background\CronManager;
use SVGShield\Uploads\UploadInterceptor;
use SVGShield\Services\PermissionService;
use SVGShield\Utils\OptionManager;

/**
 * Central plugin orchestrator.
 *
 * Follows a service-container pattern: each subsystem is instantiated
 * once, stored on the container, and resolved by dependent classes.
 */
final class Plugin {

	/** @var Plugin|null Singleton instance. */
	private static ?Plugin $instance = null;

	/** @var Container Dependency injection container. */
	private Container $container;

	/** @var bool Whether the plugin has been booted. */
	private bool $booted = false;

	/**
	 * Private constructor enforces singleton.
	 */
	private function __construct() {
		$this->container = new Container();
	}

	/**
	 * Retrieve or create the singleton instance.
	 *
	 * @return static
	 */
	public static function get_instance(): static {
		if ( null === static::$instance ) {
			static::$instance = new static();
		}

		return static::$instance;
	}

	/**
	 * Boot the plugin - register services, hooks, and assets.
	 *
	 * Called once from `plugins_loaded` at priority 5.
	 *
	 * @return void
	 */
	public function boot(): void {
		if ( $this->booted ) {
			return;
		}

		$this->booted = true;

		// Register all services in the DI container.
		$provider = new ServiceProvider( $this->container );
		$provider->register();

		// Load plugin text domain for i18n.
		$this->load_textdomain();

		// Register all WordPress hooks.
		$this->register_hooks();
	}

	/**
	 * Register all plugin hook registrars.
	 *
	 * @return void
	 */
	private function register_hooks(): void {
		// Core upload interception - must run early.
		/** @var UploadInterceptor $interceptor */
		$interceptor = $this->container->get( UploadInterceptor::class );
		$interceptor->register();

		// Permission service for role-based SVG access.
		/** @var PermissionService $permissions */
		$permissions = $this->container->get( PermissionService::class );
		$permissions->register();

		// Background processing / cron jobs.
		/** @var CronManager $cron */
		$cron = $this->container->get( CronManager::class );
		$cron->register();

		// Admin UI (conditional - only in admin context).
		if ( is_admin() ) {
			/** @var AdminController $admin */
			$admin = $this->container->get( AdminController::class );
			$admin->register();
		}

		// Plugin action links (Settings link in plugins list).
		add_filter( 'plugin_action_links_' . SVG_SHIELD_BASENAME, [ $this, 'add_action_links' ] );

		// AJAX handlers are always registered (admin-ajax.php runs in admin context).
		$this->register_ajax_handlers();
	}

	/**
	 * Register AJAX action handlers for admin operations.
	 *
	 * @return void
	 */
	private function register_ajax_handlers(): void {
		$ajax_actions = [
			'svg_shield_scan_file'        => [ \SVGShield\Scanner\AjaxScanHandler::class, 'handle_scan_file' ],
			'svg_shield_quarantine_file'  => [ \SVGShield\Quarantine\AjaxQuarantineHandler::class, 'handle_quarantine' ],
			'svg_shield_bulk_scan'        => [ \SVGShield\Scanner\AjaxScanHandler::class, 'handle_bulk_scan' ],
			'svg_shield_restore_file'     => [ \SVGShield\Quarantine\AjaxQuarantineHandler::class, 'handle_restore' ],
			'svg_shield_dismiss_notice'   => [ \SVGShield\Admin\AjaxNoticeHandler::class, 'handle_dismiss' ],
			'svg_shield_get_log_entries'  => [ \SVGShield\Admin\AjaxLogHandler::class, 'handle_get_logs' ],
			'svg_shield_clear_logs'       => [ \SVGShield\Admin\AjaxLogHandler::class, 'handle_clear_logs' ],
		];

		foreach ( $ajax_actions as $action => $callback ) {
			add_action(
				'wp_ajax_' . $action,
				function () use ( $callback ): void {
					$class  = $callback[0];
					$method = $callback[1];
					( new $class( $this->container ) )->$method();
				}
			);
		}
	}

	/**
	 * Add Settings and Docs links to plugin row in plugins list.
	 *
	 * @param string[] $links Existing action links.
	 * @return string[]
	 */
	public function add_action_links( array $links ): array {
		$settings_link = sprintf(
			'<a href="%s">%s</a>',
			esc_url( admin_url( 'admin.php?page=svg-shield' ) ),
			esc_html__( 'Settings', 'svg-shield' )
		);

		array_unshift( $links, $settings_link );

		return $links;
	}

	/**
	 * Load plugin textdomain for translations.
	 *
	 * @return void
	 */
	private function load_textdomain(): void {
		load_plugin_textdomain(
			'svg-shield',
			false,
			dirname( SVG_SHIELD_BASENAME ) . '/languages'
		);
	}

	/**
	 * Retrieve a service from the container.
	 *
	 * Convenience method for external code interacting with SVG Shield.
	 *
	 * @template T
	 * @param class-string<T> $id Service class name.
	 * @return T
	 */
	public function get( string $id ): mixed {
		return $this->container->get( $id );
	}

	/**
	 * Expose the container for advanced integrations.
	 *
	 * @return Container
	 */
	public function container(): Container {
		return $this->container;
	}

	// Prevent cloning and unserialization of the singleton.
	private function __clone(): void {}
	public function __wakeup(): void {
		throw new \RuntimeException( 'Cannot unserialize singleton.' );
	}
}
