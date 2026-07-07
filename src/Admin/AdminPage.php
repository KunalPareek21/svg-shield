<?php
/**
 * AdminPage - abstract base class for all admin page objects.
 *
 * @package SVGShield\Admin
 */

declare(strict_types=1);

namespace SVGShield\Admin;

use SVGShield\Core\Container;

/**
 * Base class for SVG Shield admin pages.
 *
 * Provides common utilities: template rendering, notice display, redirect helpers.
 */
abstract class AdminPage {

	/**
	 * @param Container $container DI container.
	 */
	public function __construct( protected readonly Container $container ) {}

	/**
	 * Render the page HTML.
	 *
	 * @return void
	 */
	abstract public function render(): void;

	/**
	 * Load and render a template file, passing data as local variables.
	 *
	 * @param string               $template  Template filename (without extension).
	 * @param array<string, mixed> $data      Data to extract into the template scope.
	 * @return void
	 */
	protected function render_template( string $template, array $data = [] ): void {
		$template_path = SVG_SHIELD_DIR . 'templates/admin/' . $template . '.php';

		if ( ! file_exists( $template_path ) ) {
			echo '<div class="notice notice-error"><p>' .
				esc_html(
					sprintf(
						/* translators: %s: template name */
						__( 'SVG Shield: Template file not found: %s', 'svg-shield' ),
						$template
					)
				) .
				'</p></div>';
			return;
		}

		// Extract $data array keys as local variables inside the template.
		// phpcs:ignore WordPress.PHP.DontExtract.extract_extract
		extract( $data, EXTR_SKIP );

		include $template_path;
	}

	/**
	 * Load and render a partial template file.
	 *
	 * Partials live in templates/partials/ and receive data as local variables.
	 * Use for reusable UI components: badges, pagination, stat cards, etc.
	 *
	 * @param string               $partial Partial filename (without extension).
	 * @param array<string, mixed> $data    Data to extract into the partial scope.
	 * @return void
	 */
	protected function render_partial( string $partial, array $data = [] ): void {
		$partial_path = SVG_SHIELD_DIR . 'templates/partials/' . $partial . '.php';

		if ( ! file_exists( $partial_path ) ) {
			return; // Partials fail silently.
		}

		// phpcs:ignore WordPress.PHP.DontExtract.extract_extract
		extract( $data, EXTR_SKIP );

		include $partial_path;
	}

	/**
	 * Add a success notice that displays on the next page load.
	 *
	 * @param string $message Notice message.
	 * @param string $key     Unique key to prevent duplicates.
	 * @return void
	 */
	protected function add_success_notice( string $message, string $key = 'saved' ): void {
		add_settings_error(
			'svg_shield_notices',
			'svg_shield_' . $key,
			$message,
			'updated'
		);

		set_transient( 'svg_shield_admin_notice_' . $key, [ 'type' => 'success', 'message' => $message ], 60 );
	}

	/**
	 * Add an error notice.
	 *
	 * @param string $message Notice message.
	 * @param string $key     Unique key.
	 * @return void
	 */
	protected function add_error_notice( string $message, string $key = 'error' ): void {
		add_settings_error(
			'svg_shield_notices',
			'svg_shield_' . $key,
			$message,
			'error'
		);
	}

	/**
	 * Redirect to a SVG Shield admin page with optional query parameters.
	 *
	 * @param string               $page   Page slug (without 'svg-shield-' prefix).
	 * @param array<string, mixed> $params Additional query params.
	 * @return void
	 */
	protected function redirect_to( string $page = '', array $params = [] ): void {
		$slug = $page ? 'svg-shield-' . $page : 'svg-shield';
		$url  = add_query_arg(
			array_merge( [ 'page' => $slug ], $params ),
			admin_url( 'admin.php' )
		);

		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Render the page header with SVG Shield branding.
	 *
	 * @param string $title Page title string.
	 * @return void
	 */
	protected function render_page_header( string $title ): void {
		$shield_icon = '<svg xmlns="http://www.w3.org/2000/svg" width="22" height="22" viewBox="0 0 20 20"'
			. ' fill="currentColor" aria-hidden="true" focusable="false" style="vertical-align:middle">'
			. '<path d="M10 1L2 5v6c0 5.5 3.8 9.7 8 10 4.2-.3 8-4.5 8-10V5L10 1z"'
			. ' fill-rule="evenodd" clip-rule="evenodd"/>'
			. '<path d="M8.5 12.5l-2-2 1.1-1.1 1 1 2.8-2.8 1.1 1L8.5 12.5z" fill="#fff"/>'
			. '</svg>';

		printf(
			'<div class="svg-shield-header"><h1 class="svg-shield-title"><span class="svg-shield-logo" aria-hidden="true">%s</span> %s</h1></div>',
			$shield_icon, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted SVG literal
			esc_html( $title )
		);
	}

	/**
	 * Display all queued admin notices.
	 *
	 * @return void
	 */
	protected function display_notices(): void {
		settings_errors( 'svg_shield_notices' );
	}
}
