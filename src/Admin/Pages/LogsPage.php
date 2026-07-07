<?php
/**
 * Logs admin page.
 *
 * @package SVGShield\Admin\Pages
 */

declare(strict_types=1);

namespace SVGShield\Admin\Pages;

use SVGShield\Admin\AdminPage;
use SVGShield\Logging\LogRepository;

/**
 * Displays the security event log with filtering.
 */
class LogsPage extends AdminPage {

	/**
	 * Render the logs page.
	 *
	 * @return void
	 */
	public function render(): void {
		/** @var LogRepository $repo */
		$repo = $this->container->get( LogRepository::class );

		$per_page   = (int) get_user_option( 'svg_shield_per_page' ) ?: 25;
		$page       = max( 1, (int) ( $_GET['paged'] ?? 1 ) );
		$severity   = sanitize_text_field( $_GET['severity'] ?? '' );
		$event_type = sanitize_text_field( $_GET['event_type'] ?? '' );
		$search     = sanitize_text_field( $_GET['s'] ?? '' );

		$data = $repo->get_entries(
			[
				'per_page'   => $per_page,
				'page'       => $page,
				'severity'   => $severity,
				'event_type' => $event_type,
				'search'     => $search,
			]
		);

		$stats = $repo->get_summary_stats();

		$this->display_notices();
		$this->render_template(
			'logs',
			[
				'entries'    => $data['entries'],
				'total'      => $data['total'],
				'page'       => $page,
				'per_page'   => $per_page,
				'severity'   => $severity,
				'event_type' => $event_type,
				'search'     => $search,
				'stats'      => $stats,
			]
		);
	}
}
