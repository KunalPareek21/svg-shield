<?php
/**
 * Overview/Dashboard admin page.
 *
 * @package SVGShield\Admin\Pages
 */

declare(strict_types=1);

namespace SVGShield\Admin\Pages;

use SVGShield\Admin\AdminPage;
use SVGShield\Logging\LogRepository;
use SVGShield\Quarantine\QuarantineManager;
use SVGShield\Scanner\BulkScanner;

/**
 * Displays the main SVG Shield dashboard with security summary statistics.
 */
class OverviewPage extends AdminPage {

	/**
	 * Render the overview/dashboard page.
	 *
	 * @return void
	 */
	public function render(): void {
		/** @var LogRepository $log_repo */
		$log_repo = $this->container->get( LogRepository::class );

		/** @var QuarantineManager $quarantine */
		$quarantine = $this->container->get( QuarantineManager::class );

		/** @var BulkScanner $bulk_scanner */
		$bulk_scanner = $this->container->get( BulkScanner::class );

		$stats           = $log_repo->get_summary_stats();
		$quarantine_data = $quarantine->get_quarantined_files( [ 'per_page' => 5 ] );
		$svg_count       = count( $bulk_scanner->get_all_svg_attachment_ids() );
		$scan_running    = $bulk_scanner->is_running();

		$this->render_template(
			'overview',
			[
				'stats'           => $stats,
				'quarantine_data' => $quarantine_data,
				'svg_count'       => $svg_count,
				'scan_running'    => $scan_running,
			]
		);
	}
}
