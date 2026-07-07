<?php
/**
 * Security Scanner admin page.
 *
 * @package SVGShield\Admin\Pages
 */

declare(strict_types=1);

namespace SVGShield\Admin\Pages;

use SVGShield\Admin\AdminPage;
use SVGShield\Scanner\BulkScanner;

/**
 * Interface for running bulk security scans from the admin.
 */
class ScannerPage extends AdminPage {

	/**
	 * Render the scanner page.
	 *
	 * @return void
	 */
	public function render(): void {
		/** @var BulkScanner $scanner */
		$scanner  = $this->container->get( BulkScanner::class );
		$running  = $scanner->is_running();
		$progress = $scanner->get_progress();
		$svg_count = count( $scanner->get_all_svg_attachment_ids() );

		$this->render_template(
			'scanner',
			[
				'scan_running' => $running,
				'scan_progress' => $progress,
				'svg_count'    => $svg_count,
			]
		);
	}
}
