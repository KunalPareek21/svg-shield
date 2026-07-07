<?php
/**
 * Quarantine admin page.
 *
 * @package SVGShield\Admin\Pages
 */

declare(strict_types=1);

namespace SVGShield\Admin\Pages;

use SVGShield\Admin\AdminPage;
use SVGShield\Quarantine\QuarantineManager;

/**
 * Displays quarantined files with options to restore or permanently delete.
 */
class QuarantinePage extends AdminPage {

	/**
	 * Render the quarantine page.
	 *
	 * @return void
	 */
	public function render(): void {
		/** @var QuarantineManager $quarantine */
		$quarantine = $this->container->get( QuarantineManager::class );

		$per_page = (int) get_user_option( 'svg_shield_per_page' ) ?: 20;
		$page     = max( 1, (int) ( $_GET['paged'] ?? 1 ) );
		$status   = sanitize_text_field( $_GET['status'] ?? 'quarantined' );

		$data = $quarantine->get_quarantined_files(
			[
				'per_page' => $per_page,
				'page'     => $page,
				'status'   => $status,
			]
		);

		$this->display_notices();
		$this->render_template(
			'quarantine',
			[
				'entries'  => $data['entries'],
				'total'    => $data['total'],
				'page'     => $page,
				'per_page' => $per_page,
				'status'   => $status,
			]
		);
	}
}
