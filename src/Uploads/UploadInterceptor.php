<?php
/**
 * UploadInterceptor - hooks into WordPress upload pipeline to intercept SVG files.
 *
 * This is the critical upload-time security workflow:
 *   Intercept → Validate → Scan → Sanitize/Quarantine → Allow/Block
 *
 * @package SVGShield\Uploads
 */

declare(strict_types=1);

namespace SVGShield\Uploads;

use SVGShield\Logging\Logger;
use SVGShield\Optimization\SvgOptimizer;
use SVGShield\Quarantine\BackupManager;
use SVGShield\Quarantine\QuarantineManager;
use SVGShield\Sanitization\SanitizerEngine;
use SVGShield\Scanner\SecurityScanner;
use SVGShield\Security\ThreatLevel;
use SVGShield\Utils\OptionManager;
use SVGShield\Validation\ValidationReporter;

/**
 * Intercepts SVG file uploads at multiple WordPress filter points.
 *
 * Hook order:
 * 1. upload_prefilter - first interception, validate MIME + capabilities.
 * 2. wp_handle_upload_prefilter - second check, scan content.
 * 3. wp_handle_upload - post-upload hook, verify saved file + generate thumbnail.
 */
class UploadInterceptor {

	/**
	 * @param MimeValidator      $mime_validator MIME type validator.
	 * @param CapabilityChecker  $capabilities   Role permission checker.
	 * @param SanitizerEngine    $sanitizer      SVG sanitizer.
	 * @param SecurityScanner    $scanner        Security scanner.
	 * @param BackupManager      $backup         File backup manager.
	 * @param QuarantineManager  $quarantine     Quarantine manager.
	 * @param ValidationReporter $reporter       Validation report generator.
	 * @param Logger             $logger         Plugin logger.
	 * @param OptionManager      $options        Plugin options.
	 * @param SvgOptimizer       $optimizer      SVG optimizer.
	 */
	public function __construct(
		private readonly MimeValidator $mime_validator,
		private readonly CapabilityChecker $capabilities,
		private readonly SanitizerEngine $sanitizer,
		private readonly SecurityScanner $scanner,
		private readonly BackupManager $backup,
		private readonly QuarantineManager $quarantine,
		private readonly ValidationReporter $reporter,
		private readonly Logger $logger,
		private readonly OptionManager $options,
		private readonly SvgOptimizer $optimizer
	) {}

	/**
	 * Register all upload-related WordPress hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		// Allow SVG MIME type in WordPress's upload allowed list.
		add_filter( 'upload_mimes', [ $this->mime_validator, 'add_svg_mime_types' ] );

		// Fix WordPress's broken SVG MIME detection.
		add_filter( 'wp_check_filetype_and_ext', [ $this->mime_validator, 'fix_svg_filetype' ], 10, 4 );

		// Intercept upload before it is processed - check capabilities and validate.
		add_filter( 'wp_handle_upload_prefilter', [ $this, 'pre_upload_security_check' ] );

		// After upload completes - scan the saved file, sanitize, backup, potentially quarantine.
		add_filter( 'wp_handle_upload', [ $this, 'post_upload_security_workflow' ], 10, 2 );

		// Media Library SVG thumbnail support.
		add_filter( 'wp_prepare_attachment_for_js', [ $this, 'inject_svg_thumbnail' ], 10, 3 );
		add_filter( 'wp_get_attachment_image_src', [ $this, 'fix_svg_image_src' ], 10, 4 );

		// Admin upload notice for security report.
		add_action( 'admin_notices', [ $this, 'display_upload_security_notice' ] );
	}

	/**
	 * Pre-upload filter: runs before WordPress saves the file.
	 *
	 * Checks:
	 * - Is the file an SVG?
	 * - Does the current user have permission to upload SVGs?
	 * - Basic MIME/extension validation.
	 *
	 * @param array<string, string> $file $_FILES array for the upload.
	 * @return array<string, string> Modified file array or error.
	 */
	public function pre_upload_security_check( array $file ): array {
		// Only intercept SVG files.
		if ( ! $this->is_svg_upload( $file ) ) {
			return $file;
		}

		// Check user capability.
		if ( ! $this->capabilities->current_user_can_upload_svg() ) {
			$this->logger->warning(
				'upload_permission_denied',
				$file['name'] ?? '',
				sprintf(
					'User #%d attempted SVG upload without permission.',
					get_current_user_id()
				),
				[ 'user_id' => get_current_user_id(), 'file' => $file['name'] ?? '' ]
			);

			$file['error'] = __( 'SVG Shield: You do not have permission to upload SVG files.', 'svg-shield' );
			return $file;
		}

		// Validate file extension and basic structure.
		$validation = $this->mime_validator->validate(
			$file['tmp_name'] ?? '',
			$file['name'] ?? '',
			$file['type'] ?? ''
		);

		if ( ! $validation['valid'] ) {
			$this->logger->warning(
				'upload_validation_failed',
				$file['name'] ?? '',
				$validation['message'],
				[ 'file' => $file['name'] ?? '', 'mime' => $file['type'] ?? '' ]
			);

			$file['error'] = sprintf(
				/* translators: %s: validation error message */
				__( 'SVG Shield: %s', 'svg-shield' ),
				$validation['message']
			);
			return $file;
		}

		return $file;
	}

	/**
	 * Post-upload security workflow: runs after WordPress saves the file to disk.
	 *
	 * Full workflow:
	 * 1. Identify file as SVG.
	 * 2. Backup original.
	 * 3. Scan for threats.
	 * 4. Based on threat level:
	 *    - SAFE: Allow.
	 *    - SUSPICIOUS: Sanitize + allow.
	 *    - DANGEROUS: Quarantine + block (return error to WordPress).
	 * 5. Optionally optimize.
	 * 6. Store validation report in transient for admin notice.
	 *
	 * @param array<string, string> $upload Upload data after file is saved.
	 * @param string                $context Upload context ('upload', 'sideload', etc.).
	 * @return array<string, string>
	 */
	public function post_upload_security_workflow( array $upload, string $context = 'upload' ): array {
		// Only process SVG files (accept all SVG MIME variants and extension fallback).
		$mime   = strtolower( $upload['type'] ?? '' );
		$ext    = strtolower( pathinfo( $upload['file'] ?? '', PATHINFO_EXTENSION ) );
		$is_svg = in_array( $mime, [ 'image/svg+xml', 'image/svg', 'text/xml', 'application/xml' ], true )
			|| in_array( $ext, [ 'svg', 'svgz' ], true );

		if ( ! $is_svg ) {
			return $upload;
		}

		$file_path = $upload['file'] ?? '';

		if ( ! $file_path || ! file_exists( $file_path ) ) {
			return $upload;
		}

		$this->logger->info(
			'upload_started',
			$file_path,
			sprintf( 'Processing SVG upload: %s', basename( $file_path ) ),
			[ 'context' => $context ]
		);

		// Step 1: Backup original file BEFORE any modification.
		if ( $this->options->get( 'backup_originals', true ) ) {
			$this->backup->backup_file( $file_path );
		}

		// Step 2: Read file content - bail early if unreadable.
		$raw_content = file_get_contents( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $raw_content ) {
			wp_delete_file( $file_path );
			$upload['error'] = __( 'SVG Shield: Could not read uploaded file for scanning.', 'svg-shield' );
			return $upload;
		}

		// Step 3: Scan for threats.
		$scan_result = $this->scanner->scan_content( $raw_content, $file_path );

		// Step 4: Generate validation report and store for admin notice.
		$report = $this->reporter->generate( $file_path, $scan_result );
		set_transient( 'svg_shield_last_upload_report', $report, 300 );

		// Step 5: Handle based on threat level.
		if ( $scan_result->level === ThreatLevel::DANGEROUS ) {
			// Block the upload and quarantine the file if configured.
			if ( $this->options->get( 'block_dangerous', true ) ) {
				if ( $this->options->get( 'backup_originals', true ) ) {
					$this->quarantine->quarantine_file( $file_path, $scan_result );
				}

				// Notify admin.
				$this->send_dangerous_alert( $file_path, $scan_result );

				$this->logger->critical(
					'upload_blocked',
					$file_path,
					sprintf(
						'DANGEROUS SVG blocked: %s (%d threats)',
						basename( $file_path ),
						count( $scan_result->findings )
					),
					$scan_result->to_array()
				);

				// Delete from uploads directory to prevent access.
				wp_delete_file( $file_path );

				$upload['error'] = sprintf(
					/* translators: %s: number of threats */
					_n(
						'SVG Shield blocked this upload: %s malicious threat detected.',
						'SVG Shield blocked this upload: %s malicious threats detected.',
						count( $scan_result->findings ),
						'svg-shield'
					),
					number_format_i18n( count( $scan_result->findings ) )
				);

				return $upload;
			}
		}

		// Step 6: Sanitize if needed.
		if ( $scan_result->level->requires_sanitization() && $this->options->get( 'sanitize_on_upload', true ) ) {
			$sanitize_result = $this->sanitizer->sanitize_file( $file_path );

			if ( ! $sanitize_result['success'] ) {
				// Sanitization failed - block upload.
				wp_delete_file( $file_path );
				$upload['error'] = __( 'SVG Shield: Sanitization failed. Upload blocked for safety.', 'svg-shield' );
				return $upload;
			}
		}

		// Step 7: Optimize if enabled.
		if ( $this->options->get( 'optimize_on_upload', false ) ) {
			$this->optimizer->optimize_file( $file_path );
		}

		$this->logger->info(
			'upload_allowed',
			$file_path,
			sprintf(
				'SVG upload allowed: %s (level: %s)',
				basename( $file_path ),
				$scan_result->level->value
			),
			[ 'threat_level' => $scan_result->level->value ]
		);

		return $upload;
	}

	/**
	 * Inject SVG thumbnail data for the Media Library JS response.
	 *
	 * WordPress does not generate raster thumbnails for SVG. This tells
	 * the media library to use the SVG file itself as its thumbnail.
	 *
	 * @param array<string, mixed> $response   Attachment JS data.
	 * @param \WP_Post             $attachment Attachment post.
	 * @param array<string>|bool  $meta       Attachment meta.
	 * @return array<string, mixed>
	 */
	public function inject_svg_thumbnail( array $response, \WP_Post $attachment, array|bool $meta ): array {
		if ( 'image/svg+xml' !== $response['mime'] ) {
			return $response;
		}

		if ( ! $this->options->get( 'show_svg_thumbnails', true ) ) {
			return $response;
		}

		$svg_url = wp_get_attachment_url( $attachment->ID );

		if ( ! $svg_url ) {
			return $response;
		}

		$response['image'] = [
			'src'    => $svg_url,
			'width'  => 48,
			'height' => 48,
		];
		$response['thumb'] = [ 'src' => $svg_url ];
		$response['sizes'] = [];

		return $response;
	}

	/**
	 * Fix wp_get_attachment_image_src() for SVG files.
	 *
	 * Returns the direct URL for SVG files (they don't have raster sizes).
	 *
	 * @param array<int|string>|false $image         Image src data.
	 * @param int                     $attachment_id Attachment ID.
	 * @param string|int[]            $size          Requested size.
	 * @param bool                    $icon          Whether it's an icon.
	 * @return array<int|string>|false
	 */
	public function fix_svg_image_src( array|false $image, int $attachment_id, string|array $size, bool $icon ): array|false {
		if ( $image ) {
			return $image;
		}

		if ( 'image/svg+xml' !== get_post_mime_type( $attachment_id ) ) {
			return $image;
		}

		$svg_url = wp_get_attachment_url( $attachment_id );

		if ( ! $svg_url ) {
			return $image;
		}

		return [ $svg_url, 0, 0, false ];
	}

	/**
	 * Display admin notice with upload security report.
	 *
	 * Only shown once, immediately after upload completes.
	 *
	 * @return void
	 */
	public function display_upload_security_notice(): void {
		if ( ! current_user_can( 'upload_files' ) ) {
			return;
		}

		$report = get_transient( 'svg_shield_last_upload_report' );
		if ( ! $report ) {
			return;
		}

		// Show once - delete after display.
		delete_transient( 'svg_shield_last_upload_report' );

		$class = match ( $report['threat_level'] ?? 'safe' ) {
			'dangerous'  => 'notice-error',
			'suspicious' => 'notice-warning',
			default      => 'notice-success',
		};

		printf(
			'<div class="notice %s svg-shield-upload-notice is-dismissible"><p>%s</p></div>',
			esc_attr( $class ),
			wp_kses_post( $report['message'] ?? '' )
		);
	}

	/**
	 * Send email alert to admin when a dangerous SVG is uploaded.
	 *
	 * @param string                        $file_path   Path to dangerous file.
	 * @param \SVGShield\Security\ThreatResult $scan_result Scan result.
	 * @return void
	 */
	private function send_dangerous_alert( string $file_path, \SVGShield\Security\ThreatResult $scan_result ): void {
		if ( ! $this->options->get( 'admin_email_alerts', true ) ) {
			return;
		}

		if ( ! $this->options->get( 'alert_on_dangerous', true ) ) {
			return;
		}

		$to      = get_option( 'admin_email' );
		$subject = sprintf(
			/* translators: %s: site name */
			__( '[%s] SVG Shield: Dangerous SVG upload blocked', 'svg-shield' ),
			get_bloginfo( 'name' )
		);

		$body = sprintf(
			/* translators: 1: filename, 2: uploader username, 3: number of threats, 4: admin URL */
			__(
				"SVG Shield has blocked a dangerous SVG file upload.\n\n" .
				"File: %1\$s\n" .
				"Uploaded by: %2\$s\n" .
				"Threats detected: %3\$d\n\n" .
				"The file has been quarantined for your review:\n%4\$s\n\n" .
				"Summary:\n%5\$s",
				'svg-shield'
			),
			basename( $file_path ),
			wp_get_current_user()->user_login,
			count( $scan_result->findings ),
			admin_url( 'admin.php?page=svg-shield-quarantine' ),
			$scan_result->summary()
		);

		wp_mail( $to, $subject, $body );
	}

	/**
	 * Determine whether an uploaded file is an SVG.
	 *
	 * @param array<string, string> $file File data from $_FILES.
	 * @return bool
	 */
	private function is_svg_upload( array $file ): bool {
		$extension = strtolower( pathinfo( $file['name'] ?? '', PATHINFO_EXTENSION ) );

		if ( in_array( $extension, [ 'svg', 'svgz' ], true ) ) {
			return true;
		}

		$mime = strtolower( $file['type'] ?? '' );
		return in_array( $mime, [ 'image/svg+xml', 'image/svg' ], true );
	}
}
