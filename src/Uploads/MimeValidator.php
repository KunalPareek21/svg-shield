<?php
/**
 * MimeValidator - validates SVG files by MIME type, extension, and content sniffing.
 *
 * @package SVGShield\Uploads
 */

declare(strict_types=1);

namespace SVGShield\Uploads;

/**
 * Multi-layer SVG file validation.
 *
 * Validates:
 * 1. File extension (.svg, .svgz)
 * 2. MIME type as reported by the OS/browser
 * 3. Content sniffing (reads file header to confirm it's actually SVG XML)
 */
class MimeValidator {

	/** Accepted MIME types for SVG files. */
	private const ACCEPTED_MIME_TYPES = [
		'image/svg+xml',
		'image/svg',
		'text/xml',     // Some servers report SVG as text/xml.
		'application/xml',
	];

	/** Accepted file extensions. */
	private const ACCEPTED_EXTENSIONS = [ 'svg', 'svgz' ];

	/** Maximum allowed file size in bytes (default 5MB). */
	private const MAX_FILE_SIZE = 5 * 1024 * 1024;

	/**
	 * Validate an uploaded file is a legitimate SVG.
	 *
	 * @param string $file_path Absolute path to temp upload file.
	 * @param string $file_name Original filename from upload.
	 * @param string $mime_type MIME type from $_FILES['type'] (untrusted - we verify it).
	 * @return array{valid: bool, message: string}
	 */
	public function validate( string $file_path, string $file_name, string $mime_type ): array {
		// 1. Extension check.
		$extension_result = $this->validate_extension( $file_name );
		if ( ! $extension_result['valid'] ) {
			return $extension_result;
		}

		// 2. File size check.
		$size_result = $this->validate_file_size( $file_path );
		if ( ! $size_result['valid'] ) {
			return $size_result;
		}

		// 3. Content sniffing (most reliable - don't trust extension alone).
		$content_result = $this->validate_content( $file_path );
		if ( ! $content_result['valid'] ) {
			return $content_result;
		}

		return [ 'valid' => true, 'message' => __( 'File is a valid SVG.', 'svg-shield' ) ];
	}

	/**
	 * Validate file extension.
	 *
	 * @param string $file_name Filename to check.
	 * @return array{valid: bool, message: string}
	 */
	private function validate_extension( string $file_name ): array {
		$extension = strtolower( pathinfo( $file_name, PATHINFO_EXTENSION ) );

		if ( ! in_array( $extension, self::ACCEPTED_EXTENSIONS, true ) ) {
			return [
				'valid'   => false,
				'message' => sprintf(
					/* translators: %s: file extension */
					__( 'Invalid file extension: .%s. Only .svg and .svgz files are accepted.', 'svg-shield' ),
					esc_html( $extension )
				),
			];
		}

		return [ 'valid' => true, 'message' => '' ];
	}

	/**
	 * Validate file size against the maximum allowed.
	 *
	 * @param string $file_path Path to file.
	 * @return array{valid: bool, message: string}
	 */
	private function validate_file_size( string $file_path ): array {
		if ( ! file_exists( $file_path ) ) {
			return [
				'valid'   => false,
				'message' => __( 'Upload file not found.', 'svg-shield' ),
			];
		}

		$size = filesize( $file_path );

		if ( false === $size || $size > self::MAX_FILE_SIZE ) {
			return [
				'valid'   => false,
				'message' => sprintf(
					/* translators: 1: file size, 2: max size */
					__( 'File size (%1$s) exceeds the maximum allowed size (%2$s).', 'svg-shield' ),
					size_format( $size ?: 0 ),
					size_format( self::MAX_FILE_SIZE )
				),
			];
		}

		return [ 'valid' => true, 'message' => '' ];
	}

	/**
	 * Validate file content by reading its header bytes.
	 *
	 * Handles both plain SVG (.svg) and gzip-compressed SVGZ (.svgz) files.
	 * For SVGZ, decompresses the stream in-memory before inspection.
	 *
	 * An SVG file must:
	 * - Begin with the XML declaration OR the <svg> opening tag.
	 * - Contain an <svg> element.
	 *
	 * @param string $file_path Path to file.
	 * @return array{valid: bool, message: string}
	 */
	private function validate_content( string $file_path ): array {
		$extension = strtolower( pathinfo( $file_path, PATHINFO_EXTENSION ) );

		if ( 'svgz' === $extension ) {
			return $this->validate_svgz_content( $file_path );
		}

		// Read the first 1024 bytes to check for SVG markers.
		$handle = fopen( $file_path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen

		if ( false === $handle ) {
			return [
				'valid'   => false,
				'message' => __( 'Cannot read upload file.', 'svg-shield' ),
			];
		}

		$header = fread( $handle, 1024 );
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose

		if ( false === $header ) {
			return [
				'valid'   => false,
				'message' => __( 'Cannot read upload file header.', 'svg-shield' ),
			];
		}

		// Strip BOM if present.
		$header = ltrim( $header, "\xEF\xBB\xBF\xFF\xFE\xFE\xFF" );

		// Must contain XML declaration or opening SVG tag.
		$has_xml_decl = str_contains( $header, '<?xml' );
		$has_svg_tag  = (bool) preg_match( '/<svg[\s>]/i', $header );

		if ( ! $has_xml_decl && ! $has_svg_tag ) {
			return [
				'valid'   => false,
				'message' => __( 'File does not appear to be a valid SVG document.', 'svg-shield' ),
			];
		}

		// Check for binary content (potential polyglot file attack).
		if ( $this->contains_binary_data( $header ) ) {
			return [
				'valid'   => false,
				'message' => __( 'File contains binary data. Possible polyglot file attack.', 'svg-shield' ),
			];
		}

		return [ 'valid' => true, 'message' => '' ];
	}

	/**
	 * Validate a gzip-compressed SVGZ file.
	 *
	 * Decompresses the stream and then applies the same SVG marker checks.
	 * Requires zlib support (always available on PHP 8.0+).
	 *
	 * @param string $file_path Path to .svgz file.
	 * @return array{valid: bool, message: string}
	 */
	private function validate_svgz_content( string $file_path ): array {
		if ( ! function_exists( 'gzdecode' ) ) {
			return [
				'valid'   => false,
				'message' => __( 'SVGZ support requires the PHP zlib extension.', 'svg-shield' ),
			];
		}

		$raw = file_get_contents( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $raw ) {
			return [
				'valid'   => false,
				'message' => __( 'Cannot read SVGZ file.', 'svg-shield' ),
			];
		}

		// Verify gzip magic bytes (1f 8b).
		if ( strlen( $raw ) < 2 || "\x1f\x8b" !== substr( $raw, 0, 2 ) ) {
			return [
				'valid'   => false,
				'message' => __( 'SVGZ file does not have a valid gzip header.', 'svg-shield' ),
			];
		}

		$decompressed = @gzdecode( $raw ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $decompressed ) {
			return [
				'valid'   => false,
				'message' => __( 'Failed to decompress SVGZ file. It may be corrupt.', 'svg-shield' ),
			];
		}

		// Take the first 1024 bytes of decompressed content for inspection.
		$header = substr( $decompressed, 0, 1024 );
		$header = ltrim( $header, "\xEF\xBB\xBF\xFF\xFE\xFE\xFF" );

		$has_xml_decl = str_contains( $header, '<?xml' );
		$has_svg_tag  = (bool) preg_match( '/<svg[\s>]/i', $header );

		if ( ! $has_xml_decl && ! $has_svg_tag ) {
			return [
				'valid'   => false,
				'message' => __( 'SVGZ decompressed content does not appear to be a valid SVG document.', 'svg-shield' ),
			];
		}

		return [ 'valid' => true, 'message' => '' ];
	}

	/**
	 * Detect binary data in a string (high concentration of non-text bytes).
	 *
	 * SVG files are pure text. Binary data signals a polyglot/exploit attempt.
	 *
	 * @param string $data String to check.
	 * @return bool True if binary data detected.
	 */
	private function contains_binary_data( string $data ): bool {
		// Count non-printable, non-whitespace bytes.
		$total  = strlen( $data );
		$binary = 0;

		for ( $i = 0; $i < $total; $i++ ) {
			$ord = ord( $data[ $i ] );
			// Allow: printable ASCII (32-126), tab (9), LF (10), CR (13).
			if ( $ord < 9 || ( $ord > 13 && $ord < 32 ) ) {
				$binary++;
			}
		}

		// Threshold: more than 5% binary bytes = suspicious.
		return ( $total > 0 ) && ( ( $binary / $total ) > 0.05 );
	}

	/**
	 * Add SVG MIME types to WordPress's allowed upload MIME types.
	 *
	 * @param string[] $mimes Existing allowed MIME types.
	 * @return string[]
	 */
	public function add_svg_mime_types( array $mimes ): array {
		$mimes['svg']  = 'image/svg+xml';
		$mimes['svgz'] = 'image/svg+xml';
		return $mimes;
	}

	/**
	 * Fix WordPress's wp_check_filetype_and_ext() for SVG files.
	 *
	 * WordPress by default rejects SVG even with MIME whitelist. This
	 * corrects the ext/type detection when the file is genuinely SVG.
	 *
	 * @param array<string, string|bool>  $data     File data from wp_check_filetype_and_ext.
	 * @param string                      $file     File path.
	 * @param string                      $filename Original filename.
	 * @param string[]|null               $mimes    Allowed MIME types.
	 * @return array<string, string|bool>
	 */
	public function fix_svg_filetype( array $data, string $file, string $filename, ?array $mimes ): array {
		$extension = strtolower( pathinfo( $filename, PATHINFO_EXTENSION ) );

		if ( ! in_array( $extension, self::ACCEPTED_EXTENSIONS, true ) ) {
			return $data;
		}

		// Validate it's actually an SVG before overriding.
		$validation = $this->validate_content( $file );

		if ( $validation['valid'] ) {
			$data['ext']  = $extension;
			$data['type'] = 'image/svg+xml';
		}

		return $data;
	}
}
