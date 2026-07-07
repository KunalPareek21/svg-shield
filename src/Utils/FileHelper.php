<?php
/**
 * FileHelper - filesystem utility functions.
 *
 * @package SVGShield\Utils
 */

declare(strict_types=1);

namespace SVGShield\Utils;

/**
 * Provides safe filesystem operations used across the plugin.
 */
class FileHelper {

	/**
	 * Read file contents safely with error handling.
	 *
	 * @param string $path Absolute file path.
	 * @return string|false File content or false on failure.
	 */
	public function read( string $path ): string|false {
		if ( ! file_exists( $path ) || ! is_readable( $path ) ) {
			return false;
		}

		return file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
	}

	/**
	 * Write content to file safely.
	 *
	 * @param string $path    Absolute file path.
	 * @param string $content Content to write.
	 * @return bool Success state.
	 */
	public function write( string $path, string $content ): bool {
		$result = file_put_contents( $path, $content ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		return false !== $result;
	}

	/**
	 * Ensure a directory exists, creating it recursively if needed.
	 *
	 * @param string $dir Absolute directory path.
	 * @return bool
	 */
	public function ensure_dir( string $dir ): bool {
		if ( is_dir( $dir ) ) {
			return true;
		}

		return wp_mkdir_p( $dir );
	}

	/**
	 * Get human-readable file size string.
	 *
	 * @param int $bytes Byte count.
	 * @return string Formatted size (e.g. "1.5 KB").
	 */
	public function format_size( int $bytes ): string {
		return size_format( $bytes );
	}

	/**
	 * Determine whether a path is inside the WordPress uploads directory.
	 *
	 * Security guard: prevents path traversal attacks by verifying
	 * the resolved path starts with the expected uploads base.
	 *
	 * @param string $path Path to validate.
	 * @return bool
	 */
	public function is_in_uploads( string $path ): bool {
		$uploads_base = wp_upload_dir()['basedir'];
		$real_path    = realpath( $path );

		if ( false === $real_path ) {
			return false;
		}

		return str_starts_with( $real_path, $uploads_base );
	}
}
