<?php
/**
 * SvgOptimizer - reduces SVG file size while preserving visual output.
 *
 * @package SVGShield\Optimization
 */

declare(strict_types=1);

namespace SVGShield\Optimization;

/**
 * Pure PHP SVG optimization engine.
 *
 * Optimizations performed (all are safe - no visual changes):
 * 1. Remove XML comments.
 * 2. Remove metadata elements (<metadata>, editor-specific namespaces).
 * 3. Remove empty groups and defs.
 * 4. Normalize whitespace in attributes.
 * 5. Remove unused namespace declarations.
 * 6. Minify whitespace between elements (remove indentation).
 *
 * This optimizer intentionally does NOT perform:
 * - Path merging (risk of visual changes)
 * - Rounding coordinates (risk of quality loss)
 * - Removing specific elements by ID (risk of breaking references)
 */
class SvgOptimizer {

	/**
	 * Optimize an SVG file in place.
	 *
	 * @param string $file_path Absolute path to SVG file.
	 * @return array{success: bool, original_size: int, optimized_size: int, savings_percent: float, message: string}
	 */
	public function optimize_file( string $file_path ): array {
		if ( ! file_exists( $file_path ) || ! is_readable( $file_path ) ) {
			return [
				'success'         => false,
				'original_size'   => 0,
				'optimized_size'  => 0,
				'savings_percent' => 0.0,
				'message'         => __( 'File not found or not readable.', 'svg-shield' ),
			];
		}

		$original_content = file_get_contents( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents

		if ( false === $original_content ) {
			return [
				'success'         => false,
				'original_size'   => 0,
				'optimized_size'  => 0,
				'savings_percent' => 0.0,
				'message'         => __( 'Could not read file.', 'svg-shield' ),
			];
		}

		$original_size    = strlen( $original_content );
		$optimized        = $this->optimize_content( $original_content );
		$optimized_size   = strlen( $optimized );

		if ( $optimized_size >= $original_size ) {
			// No savings - don't write.
			return [
				'success'         => true,
				'original_size'   => $original_size,
				'optimized_size'  => $original_size,
				'savings_percent' => 0.0,
				'message'         => __( 'File is already optimized.', 'svg-shield' ),
			];
		}

		$bytes_written = file_put_contents( $file_path, $optimized ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents

		if ( false === $bytes_written ) {
			return [
				'success'         => false,
				'original_size'   => $original_size,
				'optimized_size'  => 0,
				'savings_percent' => 0.0,
				'message'         => __( 'Failed to write optimized file.', 'svg-shield' ),
			];
		}

		$savings_pct = $original_size > 0
			? round( ( 1 - ( $optimized_size / $original_size ) ) * 100, 2 )
			: 0.0;

		return [
			'success'         => true,
			'original_size'   => $original_size,
			'optimized_size'  => $optimized_size,
			'savings_percent' => $savings_pct,
			'message'         => sprintf(
				/* translators: 1: original size, 2: optimized size, 3: percent saved */
				__( 'Optimized: %1$s → %2$s (saved %3$s%%)', 'svg-shield' ),
				size_format( $original_size ),
				size_format( $optimized_size ),
				$savings_pct
			),
		];
	}

	/**
	 * Optimize SVG content string without file I/O.
	 *
	 * @param string $content Raw SVG content.
	 * @return string Optimized content.
	 */
	public function optimize_content( string $content ): string {
		// 1. Remove XML comments.
		$content = preg_replace( '/<!--.*?-->/s', '', $content ) ?? $content;

		// 2. Remove editor metadata (Inkscape, Illustrator, Sodipodi namespaced elements).
		$content = $this->remove_editor_metadata( $content );

		// 3. Remove empty <metadata> elements.
		$content = preg_replace( '/<metadata[^>]*>\s*<\/metadata>/s', '', $content ) ?? $content;

		// 4. Remove empty <defs> elements.
		$content = preg_replace( '/<defs[^>]*>\s*<\/defs>/s', '', $content ) ?? $content;

		// 5. Remove empty <g> groups (no children, no meaningful attributes).
		// Only run twice to handle nested empty groups.
		for ( $i = 0; $i < 2; $i++ ) {
			$content = preg_replace( '/<g[^>]*>\s*<\/g>/s', '', $content ) ?? $content;
		}

		// 6. Collapse multiple whitespace sequences in content areas.
		// Keep whitespace in text elements by only collapsing between tags.
		$content = preg_replace( '/>\s{2,}</', '> <', $content ) ?? $content;

		// 7. Remove whitespace-only lines.
		$content = preg_replace( '/^\s+$/m', '', $content ) ?? $content;

		// 8. Collapse multiple newlines.
		$content = preg_replace( '/\n{3,}/', "\n\n", $content ) ?? $content;

		// 9. Trim leading/trailing whitespace.
		return trim( $content );
	}

	/**
	 * Remove editor-specific metadata elements and namespace attributes.
	 *
	 * Handles common editor namespaces:
	 * - Inkscape (sodipodi:, inkscape:)
	 * - Adobe Illustrator (i:, ai:)
	 * - Sketch (sketch:)
	 * - Figma (figma-)
	 *
	 * @param string $content SVG content.
	 * @return string
	 */
	private function remove_editor_metadata( string $content ): string {
		// Remove sodipodi:namedview and inkscape:* elements.
		$content = preg_replace( '/<sodipodi:[^>]*>.*?<\/sodipodi:[^>]*>/s', '', $content ) ?? $content;
		$content = preg_replace( '/<sodipodi:[^\/]*\/>/s', '', $content ) ?? $content;
		$content = preg_replace( '/<inkscape:[^>]*>.*?<\/inkscape:[^>]*>/s', '', $content ) ?? $content;
		$content = preg_replace( '/<inkscape:[^\/]*\/>/s', '', $content ) ?? $content;

		// Remove namespace declarations for removed prefixes from the <svg> element.
		$editor_namespaces = [
			'xmlns:sodipodi',
			'xmlns:inkscape',
			'xmlns:sketch',
			'xmlns:ai',
			'xmlns:i',
			'xmlns:figma',
			'sodipodi:docname',
			'inkscape:version',
			'inkscape:export-filename',
			'inkscape:export-xdpi',
			'inkscape:export-ydpi',
		];

		foreach ( $editor_namespaces as $ns ) {
			// Remove attribute="..." patterns.
			$content = preg_replace(
				'/' . preg_quote( $ns, '/' ) . '\s*=\s*["\'][^"\']*["\']\s*/i',
				'',
				$content
			) ?? $content;
		}

		return $content;
	}
}
