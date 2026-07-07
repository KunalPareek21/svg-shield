<?php
/**
 * SanitizerEngine - whitelist-based DOM sanitization for SVG files.
 *
 * This is the core security component. It uses PHP's DOMDocument
 * to parse and rebuild SVG files, keeping ONLY whitelisted elements
 * and attributes. NO regex-only approach is used.
 *
 * @package SVGShield\Sanitization
 */

declare(strict_types=1);

namespace SVGShield\Sanitization;

use SVGShield\Logging\Logger;
use SVGShield\Scanner\ThreatDetector;

/**
 * Sanitizes SVG content by rebuilding the DOM from a strict whitelist.
 *
 * Security design:
 * - Parse with DOMDocument (no regex).
 * - Walk every element and attribute in the DOM tree.
 * - Remove any element NOT on the whitelist.
 * - Remove any attribute NOT on the per-element whitelist.
 * - Strip all event handlers (on* attributes).
 * - Neutralise javascript: URIs.
 * - Remove external resource references.
 * - Remove DOCTYPE and ENTITY declarations.
 * - Remove all processing instructions.
 * - Output clean, canonical XML.
 */
class SanitizerEngine {

	/**
	 * Allowed SVG elements (strict whitelist).
	 *
	 * @var string[]
	 */
	private const ALLOWED_ELEMENTS = [
		'svg', 'g', 'defs', 'symbol', 'use', 'desc', 'title',
		'circle', 'ellipse', 'line', 'path', 'polygon', 'polyline', 'rect',
		'text', 'tspan', 'textPath',
		'linearGradient', 'radialGradient', 'stop', 'pattern',
		'filter', 'feBlend', 'feColorMatrix', 'feComponentTransfer',
		'feComposite', 'feConvolveMatrix', 'feDiffuseLighting', 'feDisplacementMap',
		'feFlood', 'feFuncA', 'feFuncB', 'feFuncG', 'feFuncR',
		'feGaussianBlur', 'feImage', 'feMerge', 'feMergeNode', 'feMorphology',
		'feOffset', 'fePointLight', 'feSpecularLighting', 'feSpotLight',
		'feTile', 'feTurbulence',
		'marker', 'clipPath', 'mask', 'image', 'view',
		'animate', 'animateMotion', 'animateTransform', 'mpath', 'set',
		'switch', 'a',
	];

	/**
	 * Global attributes allowed on all SVG elements.
	 *
	 * @var string[]
	 */
	private const GLOBAL_ATTRIBUTES = [
		'id', 'class', 'style', 'lang', 'xml:lang', 'xml:space',
		'tabindex', 'role', 'aria-label', 'aria-hidden', 'aria-labelledby',
		'aria-describedby',
	];

	/**
	 * Presentation attributes (visual styling) allowed on most elements.
	 *
	 * @var string[]
	 */
	private const PRESENTATION_ATTRIBUTES = [
		'fill', 'fill-opacity', 'fill-rule',
		'stroke', 'stroke-dasharray', 'stroke-dashoffset', 'stroke-linecap',
		'stroke-linejoin', 'stroke-miterlimit', 'stroke-opacity', 'stroke-width',
		'color', 'color-interpolation', 'color-interpolation-filters', 'color-rendering',
		'opacity', 'visibility', 'display', 'overflow', 'clip-path', 'clip-rule',
		'mask', 'filter', 'pointer-events',
		'font-family', 'font-size', 'font-size-adjust', 'font-stretch', 'font-style',
		'font-variant', 'font-weight',
		'text-anchor', 'text-decoration', 'letter-spacing', 'word-spacing',
		'dominant-baseline', 'alignment-baseline',
		'shape-rendering', 'image-rendering', 'color-rendering', 'text-rendering',
		'vector-effect',
		'paint-order',
		'stop-color', 'stop-opacity',
		'flood-color', 'flood-opacity',
		'lighting-color',
		'marker-start', 'marker-mid', 'marker-end',
		'transform', 'transform-origin',
	];

	/**
	 * Element-specific allowed attributes (extends global + presentation).
	 *
	 * @var array<string, string[]>
	 */
	private const ELEMENT_ATTRIBUTES = [
		'svg'             => [ 'xmlns', 'xmlns:xlink', 'xmlns:svg', 'version', 'baseProfile',
		                       'x', 'y', 'width', 'height', 'viewBox', 'preserveAspectRatio',
		                       'enable-background' ],
		'g'               => [ 'transform' ],
		'defs'            => [],
		'symbol'          => [ 'viewBox', 'preserveAspectRatio', 'x', 'y', 'width', 'height', 'refX', 'refY' ],
		'use'             => [ 'x', 'y', 'width', 'height', 'href', 'xlink:href' ],
		'circle'          => [ 'cx', 'cy', 'r' ],
		'ellipse'         => [ 'cx', 'cy', 'rx', 'ry' ],
		'line'            => [ 'x1', 'y1', 'x2', 'y2' ],
		'path'            => [ 'd', 'pathLength' ],
		'polygon'         => [ 'points', 'pathLength' ],
		'polyline'        => [ 'points', 'pathLength' ],
		'rect'            => [ 'x', 'y', 'width', 'height', 'rx', 'ry' ],
		'text'            => [ 'x', 'y', 'dx', 'dy', 'rotate', 'textLength', 'lengthAdjust' ],
		'tspan'           => [ 'x', 'y', 'dx', 'dy', 'rotate', 'textLength', 'lengthAdjust' ],
		'textPath'        => [ 'startOffset', 'method', 'spacing', 'href', 'xlink:href', 'textLength', 'lengthAdjust' ],
		'image'           => [ 'x', 'y', 'width', 'height', 'href', 'xlink:href',
		                       'preserveAspectRatio', 'decoding', 'crossorigin' ],
		'linearGradient'  => [ 'x1', 'y1', 'x2', 'y2', 'gradientUnits', 'gradientTransform',
		                       'spreadMethod', 'href', 'xlink:href' ],
		'radialGradient'  => [ 'cx', 'cy', 'r', 'fx', 'fy', 'fr', 'gradientUnits',
		                       'gradientTransform', 'spreadMethod', 'href', 'xlink:href' ],
		'stop'            => [ 'offset' ],
		'pattern'         => [ 'x', 'y', 'width', 'height', 'patternUnits', 'patternContentUnits',
		                       'patternTransform', 'viewBox', 'preserveAspectRatio', 'href', 'xlink:href' ],
		'filter'          => [ 'x', 'y', 'width', 'height', 'filterUnits', 'primitiveUnits',
		                       'color-interpolation-filters' ],
		'feImage'         => [ 'result', 'href', 'xlink:href', 'preserveAspectRatio',
		                       'x', 'y', 'width', 'height', 'in' ],
		'feBlend'         => [ 'in', 'in2', 'mode', 'result', 'x', 'y', 'width', 'height' ],
		'feColorMatrix'   => [ 'in', 'type', 'values', 'result', 'x', 'y', 'width', 'height' ],
		'feComponentTransfer' => [ 'in', 'result', 'x', 'y', 'width', 'height' ],
		'feComposite'     => [ 'in', 'in2', 'operator', 'k1', 'k2', 'k3', 'k4', 'result',
		                       'x', 'y', 'width', 'height' ],
		'feConvolveMatrix' => [ 'in', 'order', 'kernelMatrix', 'divisor', 'bias', 'targetX',
		                        'targetY', 'edgeMode', 'preserveAlpha', 'result',
		                        'x', 'y', 'width', 'height' ],
		'feDiffuseLighting' => [ 'in', 'surfaceScale', 'diffuseConstant', 'kernelUnitLength',
		                         'result', 'x', 'y', 'width', 'height' ],
		'feDisplacementMap' => [ 'in', 'in2', 'scale', 'xChannelSelector', 'yChannelSelector',
		                         'result', 'x', 'y', 'width', 'height' ],
		'feFlood'         => [ 'flood-color', 'flood-opacity', 'result', 'x', 'y', 'width', 'height' ],
		'feFuncA'         => [ 'type', 'tableValues', 'slope', 'intercept', 'amplitude', 'exponent', 'offset' ],
		'feFuncB'         => [ 'type', 'tableValues', 'slope', 'intercept', 'amplitude', 'exponent', 'offset' ],
		'feFuncG'         => [ 'type', 'tableValues', 'slope', 'intercept', 'amplitude', 'exponent', 'offset' ],
		'feFuncR'         => [ 'type', 'tableValues', 'slope', 'intercept', 'amplitude', 'exponent', 'offset' ],
		'feGaussianBlur'  => [ 'in', 'stdDeviation', 'edgeMode', 'result', 'x', 'y', 'width', 'height' ],
		'feMerge'         => [ 'result', 'x', 'y', 'width', 'height' ],
		'feMergeNode'     => [ 'in' ],
		'feMorphology'    => [ 'in', 'operator', 'radius', 'result', 'x', 'y', 'width', 'height' ],
		'feOffset'        => [ 'in', 'dx', 'dy', 'result', 'x', 'y', 'width', 'height' ],
		'fePointLight'    => [ 'x', 'y', 'z' ],
		'feSpecularLighting' => [ 'in', 'surfaceScale', 'specularConstant', 'specularExponent',
		                          'kernelUnitLength', 'result', 'x', 'y', 'width', 'height' ],
		'feSpotLight'     => [ 'x', 'y', 'z', 'pointsAtX', 'pointsAtY', 'pointsAtZ',
		                       'specularExponent', 'limitingConeAngle' ],
		'feTile'          => [ 'in', 'result', 'x', 'y', 'width', 'height' ],
		'feTurbulence'    => [ 'baseFrequency', 'numOctaves', 'seed', 'stitchTiles', 'type',
		                       'result', 'x', 'y', 'width', 'height' ],
		'marker'          => [ 'markerUnits', 'refX', 'refY', 'markerWidth', 'markerHeight',
		                       'orient', 'viewBox', 'preserveAspectRatio' ],
		'clipPath'        => [ 'clipPathUnits', 'transform' ],
		'mask'            => [ 'maskUnits', 'maskContentUnits', 'x', 'y', 'width', 'height' ],
		'view'            => [ 'viewBox', 'preserveAspectRatio', 'zoomAndPan', 'viewTarget' ],
		'animate'         => [ 'attributeName', 'attributeType', 'from', 'to', 'dur', 'begin',
		                       'end', 'restart', 'repeatCount', 'repeatDur', 'fill', 'calcMode',
		                       'values', 'keyTimes', 'keySplines', 'additive', 'accumulate',
		                       'href', 'xlink:href' ],
		'animateMotion'   => [ 'calcMode', 'values', 'keyTimes', 'keySplines', 'from', 'to',
		                       'by', 'path', 'rotate', 'origin', 'dur', 'begin', 'end',
		                       'restart', 'repeatCount', 'repeatDur', 'fill', 'additive',
		                       'accumulate', 'href', 'xlink:href' ],
		'animateTransform' => [ 'attributeName', 'attributeType', 'type', 'from', 'to', 'by',
		                        'dur', 'begin', 'end', 'restart', 'repeatCount', 'repeatDur',
		                        'fill', 'calcMode', 'values', 'keyTimes', 'keySplines',
		                        'additive', 'accumulate', 'href', 'xlink:href' ],
		'mpath'           => [ 'href', 'xlink:href' ],
		'set'             => [ 'attributeName', 'attributeType', 'to', 'dur', 'begin', 'end',
		                       'restart', 'repeatCount', 'repeatDur', 'fill', 'href', 'xlink:href' ],
		'switch'          => [ 'requiredFeatures', 'requiredExtensions', 'systemLanguage' ],
		'a'               => [ 'href', 'xlink:href', 'target', 'download', 'rel',
		                       'hreflang', 'type' ],
		'desc'            => [],
		'title'           => [],
		'metadata'        => [],
	];

	/**
	 * @param ThreatDetector $detector For XML parsing utility.
	 * @param Logger         $logger   Plugin logger.
	 */
	public function __construct(
		private readonly ThreatDetector $detector,
		private readonly Logger $logger
	) {}

	/**
	 * Sanitize an SVG file in place.
	 *
	 * Creates a backup-ready copy of original content internally (caller
	 * should use BackupManager before calling this for full rollback).
	 *
	 * @param string $file_path Absolute path to SVG file.
	 * @return array{success: bool, removed_elements: int, removed_attributes: int, message: string}
	 */
	public function sanitize_file( string $file_path ): array {
		if ( ! file_exists( $file_path ) || ! is_readable( $file_path ) ) {
			return [
				'success'            => false,
				'removed_elements'   => 0,
				'removed_attributes' => 0,
				'message'            => __( 'File not found or not readable.', 'svg-shield' ),
			];
		}

		$original_content = file_get_contents( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents

		if ( false === $original_content ) {
			return [
				'success'            => false,
				'removed_elements'   => 0,
				'removed_attributes' => 0,
				'message'            => __( 'Could not read file.', 'svg-shield' ),
			];
		}

		$result = $this->sanitize_content( $original_content );

		if ( ! $result['success'] ) {
			$this->logger->warning(
				'sanitize_failed',
				$file_path,
				$result['message'],
				[ 'file_path' => $file_path ]
			);
			return $result;
		}

		// Write sanitized content back to file.
		$bytes_written = file_put_contents( $file_path, $result['content'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents

		if ( false === $bytes_written ) {
			return [
				'success'            => false,
				'removed_elements'   => 0,
				'removed_attributes' => 0,
				'message'            => __( 'Could not write sanitized content to file.', 'svg-shield' ),
			];
		}

		$this->logger->info(
			'sanitize_success',
			$file_path,
			sprintf(
				'Sanitized %s: removed %d elements, %d attributes.',
				basename( $file_path ),
				$result['removed_elements'],
				$result['removed_attributes']
			),
			[
				'file_path'           => $file_path,
				'removed_elements'    => $result['removed_elements'],
				'removed_attributes'  => $result['removed_attributes'],
			]
		);

		return [
			'success'            => true,
			'removed_elements'   => $result['removed_elements'],
			'removed_attributes' => $result['removed_attributes'],
			'message'            => __( 'SVG sanitized successfully.', 'svg-shield' ),
		];
	}

	/**
	 * Sanitize SVG content string and return sanitized output.
	 *
	 * @param string $content Raw SVG content.
	 * @return array{success: bool, content: string, removed_elements: int, removed_attributes: int, removed_items: string[], message: string}
	 */
	public function sanitize_content( string $content ): array {
		$removed_elements   = 0;
		$removed_attributes = 0;
		$removed_items      = [];

		// Step 1: Strip PHP/server-side injection before parsing.
		$content = $this->strip_server_side_code( $content );

		// Step 2: Remove DOCTYPE and ENTITY declarations from raw content.
		$content = $this->strip_doctype( $content );

		// Step 3: Parse with DOMDocument.
		$dom = $this->detector->parse_xml_safely( $content );

		if ( null === $dom ) {
			return [
				'success'            => false,
				'content'            => '',
				'removed_elements'   => 0,
				'removed_attributes' => 0,
				'removed_items'      => [],
				'message'            => __( 'Failed to parse SVG XML. File may be corrupted.', 'svg-shield' ),
			];
		}

		// Step 4: Remove all processing instructions (<?xml-stylesheet?>, etc.).
		$this->remove_processing_instructions( $dom );

		// Step 5: Walk the DOM tree and sanitize recursively.
		$this->sanitize_node(
			$dom->documentElement,
			$removed_elements,
			$removed_attributes,
			$removed_items
		);

		// Step 6: Serialize back to XML string.
		$sanitized = $dom->saveXML( $dom->documentElement );

		if ( false === $sanitized ) {
			return [
				'success'            => false,
				'content'            => '',
				'removed_elements'   => 0,
				'removed_attributes' => 0,
				'removed_items'      => [],
				'message'            => __( 'Failed to serialize sanitized DOM.', 'svg-shield' ),
			];
		}

		// Step 7: Add XML declaration.
		$sanitized = chr(60) . chr(63) . 'xml version="1.0" encoding="UTF-8"' . chr(63) . chr(62) . "\n" . $sanitized;

		return [
			'success'            => true,
			'content'            => $sanitized,
			'removed_elements'   => $removed_elements,
			'removed_attributes' => $removed_attributes,
			'removed_items'      => $removed_items,
			'message'            => __( 'Sanitized successfully.', 'svg-shield' ),
		];
	}

	/**
	 * Recursively sanitize a DOM node and its children.
	 *
	 * Uses depth-first traversal. Unsafe elements are removed entirely;
	 * only their safe children (if any) are preserved.
	 *
	 * @param \DOMNode $node                Root node to sanitize.
	 * @param int      &$removed_elements   Running counter.
	 * @param int      &$removed_attributes Running counter.
	 * @param string[] &$removed_items      Log of removed item names.
	 * @return void
	 */
	private function sanitize_node(
		\DOMNode $node,
		int &$removed_elements,
		int &$removed_attributes,
		array &$removed_items
	): void {
		/** @var \DOMNode[] $children_to_remove */
		$children_to_remove = [];

		/** @var \DOMNode $child */
		foreach ( $node->childNodes as $child ) {
			if ( $child->nodeType === XML_ELEMENT_NODE ) {
				/** @var \DOMElement $child */
				$tag = $this->get_local_name( $child->nodeName );

				if ( ! in_array( $tag, self::ALLOWED_ELEMENTS, true ) ) {
					// Element is not whitelisted - schedule removal.
					$children_to_remove[] = $child;
					$removed_elements++;
					$removed_items[] = '<' . $tag . '>';
				} else {
					// Element is whitelisted - sanitize its attributes then recurse.
					$this->sanitize_element_attributes( $child, $tag, $removed_attributes, $removed_items );
					$this->sanitize_node( $child, $removed_elements, $removed_attributes, $removed_items );
				}
			} elseif ( $child->nodeType === XML_COMMENT_NODE ) {
				// Remove HTML/XML comments (can contain IE conditional code, etc.).
				$children_to_remove[] = $child;
			} elseif ( $child->nodeType === XML_PI_NODE ) {
				// Remove processing instructions in child nodes.
				$children_to_remove[] = $child;
			}
		}

		// Remove unsafe nodes after iteration (modifying during iteration causes issues).
		foreach ( $children_to_remove as $remove ) {
			$node->removeChild( $remove );
		}
	}

	/**
	 * Sanitize attributes of an allowed element.
	 *
	 * @param \DOMElement $element             Element to sanitize.
	 * @param string      $tag                 Local tag name.
	 * @param int         &$removed_attributes Counter.
	 * @param string[]    &$removed_items      Log.
	 * @return void
	 */
	private function sanitize_element_attributes(
		\DOMElement $element,
		string $tag,
		int &$removed_attributes,
		array &$removed_items
	): void {
		$allowed = $this->get_allowed_attributes( $tag );

		/** @var \DOMAttr[] $attrs_to_remove */
		$attrs_to_remove = [];

		/** @var \DOMAttr $attr */
		foreach ( $element->attributes as $attr ) {
			$attr_name  = strtolower( $attr->name );
			$attr_local = $this->get_local_name( $attr_name );

			// Block ALL event handlers (on* attributes).
			if ( str_starts_with( $attr_local, 'on' ) ) {
				$attrs_to_remove[] = $attr;
				$removed_attributes++;
				$removed_items[] = '@' . $attr->name;
				continue;
			}

			// Check against whitelist (case-insensitive).
			$in_whitelist = in_array( $attr->name, $allowed, true )
				|| in_array( $attr_local, $allowed, true )
				|| in_array( $attr_name, $allowed, true );

			if ( ! $in_whitelist ) {
				$attrs_to_remove[] = $attr;
				$removed_attributes++;
				$removed_items[] = '@' . $attr->name;
				continue;
			}

			// Sanitize the attribute value.
			$sanitized_value = $this->sanitize_attribute_value( $attr->name, $attr->value, $tag );
			if ( null === $sanitized_value ) {
				// Value is dangerous even for whitelisted attributes.
				$attrs_to_remove[] = $attr;
				$removed_attributes++;
				$removed_items[] = '@' . $attr->name . '=' . mb_substr( $attr->value, 0, 30 );
			} else {
				$attr->value = $sanitized_value;
			}
		}

		foreach ( $attrs_to_remove as $remove ) {
			$element->removeAttributeNode( $remove );
		}
	}

	/**
	 * Sanitize an attribute value. Returns null if the value is dangerous.
	 *
	 * @param string $attr_name  Attribute name.
	 * @param string $attr_value Raw attribute value.
	 * @param string $tag        Parent element tag.
	 * @return string|null Sanitized value or null to remove the attribute.
	 */
	private function sanitize_attribute_value( string $attr_name, string $attr_value, string $tag ): ?string {
		$value   = trim( $attr_value );
		$lower   = strtolower( $value );
		$attr_lc = strtolower( $attr_name );

		// Neutralise javascript: URI in href/src/action.
		if ( in_array( $attr_lc, [ 'href', 'xlink:href', 'src', 'action' ], true ) ) {
			if ( str_starts_with( $lower, 'javascript:' ) ) {
				return null;
			}

			// Remove external HTTP/HTTPS references unless it is an <image> src (SVG sprites, icons).
			if ( 'image' !== $tag && preg_match( '/^https?:\/\//i', $value ) ) {
				return null;
			}

			// Remove protocol-relative external references.
			if ( str_starts_with( $value, '//' ) ) {
				return null;
			}

			// Block dangerous data URIs (non-image).
			if ( str_starts_with( $lower, 'data:' ) ) {
				if ( ! preg_match( '/^data:image\/(png|jpeg|jpg|gif|webp|svg\+xml);base64,/i', $value ) ) {
					return null;
				}
			}
		}

		// Sanitize style attribute.
		if ( 'style' === $attr_lc ) {
			return $this->sanitize_css_value( $value );
		}

		return $value;
	}

	/**
	 * Strip dangerous patterns from inline CSS values.
	 *
	 * @param string $css CSS property string.
	 * @return string
	 */
	private function sanitize_css_value( string $css ): string {
		// Remove CSS expression() (IE JavaScript execution).
		$css = preg_replace( '/expression\s*\([^)]*\)/i', '', $css ) ?? $css;

		// Remove javascript: from url() references.
		$css = preg_replace( '/url\s*\(\s*["\']?\s*javascript:/i', 'url(#removed:', $css ) ?? $css;

		// Remove external http/https URLs from CSS (tracking pixels, etc.).
		$css = preg_replace( '/url\s*\(\s*["\']?\s*https?:\/\//i', 'url(#removed:', $css ) ?? $css;

		// Remove protocol-relative.
		$css = preg_replace( '/url\s*\(\s*["\']?\s*\/\//i', 'url(#removed:', $css ) ?? $css;

		return $css;
	}

	/**
	 * Get the list of allowed attributes for a given element.
	 *
	 * Combines: global + presentation + element-specific attributes.
	 *
	 * @param string $tag Element tag name.
	 * @return string[]
	 */
	private function get_allowed_attributes( string $tag ): array {
		return array_merge(
			self::GLOBAL_ATTRIBUTES,
			self::PRESENTATION_ATTRIBUTES,
			self::ELEMENT_ATTRIBUTES[ $tag ] ?? []
		);
	}

	/**
	 * Remove all processing instructions from the document.
	 *
	 * @param \DOMDocument $dom DOM document.
	 * @return void
	 */
	private function remove_processing_instructions( \DOMDocument $dom ): void {
		$to_remove = [];

		foreach ( $dom->childNodes as $node ) {
			if ( $node->nodeType === XML_PI_NODE ) {
				$to_remove[] = $node;
			}
		}

		foreach ( $to_remove as $node ) {
			$dom->removeChild( $node );
		}
	}

	/**
	 * Strip DOCTYPE and ENTITY declarations from raw content string.
	 *
	 * Must be done on raw string before DOMDocument parsing to prevent
	 * entity expansion attacks.
	 *
	 * @param string $content Raw SVG content.
	 * @return string
	 */
	private function strip_doctype( string $content ): string {
		// Remove DOCTYPE declarations including those with internal subsets [...]
		// The greedy [^>]* pattern misses nested brackets, so match balanced [...] explicitly.
		$content = preg_replace( '/<!DOCTYPE\b[^[>]*(?:\[[^\]]*\])?[^>]*>/is', '', $content ) ?? $content;

		// Remove standalone ENTITY declarations (belt-and-suspenders; also covered by DOCTYPE strip above).
		$content = preg_replace( '/<!ENTITY\b[^>]*>/is', '', $content ) ?? $content;

		// Remove CDATA sections entirely - do NOT unwrap their content.
		// Unwrapping would expose raw script content to the DOM parser.
		$content = preg_replace( '/<!\[CDATA\[.*?\]\]>/is', '', $content ) ?? $content;

		return $content;
	}

	/**
	 * Strip PHP and server-side code markers from content.
	 *
	 * @param string $content Raw SVG content.
	 * @return string
	 */
	private function strip_server_side_code( string $content ): string {
		// Remove PHP tags and their content.
		$content = preg_replace( '/\x3C\x3Fphp.*?\x3F>/is', '', $content ) ?? $content;
		$content = preg_replace( '/\x3C\x3F=.*?\x3F>/is', '', $content ) ?? $content;

		// Remove short open tags that might execute.
		$content = preg_replace( '/\x3C\x3F(?!xml).*?\x3F>/is', '', $content ) ?? $content;

		return $content;
	}

	/**
	 * Get the local name of an element (strips namespace prefix).
	 *
	 * e.g. 'svg:rect' → 'rect', 'xlink:href' → 'href'
	 *
	 * @param string $name Qualified name.
	 * @return string Local name.
	 */
	private function get_local_name( string $name ): string {
		$parts = explode( ':', $name, 2 );
		return count( $parts ) > 1 ? $parts[1] : $parts[0];
	}
}
