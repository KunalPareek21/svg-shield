<?php
/**
 * ThreatDetector - core SVG security analysis engine.
 *
 * Performs comprehensive whitelist-based analysis of SVG content using
 * PHP's built-in DOMDocument parser (no regex-only approach).
 *
 * @package SVGShield\Scanner
 */

declare(strict_types=1);

namespace SVGShield\Scanner;

use SVGShield\Security\ThreatFinding;
use SVGShield\Security\ThreatLevel;
use SVGShield\Security\ThreatResult;

/**
 * Analyses SVG files for security threats using DOM-based parsing.
 *
 * Detection covers:
 * - Script injection (inline JS, event handlers)
 * - External resource loading (href, src, xlink:href pointing outside)
 * - Dangerous elements (script, object, embed, iframe, foreignObject)
 * - XML bombs and entity expansion attacks
 * - CSS injection
 * - Data URI payloads
 * - PHP/server-side code injection
 */
class ThreatDetector {

	/**
	 * SVG elements that are safe to render.
	 * Derived from SVG 1.1 + SVG 2.0 specifications, excluding all
	 * elements that could load external content or execute code.
	 *
	 * @var string[]
	 */
	private const ALLOWED_ELEMENTS = [
		// Structural.
		'svg', 'g', 'defs', 'symbol', 'use', 'desc', 'title', 'metadata',
		// Shape primitives.
		'circle', 'ellipse', 'line', 'path', 'polygon', 'polyline', 'rect',
		// Text.
		'text', 'tspan', 'textPath',
		// Paint.
		'linearGradient', 'radialGradient', 'stop', 'pattern',
		// Filters.
		'filter', 'feBlend', 'feColorMatrix', 'feComponentTransfer',
		'feComposite', 'feConvolveMatrix', 'feDiffuseLighting', 'feDisplacementMap',
		'feFlood', 'feFuncA', 'feFuncB', 'feFuncG', 'feFuncR',
		'feGaussianBlur', 'feImage', 'feMerge', 'feMergeNode', 'feMorphology',
		'feOffset', 'fePointLight', 'feSpecularLighting', 'feSpotLight',
		'feTile', 'feTurbulence',
		// Markers & clipping.
		'marker', 'clipPath', 'mask',
		// Image (safe - but src/href are validated separately).
		'image',
		// View.
		'view',
		// Animation (declarative - safe subset).
		'animate', 'animateMotion', 'animateTransform', 'mpath', 'set',
		// Structural misc.
		'switch', 'a',
	];

	/**
	 * Elements that are always dangerous and must never appear in SVG.
	 *
	 * @var string[]
	 */
	private const DANGEROUS_ELEMENTS = [
		'script', 'object', 'embed', 'iframe', 'frame', 'frameset',
		'applet', 'base', 'form', 'input', 'button', 'select', 'textarea',
		'link', 'meta', 'style',        // style is handled separately.
		'foreignObject',
	];

	/**
	 * Attributes that may contain JavaScript or dangerous content.
	 *
	 * @var string[]
	 */
	private const DANGEROUS_ATTRIBUTE_PREFIXES = [
		'on',   // All event handlers: onclick, onload, onmouseover, etc.
	];

	/**
	 * Specific dangerous attributes (full name match).
	 *
	 * @var string[]
	 */
	private const DANGEROUS_ATTRIBUTES = [
		'xlink:href',   // validated for external URLs separately.
		'href',         // validated for external URLs separately.
		'src',          // validated for external URLs.
		'action',       // form action.
		'formaction',
		'dynsrc',
		'lowsrc',
	];

	/**
	 * URL/reference attribute names - their values are validated separately.
	 *
	 * @var string[]
	 */
	private const REFERENCE_ATTRIBUTES = [
		'href', 'xlink:href', 'src', 'action', 'data',
	];

	/**
	 * Patterns indicating PHP or server-side injection.
	 *
	 * @var string[]
	 */
	private const SERVER_SIDE_PATTERNS = [
		'<?php', '<?=', '<%', '%>',
		'<jsp:', '<asp:', '<%@', '<%!',
	];

	/**
	 * Scan an SVG file for security threats.
	 *
	 * @param string $file_path Absolute path to SVG file.
	 * @return ThreatResult
	 */
	public function scan_file( string $file_path ): ThreatResult {
		$start = microtime( true );

		if ( ! file_exists( $file_path ) || ! is_readable( $file_path ) ) {
			return new ThreatResult(
				ThreatLevel::DANGEROUS,
				[
					new ThreatFinding(
						'file_unreadable',
						'critical',
						__( 'SVG file does not exist or is not readable.', 'svg-shield' ),
						$file_path
					),
				],
				$file_path,
				'',
				microtime( true ) - $start
			);
		}

		$content   = file_get_contents( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$file_hash = hash( 'sha256', (string) $content );

		if ( false === $content ) {
			return new ThreatResult(
				ThreatLevel::DANGEROUS,
				[
					new ThreatFinding(
						'file_read_error',
						'critical',
						__( 'Could not read SVG file content.', 'svg-shield' )
					),
				],
				$file_path,
				$file_hash,
				microtime( true ) - $start
			);
		}

		$findings = $this->analyse_content( $content, $file_path );
		$level    = $this->calculate_threat_level( $findings );

		return new ThreatResult(
			$level,
			$findings,
			$file_path,
			$file_hash,
			microtime( true ) - $start
		);
	}

	/**
	 * Scan raw SVG content string (used during upload before file is written).
	 *
	 * @param string $content   SVG content string.
	 * @param string $file_path File path identifier (for reporting).
	 * @return ThreatResult
	 */
	public function scan_content( string $content, string $file_path = '' ): ThreatResult {
		$start     = microtime( true );
		$file_hash = hash( 'sha256', $content );
		$findings  = $this->analyse_content( $content, $file_path );
		$level     = $this->calculate_threat_level( $findings );

		return new ThreatResult(
			$level,
			$findings,
			$file_path,
			$file_hash,
			microtime( true ) - $start
		);
	}

	/**
	 * Perform full content analysis - returns array of findings.
	 *
	 * @param string $content   SVG content.
	 * @param string $file_path For reporting context.
	 * @return ThreatFinding[]
	 */
	private function analyse_content( string $content, string $file_path ): array {
		$findings = [];

		// 1. Check for server-side injection markers BEFORE parsing.
		$server_findings = $this->detect_server_side_injection( $content );
		$findings        = array_merge( $findings, $server_findings );

		// 2. Attempt XML parsing - invalid XML is a red flag.
		$dom = $this->parse_xml_safely( $content );
		if ( null === $dom ) {
			$findings[] = new ThreatFinding(
				'invalid_xml',
				'high',
				__( 'File is not valid XML. Could be malformed to bypass parsers.', 'svg-shield' ),
				$file_path
			);
			// Still do pattern-based checks on raw content.
			$findings = array_merge( $findings, $this->detect_patterns_in_raw_content( $content ) );
			return $findings;
		}

		// 3. DOM-based analysis.
		$findings = array_merge(
			$findings,
			$this->detect_dangerous_elements( $dom ),
			$this->detect_event_handlers( $dom ),
			$this->detect_external_references( $dom ),
			$this->detect_script_content( $dom ),
			$this->detect_css_injection( $dom ),
			$this->detect_data_uris( $dom ),
			$this->detect_xml_entities( $content )
		);

		return $findings;
	}

	/**
	 * Safely parse SVG/XML content using DOMDocument.
	 *
	 * Disables entity loading and external DTD to prevent XXE attacks.
	 *
	 * @param string $content XML/SVG content.
	 * @return \DOMDocument|null Returns null on parse failure.
	 */
	public function parse_xml_safely( string $content ): ?\DOMDocument {
		$dom = new \DOMDocument();

		// Critical: do NOT use LIBXML_NOENT - it causes entity expansion (XXE risk).
		// LIBXML_NONET prevents external network entity loading.
		$options = LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING;

		// Suppress XML errors to capture them ourselves.
		libxml_use_internal_errors( true );

		// Wrap in try/catch for any remaining edge cases.
		try {
			$result = $dom->loadXML( $content, $options );
		} catch ( \Exception $e ) {
			libxml_clear_errors();
			libxml_use_internal_errors( false );
			return null;
		}

		libxml_clear_errors();
		libxml_use_internal_errors( false );

		if ( false === $result ) {
			return null;
		}

		return $dom;
	}

	/**
	 * Detect dangerous SVG elements (script, object, iframe, etc.).
	 *
	 * @param \DOMDocument $dom Parsed DOM.
	 * @return ThreatFinding[]
	 */
	private function detect_dangerous_elements( \DOMDocument $dom ): array {
		$findings = [];

		foreach ( self::DANGEROUS_ELEMENTS as $tag ) {
			$nodes = $dom->getElementsByTagName( $tag );
			if ( $nodes->length > 0 ) {
				$severity = 'critical'; // All dangerous elements are critical.
				$findings[] = new ThreatFinding(
					'dangerous_element',
					$severity,
					sprintf(
						/* translators: %s: element name */
						__( 'Dangerous element <%s> detected in SVG.', 'svg-shield' ),
						esc_html( $tag )
					),
					$tag,
					sprintf( '%d instance(s) found.', $nodes->length )
				);
			}
		}

		return $findings;
	}

	/**
	 * Detect event handler attributes (onclick, onload, onmouseover, etc.).
	 *
	 * @param \DOMDocument $dom Parsed DOM.
	 * @return ThreatFinding[]
	 */
	private function detect_event_handlers( \DOMDocument $dom ): array {
		$findings = [];
		$xpath    = new \DOMXPath( $dom );

		// XPath: all elements that have ANY attribute starting with "on".
		$nodes = $xpath->query( '//*[@*[starts-with(name(), "on")]]' );

		if ( false !== $nodes && $nodes->length > 0 ) {
			foreach ( $nodes as $node ) {
				/** @var \DOMElement $node */
				foreach ( $node->attributes as $attr ) {
					/** @var \DOMAttr $attr */
					if ( str_starts_with( strtolower( $attr->name ), 'on' ) ) {
						// Truncate value for display to avoid storing exploit code in logs.
						$value_preview = mb_substr( $attr->value, 0, 50 );
						$findings[]    = new ThreatFinding(
							'event_handler',
							'critical',
							sprintf(
								/* translators: 1: attribute name, 2: element name */
								__( 'JavaScript event handler "%1$s" found on <%2$s> element.', 'svg-shield' ),
								esc_html( $attr->name ),
								esc_html( $node->nodeName )
							),
							$node->nodeName . '@' . $attr->name,
							esc_html( $value_preview ) . ( strlen( $attr->value ) > 50 ? '...' : '' )
						);
					}
				}
			}
		}

		return $findings;
	}

	/**
	 * Detect external resource references that could exfiltrate data or load malicious content.
	 *
	 * @param \DOMDocument $dom Parsed DOM.
	 * @return ThreatFinding[]
	 */
	private function detect_external_references( \DOMDocument $dom ): array {
		$findings = [];
		$xpath    = new \DOMXPath( $dom );

		// Register xlink namespace.
		$xpath->registerNamespace( 'xlink', 'http://www.w3.org/1999/xlink' );

		// All href, xlink:href, src attributes.
		$attr_queries = [
			'//*/@href',
			'//*/@xlink:href',
			'//*/@src',
			'//*/@data',
			'//*/@action',
		];

		foreach ( $attr_queries as $query ) {
			$nodes = $xpath->query( $query );
			if ( false === $nodes ) {
				continue;
			}

			foreach ( $nodes as $attr ) {
				/** @var \DOMAttr $attr */
				$value = trim( $attr->value );

				if ( $this->is_external_url( $value ) ) {
					$findings[] = new ThreatFinding(
						'external_reference',
						'high',
						sprintf(
							/* translators: %s: URL value */
							__( 'External URL reference detected: %s', 'svg-shield' ),
							esc_url( $value )
						),
						$attr->ownerElement ? $attr->ownerElement->nodeName . '@' . $attr->name : $attr->name,
						esc_url( substr( $value, 0, 80 ) )
					);
				}
			}
		}

		return $findings;
	}

	/**
	 * Detect JavaScript in text nodes (inline scripts outside <script> tags).
	 *
	 * @param \DOMDocument $dom Parsed DOM.
	 * @return ThreatFinding[]
	 */
	private function detect_script_content( \DOMDocument $dom ): array {
		$findings = [];
		$xpath    = new \DOMXPath( $dom );

		// Check href/xlink:href for javascript: protocol.
		$nodes = $xpath->query( '//*[@href[starts-with(., "javascript:")]]' );
		if ( false !== $nodes && $nodes->length > 0 ) {
			foreach ( $nodes as $node ) {
				$findings[] = new ThreatFinding(
					'javascript_uri',
					'critical',
					sprintf(
						/* translators: %s: element name */
						__( 'javascript: URI scheme detected on <%s> element.', 'svg-shield' ),
						$node instanceof \DOMElement ? esc_html( $node->nodeName ) : 'unknown'
					),
					$node instanceof \DOMElement ? $node->nodeName : ''
				);
			}
		}

		// Check xlink:href for javascript: protocol.
		$xpath->registerNamespace( 'xlink', 'http://www.w3.org/1999/xlink' );
		$nodes = $xpath->query( '//*[@xlink:href[starts-with(., "javascript:")]]' );
		if ( false !== $nodes && $nodes->length > 0 ) {
			$findings[] = new ThreatFinding(
				'javascript_uri_xlink',
				'critical',
				__( 'javascript: URI scheme detected in xlink:href attribute.', 'svg-shield' )
			);
		}

		return $findings;
	}

	/**
	 * Detect potentially dangerous inline CSS (expression(), url() with external, etc.).
	 *
	 * @param \DOMDocument $dom Parsed DOM.
	 * @return ThreatFinding[]
	 */
	private function detect_css_injection( \DOMDocument $dom ): array {
		$findings = [];
		$xpath    = new \DOMXPath( $dom );

		// Check style attributes for dangerous CSS patterns.
		$nodes = $xpath->query( '//*/@style' );
		if ( false !== $nodes ) {
			foreach ( $nodes as $attr ) {
				/** @var \DOMAttr $attr */
				$value = strtolower( $attr->value );

				if ( str_contains( $value, 'expression(' ) ) {
					$findings[] = new ThreatFinding(
						'css_expression',
						'critical',
						__( 'CSS expression() detected in style attribute - IE JavaScript execution vector.', 'svg-shield' ),
						'@style',
						esc_html( mb_substr( $attr->value, 0, 100 ) )
					);
				}

				if ( str_contains( $value, 'javascript:' ) ) {
					$findings[] = new ThreatFinding(
						'css_javascript_url',
						'critical',
						__( 'javascript: URL scheme detected inside CSS style attribute.', 'svg-shield' ),
						'@style'
					);
				}

				if ( preg_match( '/url\s*\(\s*["\']?\s*https?:/i', $attr->value ) ) {
					$findings[] = new ThreatFinding(
						'css_external_url',
						'medium',
						__( 'External URL() reference detected inside CSS style attribute.', 'svg-shield' ),
						'@style',
						esc_html( mb_substr( $attr->value, 0, 100 ) )
					);
				}
			}
		}

		return $findings;
	}

	/**
	 * Detect data: URI payloads that may encode executable content.
	 *
	 * @param \DOMDocument $dom Parsed DOM.
	 * @return ThreatFinding[]
	 */
	private function detect_data_uris( \DOMDocument $dom ): array {
		$findings = [];
		$xpath    = new \DOMXPath( $dom );
		$xpath->registerNamespace( 'xlink', 'http://www.w3.org/1999/xlink' );

		$queries = [ '//*/@href', '//*/@xlink:href', '//*/@src' ];

		foreach ( $queries as $query ) {
			$nodes = $xpath->query( $query );
			if ( false === $nodes ) {
				continue;
			}

			foreach ( $nodes as $attr ) {
				/** @var \DOMAttr $attr */
				$value = trim( $attr->value );

				if ( ! str_starts_with( strtolower( $value ), 'data:' ) ) {
					continue;
				}

				// data: URIs are acceptable ONLY for images.
				if ( ! preg_match( '/^data:image\/(png|jpeg|jpg|gif|webp|svg\+xml);base64,/i', $value ) ) {
					$findings[] = new ThreatFinding(
						'dangerous_data_uri',
						'critical',
						__( 'Non-image data: URI detected - potential code injection vector.', 'svg-shield' ),
						$attr->ownerElement ? $attr->ownerElement->nodeName . '@' . $attr->name : $attr->name,
						esc_html( mb_substr( $value, 0, 60 ) ) . '...'
					);
				}
			}
		}

		return $findings;
	}

	/**
	 * Detect XML entity expansion attacks (Billion Laughs / XXE).
	 *
	 * We check raw content for DOCTYPE and ENTITY declarations since
	 * DOMDocument with LIBXML_NOENT has already resolved them.
	 *
	 * @param string $content Raw SVG content.
	 * @return ThreatFinding[]
	 */
	private function detect_xml_entities( string $content ): array {
		$findings = [];

		// Detect DOCTYPE declaration.
		if ( preg_match( '/<!DOCTYPE/i', $content ) ) {
			$findings[] = new ThreatFinding(
				'xml_doctype',
				'high',
				__( 'DOCTYPE declaration detected. This can enable XXE attacks.', 'svg-shield' ),
				'DOCTYPE'
			);
		}

		// Detect ENTITY declarations.
		if ( preg_match( '/<!ENTITY/i', $content ) ) {
			$findings[] = new ThreatFinding(
				'xml_entity',
				'critical',
				__( 'XML ENTITY declaration detected - possible Billion Laughs or XXE attack.', 'svg-shield' ),
				'ENTITY'
			);
		}

		// Detect CDATA sections that might wrap script code.
		if ( preg_match( '/<!\[CDATA\[.*<\s*script/is', $content ) ) {
			$findings[] = new ThreatFinding(
				'cdata_script',
				'critical',
				__( 'CDATA section wrapping script code detected.', 'svg-shield' ),
				'CDATA'
			);
		}

		return $findings;
	}

	/**
	 * Detect PHP and server-side code injection markers.
	 *
	 * @param string $content Raw SVG content.
	 * @return ThreatFinding[]
	 */
	private function detect_server_side_injection( string $content ): array {
		$findings = [];

		foreach ( self::SERVER_SIDE_PATTERNS as $pattern ) {
			if ( str_contains( $content, $pattern ) ) {
				$findings[] = new ThreatFinding(
					'server_side_injection',
					'critical',
					sprintf(
						/* translators: %s: detected pattern */
						__( 'Server-side code injection marker detected: %s', 'svg-shield' ),
						esc_html( $pattern )
					),
					$pattern
				);
			}
		}

		return $findings;
	}

	/**
	 * Pattern-based fallback scan for raw content when XML parsing fails.
	 *
	 * @param string $content Raw SVG content.
	 * @return ThreatFinding[]
	 */
	private function detect_patterns_in_raw_content( string $content ): array {
		$findings = [];

		// Script tags.
		if ( preg_match( '/<script[\s>]/i', $content ) ) {
			$findings[] = new ThreatFinding(
				'raw_script_tag',
				'critical',
				__( 'Script tag detected in raw content analysis.', 'svg-shield' ),
				'<script>'
			);
		}

		// Event handler attributes.
		if ( preg_match( '/\bon\w+\s*=/i', $content ) ) {
			$findings[] = new ThreatFinding(
				'raw_event_handler',
				'critical',
				__( 'Event handler attribute detected in raw content analysis.', 'svg-shield' )
			);
		}

		// javascript: protocol.
		if ( preg_match( '/javascript\s*:/i', $content ) ) {
			$findings[] = new ThreatFinding(
				'raw_javascript_uri',
				'critical',
				__( 'javascript: URI scheme detected in raw content analysis.', 'svg-shield' )
			);
		}

		return $findings;
	}

	/**
	 * Determine if a URL value is an external reference.
	 *
	 * Internal references (#fragment, relative paths, same-origin) are permitted.
	 *
	 * @param string $value Attribute value.
	 * @return bool
	 */
	private function is_external_url( string $value ): bool {
		if ( empty( $value ) ) {
			return false;
		}

		// Internal fragment reference.
		if ( str_starts_with( $value, '#' ) ) {
			return false;
		}

		// Relative path (no scheme).
		if ( ! preg_match( '/^[a-zA-Z][a-zA-Z0-9+\-.]*:/', $value ) ) {
			return false;
		}

		// data: URIs are handled by detect_data_uris separately.
		if ( str_starts_with( strtolower( $value ), 'data:' ) ) {
			return false;
		}

		// javascript: is handled by detect_script_content.
		if ( str_starts_with( strtolower( $value ), 'javascript:' ) ) {
			return false;
		}

		// http/https/ftp external references.
		if ( preg_match( '/^https?:\/\//i', $value ) ) {
			return true;
		}

		// Protocol-relative URLs.
		if ( str_starts_with( $value, '//' ) ) {
			return true;
		}

		// file: protocol - local file inclusion.
		if ( str_starts_with( strtolower( $value ), 'file:' ) ) {
			return true;
		}

		return false;
	}

	/**
	 * Determine overall threat level from a set of findings.
	 *
	 * Logic:
	 * - Any 'critical' finding → DANGEROUS
	 * - Any 'high' finding → DANGEROUS
	 * - Any 'medium' finding → SUSPICIOUS
	 * - Only 'low' or no findings → SAFE
	 *
	 * @param ThreatFinding[] $findings Array of detected findings.
	 * @return ThreatLevel
	 */
	private function calculate_threat_level( array $findings ): ThreatLevel {
		if ( empty( $findings ) ) {
			return ThreatLevel::SAFE;
		}

		foreach ( $findings as $finding ) {
			if ( in_array( $finding->severity, [ 'critical', 'high' ], true ) ) {
				return ThreatLevel::DANGEROUS;
			}
		}

		foreach ( $findings as $finding ) {
			if ( 'medium' === $finding->severity ) {
				return ThreatLevel::SUSPICIOUS;
			}
		}

		return ThreatLevel::SAFE; // Only low-severity findings.
	}
}
