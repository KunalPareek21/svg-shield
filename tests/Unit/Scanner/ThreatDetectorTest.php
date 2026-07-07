<?php
/**
 * ThreatDetector Unit Tests.
 *
 * @package SVGShield\Tests\Unit\Scanner
 */

declare(strict_types=1);

namespace SVGShield\Tests\Unit\Scanner;

use SVGShield\Scanner\ThreatDetector;
use SVGShield\Security\ThreatLevel;
use PHPUnit\Framework\TestCase;

/**
 * Tests for the core ThreatDetector security engine.
 *
 * These tests verify that the detector correctly identifies:
 * - Clean SVG files (SAFE)
 * - SVGs with event handlers (DANGEROUS)
 * - SVGs with script elements (DANGEROUS)
 * - SVGs with external references (DANGEROUS)
 * - SVGs with PHP injection (DANGEROUS)
 * - SVGs with XML entity attacks (DANGEROUS)
 * - SVGs with javascript: URIs (DANGEROUS)
 */
class ThreatDetectorTest extends TestCase {

	private ThreatDetector $detector;

	protected function setUp(): void {
		$this->detector = new ThreatDetector();
	}

	// =====================================================
	// SAFE SVG Tests
	// =====================================================

	public function test_clean_svg_is_safe(): void {
		$svg = '<?xml version="1.0" encoding="UTF-8"?>' .
			'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">' .
			'<circle cx="50" cy="50" r="40" fill="blue"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::SAFE, $result->level );
		$this->assertEmpty( $result->findings );
	}

	public function test_svg_with_text_is_safe(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 50">' .
			'<text x="10" y="30" font-family="Arial" font-size="16">Hello World</text>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::SAFE, $result->level );
	}

	public function test_svg_with_gradient_is_safe(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<defs>' .
			'<linearGradient id="grad" x1="0%" y1="0%" x2="100%" y2="0%">' .
			'<stop offset="0%" style="stop-color:blue;stop-opacity:1"/>' .
			'<stop offset="100%" style="stop-color:red;stop-opacity:1"/>' .
			'</linearGradient>' .
			'</defs>' .
			'<rect width="200" height="100" fill="url(#grad)"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::SAFE, $result->level );
	}

	// =====================================================
	// Event Handler Tests
	// =====================================================

	public function test_onclick_attribute_is_dangerous(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<rect width="100" height="100" onclick="alert(1)"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::DANGEROUS, $result->level );
		$this->assertNotEmpty( $result->findings );

		$types = array_column( array_map( fn( $f ) => $f->to_array(), $result->findings ), 'type' );
		$this->assertContains( 'event_handler', $types );
	}

	public function test_onload_attribute_is_dangerous(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg" onload="malicious()">' .
			'<rect width="100" height="100"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::DANGEROUS, $result->level );
	}

	public function test_onmouseover_is_dangerous(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<circle cx="50" cy="50" r="40" onmouseover="document.location=\'http://evil.com\'"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::DANGEROUS, $result->level );
	}

	// =====================================================
	// Script Element Tests
	// =====================================================

	public function test_script_element_is_dangerous(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<script>alert("XSS")</script>' .
			'<rect width="100" height="100"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::DANGEROUS, $result->level );

		$types = array_column( array_map( fn( $f ) => $f->to_array(), $result->findings ), 'type' );
		$this->assertContains( 'dangerous_element', $types );
	}

	// =====================================================
	// External Reference Tests
	// =====================================================

	public function test_external_href_is_dangerous(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">' .
			'<image xlink:href="http://evil.com/tracker.svg" width="1" height="1"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::DANGEROUS, $result->level );

		$types = array_column( array_map( fn( $f ) => $f->to_array(), $result->findings ), 'type' );
		$this->assertContains( 'external_reference', $types );
	}

	// =====================================================
	// JavaScript URI Tests
	// =====================================================

	public function test_javascript_uri_in_href_is_dangerous(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<a href="javascript:alert(1)">' .
			'<rect width="100" height="100"/>' .
			'</a>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::DANGEROUS, $result->level );
	}

	// =====================================================
	// PHP Injection Tests
	// =====================================================

	public function test_php_injection_is_dangerous(): void {
		$svg = '<?php system($_GET["cmd"]); ?>' .
			'<svg xmlns="http://www.w3.org/2000/svg">' .
			'<rect width="100" height="100"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::DANGEROUS, $result->level );

		$types = array_column( array_map( fn( $f ) => $f->to_array(), $result->findings ), 'type' );
		$this->assertContains( 'server_side_injection', $types );
	}

	// =====================================================
	// XML Entity Attack Tests
	// =====================================================

	public function test_xml_entity_declaration_is_dangerous(): void {
		$svg = '<?xml version="1.0" encoding="UTF-8"?>' .
			'<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' .
			'<svg xmlns="http://www.w3.org/2000/svg">' .
			'<rect width="100" height="100"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$this->assertSame( ThreatLevel::DANGEROUS, $result->level );

		$types = array_column( array_map( fn( $f ) => $f->to_array(), $result->findings ), 'type' );
		$this->assertTrue(
			in_array( 'xml_entity', $types, true ) || in_array( 'xml_doctype', $types, true )
		);
	}

	// =====================================================
	// Data URI Tests
	// =====================================================

	public function test_safe_image_data_uri_is_allowed(): void {
		// A valid base64-encoded PNG data URI should NOT trigger dangerous classification.
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<image href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==" width="1" height="1"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		// Image data URIs are safe.
		$dangerous_findings = array_filter(
			$result->findings,
			fn( $f ) => 'dangerous_data_uri' === $f->type
		);
		$this->assertEmpty( $dangerous_findings );
	}

	public function test_non_image_data_uri_is_dangerous(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<image href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==" width="1" height="1"/>' .
			'</svg>';

		$result = $this->detector->scan_content( $svg );

		$types = array_column( array_map( fn( $f ) => $f->to_array(), $result->findings ), 'type' );
		$this->assertContains( 'dangerous_data_uri', $types );
	}

	// =====================================================
	// Scan Result Metadata Tests
	// =====================================================

	public function test_result_includes_file_hash(): void {
		$svg    = '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>';
		$result = $this->detector->scan_content( $svg );

		$this->assertNotEmpty( $result->file_hash );
		$this->assertSame( hash( 'sha256', $svg ), $result->file_hash );
	}

	public function test_result_includes_scan_time(): void {
		$svg    = '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>';
		$result = $this->detector->scan_content( $svg );

		$this->assertGreaterThan( 0.0, $result->scan_time );
	}

	public function test_to_array_returns_expected_keys(): void {
		$svg    = '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>';
		$result = $this->detector->scan_content( $svg );
		$array  = $result->to_array();

		$this->assertArrayHasKey( 'level', $array );
		$this->assertArrayHasKey( 'findings', $array );
		$this->assertArrayHasKey( 'file_hash', $array );
		$this->assertArrayHasKey( 'scan_time', $array );
		$this->assertArrayHasKey( 'summary', $array );
	}
}
