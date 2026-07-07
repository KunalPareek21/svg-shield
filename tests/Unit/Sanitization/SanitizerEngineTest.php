<?php
/**
 * SanitizerEngine Unit Tests.
 *
 * @package SVGShield\Tests\Unit\Sanitization
 */

declare(strict_types=1);

namespace SVGShield\Tests\Unit\Sanitization;

use SVGShield\Sanitization\SanitizerEngine;
use SVGShield\Scanner\ThreatDetector;
use PHPUnit\Framework\TestCase;
use Brain\Monkey;
use Brain\Monkey\Functions;

/**
 * Tests for the SVG sanitization engine.
 *
 * Verifies that:
 * - Dangerous elements are removed
 * - Event handlers are stripped
 * - External references are removed
 * - Whitelisted content is preserved
 * - PHP injection is stripped
 */
class SanitizerEngineTest extends TestCase {

	private SanitizerEngine $sanitizer;

	protected function setUp(): void {
		parent::setUp();
		Monkey\setUp();

		// Mock WordPress functions used in Logger (not needed for pure sanitizer tests).
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'current_time' )->justReturn( '2024-01-01 00:00:00' );

		// Create a minimal Logger mock.
		$logger = $this->createMock( \SVGShield\Logging\Logger::class );

		$this->sanitizer = new SanitizerEngine( new ThreatDetector(), $logger );
	}

	protected function tearDown(): void {
		Monkey\tearDown();
		parent::tearDown();
	}

	public function test_clean_svg_passes_through(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">' .
			'<circle cx="50" cy="50" r="40" fill="blue"/>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringContainsString( '<circle', $result['content'] );
		$this->assertSame( 0, $result['removed_elements'] );
	}

	public function test_script_element_is_removed(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<script>alert("xss")</script>' .
			'<rect width="100" height="100"/>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringNotContainsString( '<script', $result['content'] );
		$this->assertStringNotContainsString( 'alert', $result['content'] );
		$this->assertGreaterThan( 0, $result['removed_elements'] );
	}

	public function test_event_handlers_are_stripped(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<rect width="100" height="100" onclick="alert(1)" onmouseover="hack()"/>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringNotContainsString( 'onclick', $result['content'] );
		$this->assertStringNotContainsString( 'onmouseover', $result['content'] );
		$this->assertGreaterThan( 0, $result['removed_attributes'] );
	}

	public function test_iframe_is_removed(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<foreignObject width="100" height="100">' .
			'<iframe src="http://evil.com"/>' .
			'</foreignObject>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringNotContainsString( 'iframe', $result['content'] );
		$this->assertStringNotContainsString( 'foreignObject', $result['content'] );
	}

	public function test_javascript_href_is_removed(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<a href="javascript:alert(1)">' .
			'<rect width="100" height="100"/>' .
			'</a>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringNotContainsString( 'javascript:', $result['content'] );
	}

	public function test_php_injection_is_stripped(): void {
		$svg = '<?php system("id"); ?>' .
			'<svg xmlns="http://www.w3.org/2000/svg">' .
			'<rect width="100" height="100"/>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringNotContainsString( '<?php', $result['content'] );
		$this->assertStringNotContainsString( 'system', $result['content'] );
	}

	public function test_external_http_href_is_removed(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<use href="http://evil.com/sprite.svg#icon"/>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringNotContainsString( 'http://evil.com', $result['content'] );
	}

	public function test_css_expression_is_removed(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg">' .
			'<rect width="100" height="100" style="width:expression(alert(1))"/>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringNotContainsString( 'expression(', $result['content'] );
	}

	public function test_whitelisted_attributes_are_preserved(): void {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">' .
			'<rect id="my-rect" class="my-class" x="10" y="10" width="80" height="80" fill="red" stroke="blue" stroke-width="2"/>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringContainsString( 'id="my-rect"', $result['content'] );
		$this->assertStringContainsString( 'class="my-class"', $result['content'] );
		$this->assertStringContainsString( 'fill="red"', $result['content'] );
	}

	public function test_doctype_is_stripped(): void {
		$svg = '<?xml version="1.0"?>' .
			'<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' .
			'<svg xmlns="http://www.w3.org/2000/svg">' .
			'<rect width="100" height="100"/>' .
			'</svg>';

		$result = $this->sanitizer->sanitize_content( $svg );

		$this->assertTrue( $result['success'] );
		$this->assertStringNotContainsString( 'DOCTYPE', $result['content'] );
		$this->assertStringNotContainsString( 'ENTITY', $result['content'] );
	}

	public function test_invalid_xml_returns_failure(): void {
		$not_xml = 'This is not XML at all {{{';

		$result = $this->sanitizer->sanitize_content( $not_xml );

		$this->assertFalse( $result['success'] );
	}
}
