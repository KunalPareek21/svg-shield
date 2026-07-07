<?php
/**
 * OptionManager - centralised wrapper for plugin options.
 *
 * @package SVGShield\Utils
 */

declare(strict_types=1);

namespace SVGShield\Utils;

/**
 * Provides a typed interface for reading/writing plugin settings.
 *
 * All settings are stored under a single option key 'svg_shield_settings'
 * to minimise WordPress options table entries.
 */
class OptionManager {

	/** @var string Master option key. */
	private const OPTION_KEY = 'svg_shield_settings';

	/** @var array<string, mixed>|null Cached settings. */
	private ?array $settings = null;

	/**
	 * Get a specific setting value.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $default Default value if not set.
	 * @return mixed
	 */
	public function get( string $key, mixed $default = null ): mixed {
		$settings = $this->all();
		return $settings[ $key ] ?? $default;
	}

	/**
	 * Set a specific setting value and persist.
	 *
	 * @param string $key   Setting key.
	 * @param mixed  $value Setting value.
	 * @return bool
	 */
	public function set( string $key, mixed $value ): bool {
		$settings         = $this->all();
		$settings[ $key ] = $value;
		$this->settings   = $settings;

		return update_option( self::OPTION_KEY, $settings );
	}

	/**
	 * Update multiple settings at once.
	 *
	 * @param array<string, mixed> $data Key-value pairs to update.
	 * @return bool
	 */
	public function update( array $data ): bool {
		$settings       = $this->all();
		$merged         = array_merge( $settings, $data );
		$this->settings = $merged;

		return update_option( self::OPTION_KEY, $merged );
	}

	/**
	 * Get all settings.
	 *
	 * @return array<string, mixed>
	 */
	public function all(): array {
		if ( null === $this->settings ) {
			$saved          = get_option( self::OPTION_KEY, [] );
			$this->settings = is_array( $saved ) ? $saved : [];
		}

		return $this->settings;
	}

	/**
	 * Reset all settings to defaults (used on tools page).
	 *
	 * @return void
	 */
	public function reset_to_defaults(): void {
		delete_option( self::OPTION_KEY );
		$this->settings = null;
	}

	/**
	 * Invalidate the internal cache (forces re-read from DB on next get).
	 *
	 * @return void
	 */
	public function flush_cache(): void {
		$this->settings = null;
	}
}
