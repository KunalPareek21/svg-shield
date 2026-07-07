<?php
/**
 * Simple dependency injection container.
 *
 * Supports: bindings, singletons, automatic resolution via reflection.
 *
 * @package SVGShield\Core
 */

declare(strict_types=1);

namespace SVGShield\Core;

use Closure;
use ReflectionClass;
use ReflectionNamedType;
use RuntimeException;

/**
 * Lightweight DI container with singleton support and auto-wiring.
 */
class Container {

	/** @var array<string, Closure|string> Registered bindings (factory or class). */
	private array $bindings = [];

	/** @var array<string, mixed> Resolved singleton instances. */
	private array $instances = [];

	/** @var array<string, bool> Tracks which bindings are singletons. */
	private array $singletons = [];

	/**
	 * Register a factory binding.
	 *
	 * @param string          $abstract  Abstract class or interface identifier.
	 * @param Closure|string  $concrete  Factory closure or concrete class name.
	 * @param bool            $singleton Whether to resolve as singleton.
	 * @return void
	 */
	public function bind( string $abstract, Closure|string $concrete, bool $singleton = false ): void {
		$this->bindings[ $abstract ]   = $concrete;
		$this->singletons[ $abstract ] = $singleton;

		// Clear any stale instance when rebinding.
		unset( $this->instances[ $abstract ] );
	}

	/**
	 * Register a singleton binding.
	 *
	 * @param string         $abstract Abstract identifier.
	 * @param Closure|string $concrete Factory or concrete class.
	 * @return void
	 */
	public function singleton( string $abstract, Closure|string $concrete ): void {
		$this->bind( $abstract, $concrete, true );
	}

	/**
	 * Register a pre-built instance directly.
	 *
	 * @param string $abstract  Identifier.
	 * @param mixed  $instance  Already-instantiated object.
	 * @return void
	 */
	public function instance( string $abstract, mixed $instance ): void {
		$this->instances[ $abstract ]  = $instance;
		$this->singletons[ $abstract ] = true;
	}

	/**
	 * Resolve a service from the container.
	 *
	 * Resolution order:
	 * 1. Cached singleton instance.
	 * 2. Registered binding (factory or concrete class name).
	 * 3. Auto-wiring via reflection if $abstract is a concrete class.
	 *
	 * @template T
	 * @param class-string<T> $abstract Service identifier.
	 * @return T
	 *
	 * @throws RuntimeException When the service cannot be resolved.
	 */
	public function get( string $abstract ): mixed {
		// Return cached singleton.
		if ( isset( $this->instances[ $abstract ] ) ) {
			return $this->instances[ $abstract ]; // @phpstan-ignore-line
		}

		$concrete = $this->bindings[ $abstract ] ?? $abstract;

		$instance = $this->build( $abstract, $concrete );

		// Cache if registered as singleton.
		if ( $this->singletons[ $abstract ] ?? false ) {
			$this->instances[ $abstract ] = $instance;
		}

		return $instance;
	}

	/**
	 * Check whether an abstract has a registered binding.
	 *
	 * @param string $abstract Identifier.
	 * @return bool
	 */
	public function has( string $abstract ): bool {
		return isset( $this->bindings[ $abstract ] ) || isset( $this->instances[ $abstract ] );
	}

	/**
	 * Build a concrete instance, resolving constructor dependencies recursively.
	 *
	 * @param string         $abstract Original abstract identifier (for caching).
	 * @param Closure|string $concrete Closure factory or class name.
	 * @return mixed
	 *
	 * @throws RuntimeException On unresolvable dependency.
	 */
	private function build( string $abstract, Closure|string $concrete ): mixed {
		// Factories receive the container as first argument.
		if ( $concrete instanceof Closure ) {
			return $concrete( $this );
		}

		// Reflect on the concrete class.
		try {
			$reflector = new ReflectionClass( $concrete );
		} catch ( \ReflectionException $e ) {
			throw new RuntimeException(
				sprintf( 'SVG Shield Container: Cannot reflect class [%s]: %s', $concrete, $e->getMessage() )
			);
		}

		if ( ! $reflector->isInstantiable() ) {
			throw new RuntimeException(
				sprintf(
					'SVG Shield Container: [%s] is not instantiable. Register a concrete binding for [%s].',
					$concrete,
					$abstract
				)
			);
		}

		$constructor = $reflector->getConstructor();

		// No constructor - direct instantiation.
		if ( null === $constructor ) {
			return new $concrete();
		}

		// Resolve constructor parameters.
		$dependencies = [];
		foreach ( $constructor->getParameters() as $parameter ) {
			$type = $parameter->getType();

			if ( $type instanceof ReflectionNamedType && ! $type->isBuiltin() ) {
				// Recursively resolve typed class dependency.
				$dependencies[] = $this->get( $type->getName() );
			} elseif ( $parameter->isDefaultValueAvailable() ) {
				// Use default value for scalar/no-type params.
				$dependencies[] = $parameter->getDefaultValue();
			} else {
				throw new RuntimeException(
					sprintf(
						'SVG Shield Container: Cannot resolve [%s] in class [%s].',
						$parameter->getName(),
						$concrete
					)
				);
			}
		}

		return $reflector->newInstanceArgs( $dependencies );
	}
}
