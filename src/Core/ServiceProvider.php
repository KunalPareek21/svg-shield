<?php
/**
 * Service Provider - registers all plugin services into the DI container.
 *
 * @package SVGShield\Core
 */

declare(strict_types=1);

namespace SVGShield\Core;

use SVGShield\Admin\AdminController;
use SVGShield\Admin\AjaxLogHandler;
use SVGShield\Admin\AjaxNoticeHandler;
use SVGShield\Background\CronManager;
use SVGShield\Background\ScanQueue;
use SVGShield\Logging\Logger;
use SVGShield\Logging\LogRepository;
use SVGShield\Quarantine\AjaxQuarantineHandler;
use SVGShield\Quarantine\BackupManager;
use SVGShield\Quarantine\QuarantineManager;
use SVGShield\Sanitization\SanitizerEngine;
use SVGShield\Scanner\AjaxScanHandler;
use SVGShield\Scanner\BulkScanner;
use SVGShield\Scanner\SecurityScanner;
use SVGShield\Scanner\ThreatDetector;
use SVGShield\Services\PermissionService;
use SVGShield\Uploads\CapabilityChecker;
use SVGShield\Uploads\MimeValidator;
use SVGShield\Uploads\UploadInterceptor;
use SVGShield\Utils\FileHelper;
use SVGShield\Utils\OptionManager;
use SVGShield\Validation\ValidationReporter;
use SVGShield\Optimization\SvgOptimizer;

/**
 * Registers all plugin services as singletons in the DI container.
 *
 * This class is the single authoritative mapping between interfaces/abstracts
 * and their concrete implementations. Changing an implementation requires
 * only changing a binding here.
 */
class ServiceProvider {

	/**
	 * @param Container $container DI container instance.
	 */
	public function __construct( private readonly Container $container ) {}

	/**
	 * Register all services.
	 *
	 * @return void
	 */
	public function register(): void {
		$this->register_utilities();
		$this->register_logging();
		$this->register_security();
		$this->register_sanitization();
		$this->register_uploads();
		$this->register_quarantine();
		$this->register_scanner();
		$this->register_background();
		$this->register_admin();
	}

	/**
	 * Utility services (stateless helpers).
	 *
	 * @return void
	 */
	private function register_utilities(): void {
		$this->container->singleton( OptionManager::class, OptionManager::class );
		$this->container->singleton( FileHelper::class, FileHelper::class );
		$this->container->singleton( ValidationReporter::class, ValidationReporter::class );
		$this->container->singleton( SvgOptimizer::class, SvgOptimizer::class );
	}

	/**
	 * Logging infrastructure.
	 *
	 * @return void
	 */
	private function register_logging(): void {
		$this->container->singleton( LogRepository::class, LogRepository::class );
		$this->container->singleton(
			Logger::class,
			fn( Container $c ) => new Logger( $c->get( LogRepository::class ) )
		);
	}

	/**
	 * Security core: threat detection and XML parsing.
	 *
	 * @return void
	 */
	private function register_security(): void {
		$this->container->singleton( ThreatDetector::class, ThreatDetector::class );
	}

	/**
	 * Sanitization engine.
	 *
	 * @return void
	 */
	private function register_sanitization(): void {
		$this->container->singleton(
			SanitizerEngine::class,
			fn( Container $c ) => new SanitizerEngine(
				$c->get( ThreatDetector::class ),
				$c->get( Logger::class )
			)
		);
	}

	/**
	 * Upload system: MIME validation, capability checks, interception.
	 *
	 * @return void
	 */
	private function register_uploads(): void {
		$this->container->singleton( MimeValidator::class, MimeValidator::class );
		$this->container->singleton(
			CapabilityChecker::class,
			fn( Container $c ) => new CapabilityChecker( $c->get( OptionManager::class ) )
		);
		$this->container->singleton(
			UploadInterceptor::class,
			fn( Container $c ) => new UploadInterceptor(
				$c->get( MimeValidator::class ),
				$c->get( CapabilityChecker::class ),
				$c->get( SanitizerEngine::class ),
				$c->get( SecurityScanner::class ),
				$c->get( BackupManager::class ),
				$c->get( QuarantineManager::class ),
				$c->get( ValidationReporter::class ),
				$c->get( Logger::class ),
				$c->get( OptionManager::class ),
				$c->get( SvgOptimizer::class )
			)
		);
	}

	/**
	 * Quarantine and backup systems.
	 *
	 * @return void
	 */
	private function register_quarantine(): void {
		$this->container->singleton(
			BackupManager::class,
			fn( Container $c ) => new BackupManager(
				$c->get( Logger::class ),
				$c->get( FileHelper::class )
			)
		);
		$this->container->singleton(
			QuarantineManager::class,
			fn( Container $c ) => new QuarantineManager(
				$c->get( BackupManager::class ),
				$c->get( Logger::class ),
				$c->get( FileHelper::class )
			)
		);
		$this->container->singleton(
			AjaxQuarantineHandler::class,
			fn( Container $c ) => new AjaxQuarantineHandler( $c )
		);
	}

	/**
	 * Security scanner and bulk scanning.
	 *
	 * @return void
	 */
	private function register_scanner(): void {
		$this->container->singleton(
			SecurityScanner::class,
			fn( Container $c ) => new SecurityScanner(
				$c->get( ThreatDetector::class ),
				$c->get( Logger::class )
			)
		);
		$this->container->singleton(
			BulkScanner::class,
			fn( Container $c ) => new BulkScanner(
				$c->get( SecurityScanner::class ),
				$c->get( SanitizerEngine::class ),
				$c->get( QuarantineManager::class ),
				$c->get( Logger::class )
			)
		);
		$this->container->singleton(
			AjaxScanHandler::class,
			fn( Container $c ) => new AjaxScanHandler( $c )
		);
	}

	/**
	 * Background processing queue.
	 *
	 * @return void
	 */
	private function register_background(): void {
		$this->container->singleton(
			ScanQueue::class,
			fn( Container $c ) => new ScanQueue(
				$c->get( BulkScanner::class ),
				$c->get( Logger::class )
			)
		);
		$this->container->singleton(
			CronManager::class,
			fn( Container $c ) => new CronManager(
				$c->get( ScanQueue::class ),
				$c->get( BulkScanner::class ),
				$c->get( OptionManager::class ),
				$c->get( Logger::class ),
				$c->get( LogRepository::class )
			)
		);
	}

	/**
	 * Admin UI controllers.
	 *
	 * @return void
	 */
	private function register_admin(): void {
		$this->container->singleton(
			AdminController::class,
			fn( Container $c ) => new AdminController( $c )
		);
		$this->container->singleton(
			AjaxLogHandler::class,
			fn( Container $c ) => new AjaxLogHandler( $c )
		);
		$this->container->singleton(
			AjaxNoticeHandler::class,
			fn( Container $c ) => new AjaxNoticeHandler( $c )
		);
	}
}
