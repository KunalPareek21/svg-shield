# Contributing to SVG Shield

Thank you for considering contributing to SVG Shield!

## Development Setup

```bash
# Clone the repository
git clone https://github.com/svg-shield/svg-shield.git
cd svg-shield

# Install Composer dependencies (including dev tools)
composer install

# Verify coding standards
composer phpcs

# Run static analysis
composer phpstan

# Run tests
composer test
```

## Code Standards

SVG Shield follows:
- [WordPress Coding Standards](https://developer.wordpress.org/coding-standards/wordpress-coding-standards/)
- PSR-4 autoloading
- PHP 8.0+ strict typing (`declare(strict_types=1)`)
- PHPStan level 8

All PRs must pass:
- PHPCS with `phpcs.xml` ruleset
- PHPStan with `phpstan.neon` configuration
- PHPUnit test suite

## Submitting Changes

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature-name`
3. Write tests for new functionality
4. Ensure all checks pass: `composer ci`
5. Commit with clear messages
6. Open a Pull Request against `main`

## Security Contributions

For security-related contributions, please read [SECURITY.md](SECURITY.md) first.

Security improvements are always prioritized and credited.

## Architecture Overview

```
src/
├── Core/           # Bootstrap, DI container, activation
├── Security/       # Threat level enums, value objects
├── Scanner/        # ThreatDetector, SecurityScanner, BulkScanner
├── Sanitization/   # SanitizerEngine (whitelist DOM sanitization)
├── Uploads/        # UploadInterceptor, MimeValidator, CapabilityChecker
├── Quarantine/     # QuarantineManager, BackupManager
├── Background/     # ScanQueue, CronManager
├── Logging/        # Logger, LogRepository
├── Admin/          # AdminController, Pages/, AJAX handlers
├── Optimization/   # SvgOptimizer
├── Validation/     # ValidationReporter
└── Utils/          # OptionManager, FileHelper
```

## Test Coverage Goals

- `ThreatDetector`: 100% coverage (core security component)
- `SanitizerEngine`: 100% coverage (core security component)
- `UploadInterceptor`: 90%+ coverage
- Admin pages: Integration tests only

## License

All contributions are licensed under GPL v2 or later, consistent with the plugin license.
