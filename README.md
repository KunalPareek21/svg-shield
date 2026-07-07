# SVG Shield

**Security-first SVG upload, sanitization, scanning, and management for WordPress.**

[![WordPress Tested](https://img.shields.io/badge/WordPress-6.0%2B-blue?logo=wordpress)](https://wordpress.org/plugins/svg-shield/)
[![PHP Version](https://img.shields.io/badge/PHP-8.0%2B-777bb4?logo=php)](https://www.php.net/)
[![License](https://img.shields.io/badge/License-GPL%20v2%2B-green)](LICENSE)
[![CI](https://github.com/svg-shield/svg-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/svg-shield/svg-shield/actions)

---

## Why This Plugin Exists

WordPress blocks SVG uploads by default — and for good reason. SVG files are XML documents that can embed JavaScript, fire event handlers, load external resources, and exploit XML parsers. Plugins that simply whitelist the `image/svg+xml` MIME type solve nothing.

SVG Shield solves the actual problem: **every SVG upload is intercepted, scanned, sanitized, and either allowed, cleaned, or quarantined** — before it ever enters your Media Library.

---

## How It Works

```
User uploads SVG
       │
       ▼
 Validate MIME + Extension + Content
       │
       ▼
   Threat Scan (DOM-based)
       │
       ├── SAFE ──────────── Allow upload
       │
       ├── SUSPICIOUS ─────── Sanitize → Allow
       │
       └── DANGEROUS ──────── Quarantine → Block → Notify admin
```

No regex-only approaches. No third-party APIs. No SaaS. Everything runs locally inside WordPress.

---

## Features

### Security Engine
- **DOM-based threat detection** via PHP `DOMDocument` — not regex
- Detects: script injection, event handlers (`onclick`, `onload`, etc.), external URL references, `javascript:` URIs, XML entity attacks (XXE / Billion Laughs), PHP injection, CSS expression attacks, dangerous data URIs
- Three-tier classification: **SAFE** / **SUSPICIOUS** / **DANGEROUS**

### Sanitization
- Whitelist-based DOM rebuilder — only permitted elements and attributes survive
- Strips all `on*` event handlers universally
- Neutralises `javascript:` URIs in `href`, `src`, `action`
- Removes `DOCTYPE`, `ENTITY`, `CDATA` wrapping script content
- Strips PHP and server-side injection markers before parsing

### Upload Interception
- Runs on every SVG upload before the file reaches the Media Library
- Multi-layer validation: extension + MIME type + content sniffing + binary detection
- Polyglot file attack detection
- Role-based upload permissions (configurable per WordPress role)

### Quarantine & Backup
- Dangerous files moved to an `.htaccess`-protected, web-inaccessible directory
- Backup created before any file modification (full rollback capability)
- Admin review workflow: restore (false positive) or permanently delete

### Bulk Scanner
- Scans entire existing Media Library of SVG files
- Chunked processing — avoids PHP timeout on large libraries
- Dry-run mode: report threats without modifying files
- Scheduled automatic scans via WP-Cron (daily / weekly / monthly)

### Audit Logging
- Every upload, scan, sanitization, and quarantine event is logged
- Severity levels: `info` / `warning` / `critical` / `error`
- Filterable admin log viewer with search
- Configurable retention period with automatic cleanup

### Admin UI
- Overview dashboard with security statistics
- Real-time bulk scan progress (AJAX, no page reload)
- Quarantine manager with restore / delete actions
- Settings, permissions, tools — all WordPress-native UI, no React SPA

---

## Security Philosophy

| Principle | Implementation |
|---|---|
| Zero external dependencies | All processing is local, no APIs called |
| Backup before modify | Every file is backed up before sanitization or quarantine |
| Never silently pass | All actions are logged; dangerous files are always blocked |
| Defence in depth | Validation → Scanning → Sanitization → Quarantine are independent layers |
| Whitelist, not blacklist | Sanitizer keeps only what is explicitly allowed |

---

## Installation

### WordPress Admin (recommended)

1. Download from [WordPress.org](https://wordpress.org/plugins/svg-shield/)
2. **Plugins → Add New → Upload Plugin**
3. Upload ZIP → **Install Now** → **Activate**
4. Navigate to **SVG Shield** in the admin menu

### Composer / Manual

```bash
cd wp-content/plugins
unzip svg-shield.zip
cd svg-shield
composer install --no-dev --optimize-autoloader
```

### Requirements

| Requirement | Minimum |
|---|---|
| WordPress | 6.0 |
| PHP | 8.0 |
| PHP extensions | `dom`, `libxml` (standard in all PHP distributions) |
| Database | MySQL 5.7+ / MariaDB 10.3+ |

---

## Development Setup

```bash
# Clone
git clone https://github.com/svg-shield/svg-shield.git
cd svg-shield

# Install all dependencies (including dev tools)
composer install

# Run coding standards check
composer phpcs

# Run static analysis (PHPStan level 8)
composer phpstan

# Run test suite
composer test

# Run everything (lint + tests)
composer ci
```

### Dev Tools Included

| Tool | Purpose |
|---|---|
| [PHPCS](https://github.com/squizlabs/PHP_CodeSniffer) + [WPCS](https://github.com/WordPress/WordPress-Coding-Standards) | WordPress Coding Standards enforcement |
| [PHPStan](https://phpstan.org/) level 8 | Static analysis |
| [PHPUnit](https://phpunit.de/) 10 | Unit + integration testing |
| [Brain Monkey](https://brain-wp.github.io/BrainMonkey/) | WordPress function stubs for tests |
| GitHub Actions | CI on PHP 8.0, 8.1, 8.2, 8.3 |

---

## Folder Structure

```
svg-shield/
├── svg-shield.php              # Plugin bootstrap + constants
├── composer.json
├── phpcs.xml                   # Coding standards config
├── phpstan.neon                # Static analysis config
├── phpunit.xml
├── uninstall.php               # Clean removal handler
│
├── src/
│   ├── Core/
│   │   ├── Plugin.php          # Singleton orchestrator
│   │   ├── Container.php       # Reflection-based DI container
│   │   ├── ServiceProvider.php # All service bindings
│   │   ├── Activator.php       # DB migrations, cron, directories
│   │   └── Deactivator.php     # Cron cleanup
│   │
│   ├── Security/
│   │   ├── ThreatLevel.php     # SAFE / SUSPICIOUS / DANGEROUS enum
│   │   ├── ThreatResult.php    # Immutable scan result value object
│   │   └── ThreatFinding.php   # Single detected threat value object
│   │
│   ├── Scanner/
│   │   ├── ThreatDetector.php  # Core DOM-based security analyser
│   │   ├── SecurityScanner.php # High-level scanner with logging
│   │   ├── BulkScanner.php     # Chunked Media Library scanner
│   │   └── AjaxScanHandler.php # AJAX endpoints for scan UI
│   │
│   ├── Sanitization/
│   │   └── SanitizerEngine.php # Whitelist DOM sanitizer
│   │
│   ├── Uploads/
│   │   ├── UploadInterceptor.php  # Full upload-time workflow
│   │   ├── MimeValidator.php      # MIME + extension + content validation
│   │   └── CapabilityChecker.php  # Role-based permission checks
│   │
│   ├── Quarantine/
│   │   ├── QuarantineManager.php  # File quarantine lifecycle
│   │   ├── BackupManager.php      # Pre-modification backups
│   │   └── AjaxQuarantineHandler.php
│   │
│   ├── Background/
│   │   ├── ScanQueue.php       # DB-backed job queue with retries
│   │   └── CronManager.php     # WP-Cron event registration
│   │
│   ├── Logging/
│   │   ├── Logger.php          # PSR-3-inspired event logger
│   │   └── LogRepository.php   # Database persistence layer
│   │
│   ├── Admin/
│   │   ├── AdminController.php # Menu registration, asset enqueueing
│   │   ├── AdminPage.php       # Abstract base page class
│   │   ├── Pages/              # One class per admin page
│   │   ├── AjaxLogHandler.php
│   │   └── AjaxNoticeHandler.php
│   │
│   ├── Optimization/
│   │   └── SvgOptimizer.php    # Safe size reduction (no path manipulation)
│   │
│   ├── Validation/
│   │   └── ValidationReporter.php # Upload result report generator
│   │
│   └── Utils/
│       ├── OptionManager.php   # Centralised settings wrapper
│       └── FileHelper.php      # Filesystem utilities
│
├── templates/admin/            # PHP view templates (no SPA)
├── assets/
│   ├── css/admin.css           # Lightweight WordPress-native styles
│   └── js/admin.js             # Vanilla JS (no framework)
│
├── tests/
│   ├── Unit/Scanner/           # ThreatDetector tests (14 cases)
│   └── Unit/Sanitization/      # SanitizerEngine tests (12 cases)
│
├── languages/                  # i18n POT file
└── docs/                       # Multisite, Troubleshooting, Submission guides
```

---

## Architecture Notes

### Dependency Injection

All services are registered as singletons in `ServiceProvider` and resolved through the `Container`. Constructor injection is used throughout — no static calls to service locators inside business logic.

```php
// Resolving a service:
$scanner = svg_shield()->get( SecurityScanner::class );
```

### Upload Workflow

The `UploadInterceptor` hooks into WordPress at two points:

1. `wp_handle_upload_prefilter` — capability + MIME validation (before file is written to disk)
2. `wp_handle_upload` — scan + sanitize + quarantine (after file is on disk, before Media Library entry is created)

### Threat Detection vs Sanitization

These are intentionally **separate concerns**:

- `ThreatDetector` — **read-only analysis**, returns a `ThreatResult` with findings
- `SanitizerEngine` — **transforms** the DOM using a strict whitelist, produces clean output

This means you can scan without sanitizing (e.g. dry-run audit) and sanitize without re-scanning (e.g. already-scanned batch).

---

## Roadmap

- [ ] WP-CLI commands (`wp svg-shield scan`, `wp svg-shield quarantine list`)
- [ ] REST API endpoints for headless WordPress
- [ ] CSV export of security log
- [ ] Per-directory scan exclusions
- [ ] Integration test suite against full WordPress install
- [ ] Network admin dashboard for multisite

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development workflow, coding standards, and PR guidelines.

---

## Security Reporting

**Do not open a GitHub Issue for security vulnerabilities.**

See [SECURITY.md](SECURITY.md) for the responsible disclosure process.

---

## License

SVG Shield is open-source software licensed under the [GPL v2 or later](LICENSE).
