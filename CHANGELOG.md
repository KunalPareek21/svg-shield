# Changelog — SVG Shield

All notable changes to SVG Shield are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Version numbering follows [Semantic Versioning](https://semver.org/).

---

## [1.0.1] — 2026-05-19

### Fixed

**Security**
- Removed `LIBXML_NOENT` flag from DOMDocument parsing — this flag causes entity expansion rather than preventing it, creating an XXE risk. Replaced with the correct `LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING` combination.
- `<style>` element severity changed from `medium` to `critical` — inline CSS injection via `<style>` is as dangerous as a `<script>` element and must be classified identically.
- `SanitizerEngine::strip_doctype()`: replaced greedy `[^>]*` DOCTYPE regex with a pattern that correctly handles internal subsets containing nested brackets (`[...]`). The old pattern silently failed against DOCTYPE with inline entity declarations.
- `SanitizerEngine::strip_doctype()`: CDATA sections are now removed entirely rather than unwrapped. Unwrapping exposed raw script/payload content to the DOM parser.

**Upload Pipeline**
- `UploadInterceptor::post_upload_security_workflow()`: MIME check was too narrow (`image/svg+xml` only). Now accepts all SVG MIME variants (`image/svg`, `text/xml`, `application/xml`) and falls back to extension check — matches the same set accepted by `MimeValidator`.
- `UploadInterceptor`: `file_get_contents()` return value was cast to `string` before checking for `false`, meaning a read failure would pass an empty string to the scanner. Now bails early with a user-visible error on read failure.
- Fixed incorrect option key `quarantine_dangerous` (which never existed) replaced with the correct `backup_originals` gate.

**MimeValidator**
- `.svgz` (gzip-compressed SVG) files were passing content validation without any content being read — the gzip magic bytes caused the binary-data check to fail the file, incorrectly rejecting valid SVGZ uploads. Added `validate_svgz_content()` which decompresses the stream in-memory and applies the same XML/SVG marker checks on the decompressed content.

**Admin / AJAX**
- `AjaxScanHandler`: all `wp_send_json_error()` calls now have an explicit `return` immediately after, preventing code continuing to execute after a JSON error response.
- `AjaxScanHandler`: all `wp_send_json_success()` calls in `handle_bulk_scan()` now also have explicit `return` statements so the "unknown action" error cannot fire after a valid action is handled.
- `SettingsPage::handle_save()`: `$_POST` was passed directly to `sanitize_settings()` without `wp_unslash()`. Magic-quote slashing could corrupt saved setting values (especially the `scan_schedule` string comparison).
- `ToolsPage::handle_action()`: `$_POST['tool_action']` was read without `wp_unslash()`.
- Admin JS (`admin.js`): Button text after a failed quarantine/restore action used hardcoded English strings `'Restore'` and `'Delete Permanently'`. These now use the translated strings from `svgShieldData.strings.restore` and `svgShieldData.strings.deletePermanently`, which are now exposed from `AdminController`.

**Logging / Database**
- `LogRepository::truncate()`: added backtick-quoting around the table name to guard against reserved-word collisions.
- `LogRepository::get_summary_stats()`: added backtick-quoting around the table name; `$stats` array now includes the `error` severity key so no row is silently discarded; severity values from the DB are passed through `sanitize_key()` before array key lookup.

**Background Processing**
- `CronManager::cleanup_logs()` was resolving `LogRepository` via `svg_shield()->get()` (the global plugin accessor) instead of using its injected dependencies. `LogRepository` is now a constructor-injected dependency of `CronManager`, and `ServiceProvider` was updated to pass it.

**Uninstall**
- `uninstall.php`: On multisite, the plugin options were deleted per-site but the database tables (`svg_shield_logs`, `svg_shield_quarantine`, `svg_shield_queue`) were only dropped for the primary site. After `switch_to_blog()`, `$wpdb->prefix` reflects the current site's prefix; the uninstall handler now drops tables inside the same loop as options cleanup.

---

## [1.0.0] — 2024-12-01

### Added

**Core Security Engine**
- DOM-based SVG threat detection using PHP DOMDocument
- Whitelist-based SVG sanitization engine (100+ element/attribute rules)
- SAFE / SUSPICIOUS / DANGEROUS threat classification
- Detection for: script injection, event handlers, external URLs, XXE, PHP injection, CSS injection, data URI payloads

**Upload System**
- Automatic upload-time security interception
- Multi-layer MIME type + extension + content validation
- Binary data detection (polyglot file attack prevention)
- Role-based SVG upload permissions

**Quarantine System**
- File quarantine with HTTP-inaccessible protected directory
- Automatic backup creation before any file modification
- Admin review workflow: restore or permanently delete
- Full rollback support

**Bulk Scanner**
- Scan entire Media Library of existing SVG files
- Chunked processing (avoids PHP timeout on large libraries)
- Dry-run mode (report without modifying files)
- Real-time progress tracking via AJAX
- Scheduled automatic scanning via WP-Cron (daily/weekly/monthly)

**Background Processing**
- WP-Cron based job queue
- Retry logic with configurable max attempts
- Automatic cleanup of completed jobs

**Logging System**
- Full security audit log with severity levels
- Filterable admin log viewer
- Configurable log retention (auto-cleanup via cron)
- Event context with file hash, user ID, timestamp

**Admin Dashboard**
- Security statistics overview
- Quick action buttons
- Recent quarantine summary
- Role-based permission configuration
- Complete settings panel
- Maintenance tools (clear logs, reset settings, backup list)
- System information panel

**Integrations**
- Gutenberg (block editor) media support
- Elementor media picker compatibility
- WooCommerce product image compatibility
- WordPress Multisite support
- SVG thumbnails in Media Library

**Developer Experience**
- PSR-4 autoloading with Composer
- Dependency injection container with auto-wiring
- Service provider pattern
- WordPress Coding Standards compliance
- PHPStan level 8 configuration
- GitHub Actions CI/CD pipeline
- SVN deployment workflow for WordPress.org

---

## [Unreleased]

### Planned
- WP-CLI commands for bulk scan and quarantine management
- Import/export of security settings
- Advanced CSV export of security log
- Integration test suite expansion
- REST API endpoints for headless WordPress support

---

[1.0.1]: https://github.com/svg-shield/svg-shield/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/svg-shield/svg-shield/releases/tag/v1.0.0
