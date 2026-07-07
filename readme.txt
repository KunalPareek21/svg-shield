=== SVG Shield ===
Contributors: svgshield
Tags: svg, security, upload, sanitize, malware, xss
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 8.0
Stable tag: 1.0.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Enterprise-grade SVG upload security, sanitization, scanning, and management for WordPress. Safely enable SVG uploads with automatic threat detection, quarantine, and audit logging.

== Description ==

**SVG Shield** solves a critical WordPress security problem: SVG files can contain malicious JavaScript, event handlers, external references, and XML attacks that standard WordPress upload filters do not stop.

Unlike plugins that simply whitelist the SVG MIME type, SVG Shield implements a complete upload-time security workflow:

1. **Intercept** every SVG upload before it enters the Media Library
2. **Validate** file extension, content, and MIME type
3. **Scan** using a full DOM-based threat detector (not regex)
4. **Sanitize** using a strict whitelist-based engine (removes unsafe elements/attributes)
5. **Block and quarantine** dangerous files
6. **Log** all security events with full context
7. **Notify** admin via email on serious threats

= Core Features =

**Secure SVG Upload Support**
* Media Library, Gutenberg, Elementor, and WooCommerce compatibility
* Multisite support
* Role-based upload permissions
* MIME type validation + content sniffing

**DOM-Based SVG Sanitization Engine**
* Uses PHP DOMDocument — no regex-only approaches
* Whitelist of safe SVG elements (100+ permitted, dangerous ones blocked)
* Strips all event handlers (onclick, onload, onmouseover, etc.)
* Removes external resource references
* Neutralises javascript: URIs
* Removes DOCTYPE/ENTITY declarations (XXE prevention)
* Strips PHP/server-side injection markers
* Removes XML CDATA wrapping script content

**Threat Detection**
* Script element detection
* Event handler attribute scanning
* External URL reference detection
* Data URI payload analysis
* XML entity expansion (Billion Laughs / XXE) detection
* CSS injection pattern detection
* PHP/server-side code injection detection
* Severity scoring: SAFE / SUSPICIOUS / DANGEROUS

**Bulk Security Scanner**
* Scans entire Media Library of existing SVG files
* Chunked processing to avoid PHP timeouts
* Background processing via WP-Cron
* Dry-run mode (report without modifying files)
* Scheduled automatic scans (daily/weekly/monthly)

**Quarantine System**
* Moves dangerous files to a web-inaccessible protected directory
* Creates backups before any file modification
* Admin review workflow (restore or permanently delete)
* Full rollback support
* .htaccess protection on quarantine/backup directories

**Security Audit Logging**
* Every upload, scan, sanitization, and quarantine is logged
* Severity levels: info / warning / critical / error
* Filterable log viewer in admin
* Configurable retention period (auto-cleanup via cron)

**Role-Based Permissions**
* Granular control of which WordPress roles can upload SVGs
* Administrators are always permitted
* Configurable per role (editor, author, contributor, custom roles)

**Admin Dashboard**
* Security event statistics
* Recent quarantine summary
* Quick action buttons
* System information panel
* Tools: clear logs, reset settings, backup list

**SVG Optimization Engine**
* Removes editor metadata (Inkscape, Illustrator, Figma)
* Removes XML comments
* Strips empty elements
* Safe whitespace normalization
* No path manipulation (preserves visual fidelity)

**Media Library Integration**
* SVG preview thumbnails in Media Library
* Compatible with attachment picker in page builders

= Security Design Principles =

* **Zero external dependencies** — works completely offline
* **No third-party APIs** — all processing happens locally
* **No SaaS services** — your SVG data never leaves your server
* **Backups before any modification** — full rollback capability
* **Never deletes without backup** — safe quarantine workflow
* **Logs all actions** — complete audit trail

= Compatibility =

* WordPress 6.0+
* PHP 8.0+
* Gutenberg (block editor)
* Classic Editor
* Elementor
* WooCommerce
* Major caching plugins
* WordPress Multisite

= Use Cases =

* **Agencies**: Safely allow clients to upload SVG assets without opening XSS vulnerabilities
* **eCommerce**: Accept SVG product images without security risk
* **Designers**: Work with SVG files from Figma, Sketch, Illustrator safely
* **Enterprise**: Audit and remediate existing SVG libraries
* **Developers**: Integrate SVG security into CI/CD workflows

== Installation ==

1. Download the plugin ZIP from WordPress.org
2. Go to **Plugins → Add New → Upload Plugin**
3. Upload the ZIP and click **Install Now**
4. Click **Activate**
5. Go to **SVG Shield** in the admin menu to configure

= Composer / Manual Install =

```
cd wp-content/plugins
unzip svg-shield.zip
cd svg-shield
composer install --no-dev --optimize-autoloader
```

= Requirements =

* PHP 8.0 or higher
* PHP `DOMDocument` extension (standard in all PHP distributions)
* PHP `libxml` extension (standard in all PHP distributions)
* WordPress 6.0 or higher
* MySQL 5.7+ / MariaDB 10.3+

== Frequently Asked Questions ==

= Does SVG Shield work on shared hosting? =

Yes. The plugin is designed to work on shared hosting environments with standard PHP configurations. It does not require exec(), shell_exec(), or any non-standard PHP extensions.

= Will this plugin slow down my site? =

SVG Shield's security processing only runs during SVG file uploads and during scheduled background scans. No code runs on the frontend for regular site visitors.

= Does it work with Elementor? =

Yes. SVG Shield integrates with Elementor's media picker. Elementor-uploaded SVGs go through the same security workflow as standard Media Library uploads.

= What happens to dangerous SVG files? =

Files classified as DANGEROUS are blocked from entering the Media Library, moved to a protected quarantine directory (inaccessible via HTTP), and the admin is notified. The file can be reviewed and either permanently deleted or restored.

= Can I allow SVG uploads for specific user roles only? =

Yes. Go to **SVG Shield → Permissions** to configure which user roles can upload SVG files. Administrators are always permitted and cannot be removed.

= Does it support WordPress Multisite? =

Yes. SVG Shield can be network-activated and will create its database tables and protected directories for each site in the network.

= Where are quarantined files stored? =

Quarantined files are stored in `wp-content/uploads/svg-shield-quarantine/` with `.htaccess` protection to prevent direct web access. Backups are stored in `wp-content/uploads/svg-shield-backups/`.

= Will it break my existing SVG files? =

SVG Shield does not modify existing SVG files unless you run a bulk scan with auto-remediation enabled. The bulk scanner's dry-run mode lets you preview what would be changed without modifying any files.

= Is it compatible with WPML and other translation plugins? =

Yes. SVG Shield is fully internationalized and uses WordPress's standard translation functions.

= Can I disable email notifications? =

Yes. Go to **SVG Shield → Settings → Email Notifications** and disable alerts.

== Screenshots ==

1. **Overview Dashboard** — Security summary with stats, recent quarantine, and quick actions
2. **Security Scanner** — Bulk scan interface with real-time progress
3. **Quarantine Manager** — Review and manage quarantined dangerous files
4. **Security Log** — Full filterable audit log of all security events
5. **Settings** — Complete plugin configuration
6. **Upload Permissions** — Role-based SVG upload access control
7. **Tools** — Maintenance tools and system information

== Changelog ==

= 1.0.1 =
* Security: Removed LIBXML_NOENT flag from DOMDocument parsing (XXE risk). Now uses LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING.
* Security: <style> element severity raised from medium to critical — inline CSS injection is as dangerous as <script>.
* Security: Fixed DOCTYPE regex to handle nested brackets in internal subsets; CDATA sections now removed entirely instead of unwrapped.
* Fix: SVGZ support added — gzip-compressed SVG files are now decompressed and validated correctly.
* Fix: Upload pipeline now accepts all SVG MIME variants (image/svg, text/xml, application/xml) matching MimeValidator.
* Fix: file_get_contents() return value checked for false before use in scanner — prevents empty-string bypass.
* Fix: Incorrect option key quarantine_dangerous corrected to backup_originals.
* Fix: All AJAX handlers now have explicit return after wp_send_json_error() and wp_send_json_success() calls.
* Fix: $_POST values now passed through wp_unslash() before sanitization in SettingsPage, ToolsPage, and AjaxLogHandler.
* Fix: LogRepository table names backtick-quoted; get_summary_stats() now handles all severity keys including error.
* Fix: CronManager now uses constructor-injected LogRepository instead of global accessor.
* Fix: Multisite uninstall now drops database tables per-site inside the switch_to_blog() loop.
* Fix: Missing capability check added to AjaxNoticeHandler; missing return statements added to AjaxLogHandler and AjaxQuarantineHandler permission checks.

= 1.0.0 =
* Initial release
* DOM-based SVG sanitization engine
* Full threat detection (scripts, event handlers, external refs, XXE, PHP injection)
* SAFE / SUSPICIOUS / DANGEROUS threat classification
* Automatic upload-time security workflow
* Quarantine system with backup and rollback
* Bulk scanner with chunked processing
* WP-Cron background processing
* Security audit logging with retention management
* Role-based upload permissions
* SVG optimization engine
* Media Library thumbnail support
* Admin email notifications
* Gutenberg, Elementor, WooCommerce compatibility
* Multisite support
* WordPress.org coding standards compliance

== Upgrade Notice ==

= 1.0.1 =
Security release. Fixes an XXE risk in DOMDocument parsing, SVGZ validation bypass, and several AJAX permission check bypasses. Update immediately.

= 1.0.0 =
Initial release. No upgrade notices.

== Privacy Policy ==

SVG Shield does not collect, transmit, or store any data outside of your WordPress database. No data is sent to external servers. All processing occurs locally on your server.

Log entries stored in the WordPress database include: file paths, file hashes, user IDs (WordPress user IDs), timestamps, and event descriptions. These are stored for security audit purposes and can be deleted from SVG Shield → Tools.
