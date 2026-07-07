# Troubleshooting Guide — SVG Shield

## Common Issues

---

### SVG uploads are being rejected even for safe files

**Symptoms**: Valid SVG files from Figma, Illustrator, or Sketch are blocked.

**Causes and Solutions**:

1. **File contains editor metadata that triggers detection**
   - Enable "Sanitize on Upload" in Settings — the sanitizer will clean editor metadata and allow the file
   - Or pre-clean the SVG in your design tool before uploading

2. **File has external URL references** (e.g. Google Fonts in `<style>`)
   - The sanitizer removes external references; enable sanitization
   - Or remove external `@import` rules from the SVG before uploading

3. **File contains `<style>` block with inline CSS**
   - `<style>` is classified as a dangerous element
   - Convert inline styles to presentation attributes, or let the sanitizer process the file

4. **Dry Run Mode is enabled**
   - Check Settings → Advanced and confirm "Dry Run Mode" is OFF for production

---

### Media Library does not show SVG thumbnails

**Solutions**:

1. Go to **SVG Shield → Settings → Advanced** and ensure "Show SVG Thumbnails" is enabled
2. Clear your browser cache
3. If using a caching plugin, clear the plugin cache
4. Check that the SVG file is accessible: navigate directly to the SVG URL

---

### Bulk scan is not completing / seems stuck

**Causes**:

1. **PHP execution timeout on shared hosting**
   - The scanner processes files in 10-file chunks
   - If chunks are timing out, the background cron job should continue processing
   - Check SVG Shield → Logs for any error entries

2. **No WP-Cron running**
   - Many shared hosts disable WP-Cron by default
   - Add `define('DISABLE_WP_CRON', false);` to `wp-config.php`
   - Or set up a real cron job: `*/5 * * * * wget -q -O - https://yoursite.com/wp-cron.php?doing_wp_cron`

3. **Memory limit**
   - Large SVG files may require more PHP memory
   - Add `define('WP_MEMORY_LIMIT', '256M');` to `wp-config.php`

---

### Quarantined files cannot be restored

**Symptoms**: Restore button shows an error.

**Causes**:

1. **Original path is outside uploads directory**
   - SVG Shield only restores files to the WordPress uploads directory for security

2. **Original directory no longer exists**
   - The year/month upload subdirectory may have been deleted
   - SVG Shield will attempt to recreate it; if it fails, manually create the directory

3. **File system permissions**
   - The uploads directory must be writable: `chmod 755 wp-content/uploads`

---

### Error: "DOMDocument not available"

**Cause**: PHP was compiled without the DOM extension.

**Solution**: This is extremely rare on modern PHP installs. Contact your host to enable the `php-xml` package:

```bash
# On Ubuntu/Debian:
apt-get install php-xml

# On CentOS/RHEL:
yum install php-xml
```

---

### Admin email alerts are not being received

1. Verify WordPress can send email: install **WP Mail SMTP** and test
2. Check the admin email in Settings → General
3. Check SVG Shield → Settings → Email Notifications
4. Check your spam folder — security alerts may trigger spam filters

---

### "Insufficient permissions" error during scan

All security operations require the `manage_options` capability (administrators only).
Regular editors/authors cannot run bulk scans or manage quarantine.

---

## Multisite Specific Issues

### Plugin activated but not working on subsites

1. If network-activated: tables should be created for each site
2. If site-activated: activate on each subsite individually
3. Check that the uploads directory for each subsite is writable

### Quarantine path conflicts on multisite

Each subsite has its own uploads directory and quarantine folder:
`wp-content/uploads/sites/{blog_id}/svg-shield-quarantine/`

---

## Debug Mode

To enable verbose logging for troubleshooting:

1. Add to `wp-config.php`:
   ```php
   define('WP_DEBUG', true);
   define('WP_DEBUG_LOG', true);
   ```

2. Check `wp-content/debug.log` for PHP errors

3. SVG Shield logs all operations to the database — check **SVG Shield → Logs** with "All Severities" filter

---

## Getting Help

1. Check the [WordPress.org support forum](https://wordpress.org/support/plugin/svg-shield/)
2. Review [GitHub Issues](https://github.com/svg-shield/svg-shield/issues)
3. Read the [SECURITY.md](../SECURITY.md) for security-specific guidance
