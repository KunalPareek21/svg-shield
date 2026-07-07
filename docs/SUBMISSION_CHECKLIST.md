# WordPress.org Submission Checklist — SVG Shield

Use this checklist before submitting to the WordPress Plugin Directory.

## Pre-Submission Requirements

### Plugin Header
- [x] `Plugin Name:` present
- [x] `Plugin URI:` present
- [x] `Description:` present (under 150 chars)
- [x] `Version:` present
- [x] `Requires at least:` set to 6.0
- [x] `Requires PHP:` set to 8.0
- [x] `Author:` present
- [x] `License:` set to GPL-2.0-or-later
- [x] `Text Domain:` set to `svg-shield`
- [x] `Domain Path:` set to `/languages`

### readme.txt
- [x] `=== Plugin Name ===` header present
- [x] `Contributors:` list present
- [x] `Tags:` (max 5 per guideline)
- [x] `Requires at least:` present
- [x] `Tested up to:` present (update before each release)
- [x] `Stable tag:` matches plugin version
- [x] `License:` present
- [x] `== Description ==` section present and informative
- [x] `== Installation ==` section present
- [x] `== Frequently Asked Questions ==` section present
- [x] `== Screenshots ==` section present
- [x] `== Changelog ==` section present
- [x] `== Upgrade Notice ==` section present

### Security Requirements
- [x] No use of `eval()`
- [x] No inline SQL without `$wpdb->prepare()`
- [x] All output escaped (`esc_html()`, `esc_attr()`, `esc_url()`)
- [x] All input sanitized (`sanitize_text_field()`, `absint()`, etc.)
- [x] Nonce verification on all form submissions
- [x] Nonce verification on all AJAX requests
- [x] Capability checks on all admin operations (`current_user_can()`)
- [x] Direct file access prevented (`defined('ABSPATH') || exit`)
- [x] No hard-coded credentials

### Code Quality
- [x] WordPress Coding Standards compliance (PHPCS)
- [x] No deprecated functions
- [x] No PHP short open tags `<?`
- [x] Proper internationalization (`__()`, `_e()`, `sprintf()` patterns)
- [x] No `var_dump()`, `print_r()`, `die()` in production code
- [x] Activation/deactivation/uninstall hooks registered
- [x] Database operations use `$wpdb` (no direct MySQL calls)

### Prefix Requirements
- [x] Functions prefixed: `svg_shield_`
- [x] Classes in namespace: `SVGShield\`
- [x] Options prefixed: `svg_shield_`
- [x] Hooks prefixed: `svg_shield_`
- [x] Database tables prefixed: `{prefix}svg_shield_`

### File Structure
- [x] `svg-shield.php` (main plugin file)
- [x] `readme.txt` (WordPress.org format)
- [x] `uninstall.php` (clean removal)
- [x] `LICENSE` (GPL-2.0)
- [x] No compiled assets without source
- [x] No development files in release (vendor/, node_modules/, .git/)

### Compatibility
- [x] Tested on WordPress 6.0+
- [x] Tested on PHP 8.0, 8.1, 8.2
- [x] No use of deprecated PHP functions
- [x] No conflicts with core WordPress functions

### Asset Requirements
- [x] Screenshots ready (1280×800 PNG recommended)
- [x] Plugin icon ready (256×256 and 128×128 PNG)
- [x] Banner ready (1544×500 and 772×250 PNG)

## Before Each Release

- [ ] Update `Stable tag:` in `readme.txt`
- [ ] Update `Version:` in `svg-shield.php`
- [ ] Update `Tested up to:` to current WordPress version
- [ ] Add changelog entry in `readme.txt`
- [ ] Add changelog entry in `CHANGELOG.md`
- [ ] Run `composer ci` (PHPCS + PHPStan + tests)
- [ ] Test on local WordPress install
- [ ] Test activation / deactivation / deletion
- [ ] Test on multisite
- [ ] Tag release in git: `git tag v1.x.x`
- [ ] Push tag to trigger SVN deploy workflow

## SVN Structure (WordPress.org)

```
svg-shield/
  trunk/          ← Current development code
  tags/
    1.0.0/        ← Released versions
    1.0.1/
  assets/
    banner-1544x500.png
    banner-772x250.png
    icon-256x256.png
    icon-128x128.png
    screenshot-1.png
    screenshot-2.png
    ...
```

## Support Forum Preparation

Before going public:
- [ ] Review FAQ in readme.txt covers top likely questions
- [ ] Troubleshooting doc is complete
- [ ] SECURITY.md is complete and contact is reachable
