# Multisite Guide — SVG Shield

## Overview

SVG Shield fully supports WordPress Multisite installations (subdirectory and subdomain networks).

## Network Activation

When SVG Shield is **network-activated**:

1. Database tables are created for **every site** in the network
2. Quarantine and backup directories are created per-site under their respective uploads folders
3. Settings are **site-specific** (each site configures independently)
4. Logs are **site-specific** (each site has its own log)

## Site-Level Activation

SVG Shield can also be activated on individual sites within a network without network-activation. This is useful for:
- Testing on a staging subsite before rolling out network-wide
- Allowing some sites to opt out

## Per-Site Configuration

Each site in the network configures SVG Shield independently:
- Upload permissions (which roles can upload SVGs per site)
- Security settings (block dangerous, sanitize, etc.)
- Notification email (each site admin can have their own alerts)

## Directory Structure on Multisite

```
wp-content/
  uploads/
    sites/
      1/  (main site)
        svg-shield-quarantine/
          .htaccess
          index.php
        svg-shield-backups/
          .htaccess
          index.php
      2/  (subsite 2)
        svg-shield-quarantine/
        svg-shield-backups/
      3/  (subsite 3)
        svg-shield-quarantine/
        svg-shield-backups/
```

## Adding New Sites

When a new site is added to the network, SVG Shield does **not** automatically create tables or directories for it. To initialize a new site:

1. Activate SVG Shield on the site (or deactivate/reactivate network-wide)
2. SVG Shield's activation hook will create the required structures

## Network Admin Visibility

Currently, SVG Shield does not provide a network-admin dashboard. Each site's SVG Shield dashboard is accessible only from that site's admin.

## WP-Cron on Multisite

Scheduled scans run per-site. Each site has its own cron schedule. On high-traffic multisite installations, consider staggering scan schedules to avoid simultaneous processing across all sites.

## Recommendations for Multisite

1. **Network-activate** for consistent security across all sites
2. Set scan schedule to **weekly** on large networks
3. Restrict SVG uploads to **administrators only** on user-generated content sites
4. Monitor the quarantine across all sites periodically
