# Screenshots Guide — SVG Shield

## Required Screenshots for WordPress.org

### Screenshot 1: Overview Dashboard
**Filename**: `screenshot-1.png`
**What to capture**:
- Navigate to WordPress Admin → SVG Shield
- Show the dashboard with statistics (total SVGs, events logged, warnings, blocked files)
- Ensure the Quick Actions buttons are visible
- Include the "Recently Quarantined" panel (add a test quarantine entry if needed)

### Screenshot 2: Security Scanner
**Filename**: `screenshot-2.png`
**What to capture**:
- Navigate to SVG Shield → Security Scanner
- Show the scan UI with options visible (Dry Run checkbox, Auto-remediate checkbox)
- Ideally show an in-progress scan with the progress bar visible

### Screenshot 3: Quarantine Manager
**Filename**: `screenshot-3.png`
**What to capture**:
- Navigate to SVG Shield → Quarantine
- Upload a test malicious SVG to populate the quarantine
- Show the quarantine table with Restore and Delete Permanently buttons

### Screenshot 4: Security Log
**Filename**: `screenshot-4.png`
**What to capture**:
- Navigate to SVG Shield → Logs
- Show the log table with multiple entries
- Include entries of different severity levels (INFO, WARNING, CRITICAL)
- Show the filter controls (severity dropdown, search)

### Screenshot 5: Settings
**Filename**: `screenshot-5.png`
**What to capture**:
- Navigate to SVG Shield → Settings
- Scroll to show multiple settings sections
- Show Upload Security, Automatic Scanning, and Email Notifications sections

### Screenshot 6: Upload Permissions
**Filename**: `screenshot-6.png`
**What to capture**:
- Navigate to SVG Shield → Permissions
- Show the role permission table with checkboxes
- Multiple roles visible (Administrator, Editor, Author, etc.)

### Screenshot 7: Tools
**Filename**: `screenshot-7.png`
**What to capture**:
- Navigate to SVG Shield → Tools
- Show the System Information table (PHP version, WordPress version, DOMDocument availability)
- Show the Backup Files section

## Technical Specifications

- **Format**: PNG
- **Dimensions**: 1280×800 pixels (recommended)
- **Max file size**: 10MB per screenshot
- **Color profile**: sRGB

## Plugin Icons

### Icon Requirements
- `icon-128x128.png` — 128×128 pixels
- `icon-256x256.png` — 256×256 pixels

**Design**: Shield icon with a checkmark. Use SVG Shield's color scheme (blue #135e96 on white).

## Plugin Banner

### Banner Requirements
- `banner-772x250.png` — Standard banner
- `banner-1544x500.png` — Retina banner

**Design**: Plugin name "SVG Shield" with tagline "Security-First SVG Management for WordPress". Use the shield icon. Keep it clean and professional.

## Placement in SVN

Screenshots and assets go in the `/assets/` directory in SVN (NOT in the plugin zip):

```
svg-shield/
  assets/
    screenshot-1.png
    screenshot-2.png
    ...
    icon-128x128.png
    icon-256x256.png
    banner-772x250.png
    banner-1544x500.png
```
