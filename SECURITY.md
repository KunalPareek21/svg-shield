# Security Policy — SVG Shield

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | ✅ Active support  |

## Reporting a Vulnerability

**Please do not report security vulnerabilities via GitHub Issues.**

If you discover a security vulnerability in SVG Shield, please disclose it responsibly:

1. **Email**: security@[your-domain].com
2. **Subject**: `[SVG Shield] Security Vulnerability Report`
3. **Include**:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact assessment
   - Suggested fix (if known)

We will acknowledge receipt within **48 hours** and provide a detailed response within **7 days**.

## Security Design

SVG Shield is a security plugin. Its design embodies:

### Defense in Depth

1. **Pre-upload validation**: MIME type, extension, content sniffing
2. **Capability check**: Role-based permission enforcement
3. **DOM-based scanning**: PHP DOMDocument, not regex
4. **Whitelist sanitization**: Only permitted elements/attributes pass
5. **Quarantine isolation**: Dangerous files are inaccessible via HTTP
6. **Audit logging**: Full tamper-evident event log

### Attack Surface

SVG Shield processes untrusted SVG content (user uploads). The key security boundary is:

- **Input**: Untrusted SVG file bytes from browser upload
- **Processing**: Server-side PHP, no eval(), no shell exec()
- **Output**: Sanitized SVG content written back to uploads directory

### Known Limitations

- SVG files with valid XML but visually exploitative content (CSS-based data exfiltration via images) may pass sanitization. This is a known limitation of static analysis.
- Very large SVG files (>5MB) may cause PHP memory pressure. The file size limit is configurable.

## Security Hardening Recommendations

When deploying SVG Shield on high-security sites:

1. Limit SVG uploads to **administrators only** (Settings → Permissions)
2. Enable **block dangerous files** (default: on)
3. Enable **backup originals** (default: on)
4. Set **log retention** to a value that meets your compliance requirements
5. Enable **admin email alerts** for dangerous file detections
6. Run **weekly scheduled scans** on the existing library
7. Review the quarantine regularly

## Responsible Disclosure Hall of Fame

We thank the following researchers for responsible disclosure:

*(None yet — be the first!)*
