# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| < 0.2.0 | No        |

## Reporting a Vulnerability

If you discover a security bypass, secret-redaction flaw, or concurrency bug in PhenoGuard, **do not open a public issue**.

Please report it privately using GitHub's **Security** tab -> **Advisories** -> **Report a vulnerability** in this repository. Include:
- A minimal reproducible payload or test case
- Expected vs. actual interception behavior
- Affected Python version

## Security Scope & Threat Model

**In Scope:**
- Pre-execution blocking of sensitive file access, directory traversal (including URL-encoded and null-byte bypasses), and destructive shell/SQL commands
- Thread-safe API spend-cap enforcement and consecutive retry-loop circuit breaking
- Pre-log and post-execution secret detection/redaction

**Out of Scope:**
- OS-level kernel sandboxing, container isolation, or preventing malicious code inside an already-approved tool implementation