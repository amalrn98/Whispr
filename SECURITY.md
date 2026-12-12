# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| 3.x | Supported (default encode and decode) |
| 2.x | Supported (decode and optional legacy encode) |
| 1.x | Decode only |

Images created by Whispr 1.x and 2.x can still be decoded by 3.x. New images default to the 3.x authenticated format.

## Reporting a Vulnerability

If you discover a security vulnerability in Whispr, please do not disclose it publicly in issues or discussions.

Instead, please report it via:

1. **GitHub Security Advisories (Preferred)**: Open a private advisory report directly in the repository Security tab.
2. **Discord**: Reach out directly to **@mythicavalon on Discord**.

Please include a description of the issue, reproduction steps, and potential impact. We will review and respond as quickly as possible.

## Scope and Known Limitations

Whispr is an educational and privacy tool, not a covert communication system. These are known design properties, not vulnerabilities:

- Even with Format v3 key-scattered LSB embedding, statistical steganalysis can still detect that an image carries hidden data.
- When passwordless mode is allowed by policy, a message saved without a passphrase uses a public default key, so anyone using Whispr can read it. Enable **Require passphrase** in Security Policy to disallow passwordless operation.
- Any lossy transformation (JPEG conversion, resizing, screenshots, most messaging apps) destroys hidden LSB data.
- Unsigned payloads do not authenticate the sender; use ECDSA P-256 signing and verify public key fingerprints out-of-band when sender authentication is required.

For full cryptographic details, see [docs/ENTERPRISE_SECURITY.md](docs/ENTERPRISE_SECURITY.md).
