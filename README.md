# totp-authenticator

RFC 4226 HOTP and RFC 6238 TOTP authenticator with encrypted account storage.

## Architecture

Implements dynamic-truncation HOTP and time-step TOTP across SHA-1, SHA-256, and SHA-512, flexible Base32 decoding, otpauth:// URI import, clock-drift offset diagnostics, and Argon2id + AES-256-GCM account persistence with counter-based replay rejection.

## Usage & Verification

```bash
python cli.py import 'otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example'
pytest -q tests/test_totp.py
```
