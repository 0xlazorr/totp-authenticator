"""HOTP (RFC 4226) and TOTP (RFC 6238) implementation from scratch."""

import base64
import binascii
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, unquote, urlparse

ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


class VerificationStatus(Enum):
    """Explicit outcome of TOTP verification."""

    VALID = "valid"
    REPLAYED = "replayed"
    CLOCK_DRIFT = "clock_drift"
    INVALID = "invalid"


@dataclass(frozen=True)
class VerificationResult:
    status: VerificationStatus
    counter: int | None = None
    drift_seconds: int | None = None


def decode_base32(secret: str) -> bytes:
    """Decode a Base32 secret, tolerating lowercase, spaces, hyphens, and missing padding."""
    cleaned = secret.strip().replace(" ", "").replace("-", "").upper()
    if not cleaned:
        raise ValueError("Base32 secret must not be empty")

    # If explicit padding exists, validate it; otherwise add required RFC 4648 padding.
    if "=" in cleaned:
        if len(cleaned) % 8 != 0:
            raise ValueError("Malformed Base32 padding")
        padded = cleaned
    else:
        if len(cleaned) % 8 in (1, 3, 6):
            raise ValueError("Invalid Base32 secret length")
        pad_len = (-len(cleaned)) % 8
        padded = cleaned + ("=" * pad_len)

    try:
        return base64.b32decode(padded, casefold=False)
    except binascii.Error as exc:
        raise ValueError(f"Invalid Base32 secret: {exc}") from exc


def validate_totp_params(digits: int, period: int, algorithm: str) -> str:
    """Validate TOTP parameters and return the normalized uppercase algorithm name."""
    if not isinstance(digits, int) or isinstance(digits, bool) or not (6 <= digits <= 10):
        raise ValueError("Digits must be between 6 and 10")
    if not isinstance(period, int) or isinstance(period, bool) or period <= 0:
        raise ValueError("Period must be positive")
    algo = algorithm.upper()
    if algo not in ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    return algo


def hotp(secret: bytes, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    """Compute an HOTP code per RFC 4226."""
    if not secret:
        raise ValueError("Secret must not be empty")
    if counter < 0 or counter >= (1 << 64):
        raise ValueError("Counter must fit in an unsigned 64-bit integer")
    if not (6 <= digits <= 10):
        raise ValueError("Digits must be between 6 and 10")

    hash_fn = ALGORITHMS.get(algorithm.upper())
    if hash_fn is None:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

    msg = struct.pack(">Q", counter)
    digest = hmac.new(secret, msg, hash_fn).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def totp(
    secret: bytes,
    timestamp: float | None = None,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
) -> str:
    """Compute a TOTP code per RFC 6238."""
    if period <= 0:
        raise ValueError("Period must be positive")
    ts = time.time() if timestamp is None else timestamp
    if ts < 0:
        raise ValueError("Timestamp must be non-negative")
    counter = int(ts // period)
    return hotp(secret, counter, digits=digits, algorithm=algorithm)


def verify(
    secret: bytes,
    code: str,
    timestamp: float | None = None,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
    window: int = 1,
    last_counter: int | None = None,
) -> tuple[bool, int | None]:
    """Verify a TOTP code within +/- window steps without early exit, enforcing replay protection.

    Returns (is_valid, matched_counter).
    """
    if period <= 0 or window < 0:
        raise ValueError("Invalid period or window")
    ts = time.time() if timestamp is None else timestamp
    if ts < 0:
        raise ValueError("Timestamp must be non-negative")
    current_counter = int(ts // period)
    candidate_code = code.strip()

    matched_counter: int | None = None
    best_distance = window + 1

    for delta in range(-window, window + 1):
        candidate_counter = current_counter + delta
        if candidate_counter < 0:
            continue
        expected = hotp(secret, candidate_counter, digits=digits, algorithm=algorithm)
        is_match = hmac.compare_digest(candidate_code, expected)
        not_replayed = last_counter is None or candidate_counter > last_counter
        if is_match and not_replayed and abs(delta) < best_distance:
            matched_counter = candidate_counter
            best_distance = abs(delta)

    return (matched_counter is not None), matched_counter


def detect_clock_drift(
    secret: bytes,
    code: str,
    timestamp: float | None = None,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
    max_steps: int = 10,
    window: int = 1,
) -> int | None:
    """Diagnostic helper: return estimated clock offset in seconds outside +/- window steps."""
    if period <= 0:
        raise ValueError("Period must be positive")
    if window < 0:
        raise ValueError("Window must be non-negative")
    if max_steps < 1:
        raise ValueError("max_steps must be at least 1")
    ts = time.time() if timestamp is None else timestamp
    if ts < 0:
        raise ValueError("Timestamp must be non-negative")

    current_counter = int(ts // period)
    candidate_code = code.strip()
    for step in range(window + 1, max_steps + 1):
        for sign in (-1, 1):
            delta = sign * step
            c = current_counter + delta
            if c >= 0 and hmac.compare_digest(
                candidate_code, hotp(secret, c, digits=digits, algorithm=algorithm)
            ):
                return delta * period
    return None


def verify_detailed(
    secret: bytes,
    code: str,
    timestamp: float | None = None,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
    window: int = 1,
    last_counter: int | None = None,
    max_drift_steps: int = 10,
) -> VerificationResult:
    """Verify a TOTP code and classify rejections accurately as replay, clock drift, or invalid."""
    if period <= 0 or window < 0:
        raise ValueError("Invalid period or window")
    if max_drift_steps < 1:
        raise ValueError("max_drift_steps must be at least 1")
    ts = time.time() if timestamp is None else timestamp
    if ts < 0:
        raise ValueError("Timestamp must be non-negative")

    current_counter = int(ts // period)
    candidate_code = code.strip()

    matched_counter: int | None = None
    best_distance = window + 1
    replayed_match = False

    for delta in range(-window, window + 1):
        candidate_counter = current_counter + delta
        if candidate_counter < 0:
            continue
        expected = hotp(secret, candidate_counter, digits=digits, algorithm=algorithm)
        is_match = hmac.compare_digest(candidate_code, expected)
        if is_match:
            if last_counter is not None and candidate_counter <= last_counter:
                replayed_match = True
            elif abs(delta) < best_distance:
                matched_counter = candidate_counter
                best_distance = abs(delta)

    if matched_counter is not None:
        return VerificationResult(VerificationStatus.VALID, counter=matched_counter)
    if replayed_match:
        return VerificationResult(VerificationStatus.REPLAYED)

    drift = detect_clock_drift(
        secret,
        candidate_code,
        timestamp=ts,
        period=period,
        digits=digits,
        algorithm=algorithm,
        max_steps=max_drift_steps,
        window=window,
    )
    if drift is not None:
        return VerificationResult(VerificationStatus.CLOCK_DRIFT, drift_seconds=drift)
    return VerificationResult(VerificationStatus.INVALID)


def parse_otpauth_uri(uri: str) -> dict:
    """Parse and validate an otpauth://totp/... URI into its components."""
    parsed = urlparse(uri.strip())
    if parsed.scheme != "otpauth" or parsed.netloc.lower() != "totp":
        raise ValueError("Only otpauth://totp/ URIs are supported")

    label = unquote(parsed.path.lstrip("/"))
    if ":" in label:
        issuer_prefix, account = label.split(":", 1)
    else:
        issuer_prefix, account = "", label

    qs = parse_qs(parsed.query)
    secret = qs.get("secret", [None])[0]
    if not secret:
        raise ValueError("Missing 'secret' parameter in otpauth URI")

    decode_base32(secret)  # Validate Base32 encoding immediately
    algorithm = qs.get("algorithm", ["SHA1"])[0].upper()
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unsupported algorithm in URI: {algorithm}")

    try:
        digits = int(qs.get("digits", ["6"])[0])
        period = int(qs.get("period", ["30"])[0])
    except ValueError as exc:
        raise ValueError("Invalid integer for digits or period in otpauth URI") from exc

    if not (6 <= digits <= 10) or period <= 0:
        raise ValueError("Invalid digits or period in otpauth URI")

    return {
        "issuer": qs.get("issuer", [issuer_prefix])[0].strip(),
        "account": account.strip(),
        "secret": secret.strip(),
        "algorithm": algorithm,
        "digits": digits,
        "period": period,
    }
