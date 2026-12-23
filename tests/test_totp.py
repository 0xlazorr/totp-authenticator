"""Tests for HOTP/TOTP authenticator and encrypted secret storage."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from otp import decode_base32, detect_clock_drift, hotp, parse_otpauth_uri, totp, verify
from storage import StorageError, load_store, save_store


def test_rfc4226_hotp_vectors():
    secret = b"12345678901234567890"
    expected = [
        "755224", "287082", "359152", "969429", "338314",
        "254676", "287922", "162583", "399871", "520489",
    ]
    for counter, exp in enumerate(expected):
        assert hotp(secret, counter) == exp


def test_rfc6238_totp_vectors_all_algorithms():
    # RFC 6238 Appendix B test secrets for SHA1 (20B), SHA256 (32B), SHA512 (64B)
    s1 = b"12345678901234567890"
    s256 = b"12345678901234567890123456789012"
    s512 = b"1234567890123456789012345678901234567890123456789012345678901234"
    assert totp(s1, timestamp=59, period=30, digits=8, algorithm="SHA1") == "94287082"
    assert totp(s256, timestamp=59, period=30, digits=8, algorithm="SHA256") == "46119246"
    assert totp(s512, timestamp=59, period=30, digits=8, algorithm="SHA512") == "90693936"


def test_base32_flexible_decode_and_invalid_padding():
    raw = decode_base32("jbsw y3dp-ehpk 3pxp")
    assert raw == decode_base32("JBSWY3DPEHPK3PXP")
    # 15 chars unpadded vs 16 chars padded with '='
    assert decode_base32("jbswy3dpehpk3px") == decode_base32("JBSWY3DPEHPK3PX=")

    with pytest.raises(ValueError):
        decode_base32("JBSWY3DPEHPK3PXP====")
    with pytest.raises(ValueError):
        decode_base32("")


def test_verify_window_replay_and_clock_drift():
    secret = b"12345678901234567890"
    now = 1_700_000_000.0
    code_30s_ago = totp(secret, timestamp=now - 30)
    code_3m_ago = totp(secret, timestamp=now - 180)

    ok, matched = verify(secret, code_30s_ago, timestamp=now, window=1)
    assert ok is True
    assert matched is not None

    # Replay with same or older counter must fail
    ok_replay, _ = verify(secret, code_30s_ago, timestamp=now, window=1, last_counter=matched)
    assert ok_replay is False

    # 3 minutes ago is outside +/- 1 window, but detected by clock drift helper (-180s)
    ok_old, _ = verify(secret, code_3m_ago, timestamp=now, window=1)
    assert ok_old is False
    assert detect_clock_drift(secret, code_3m_ago, timestamp=now) == -180


def test_parse_otpauth_uri():
    uri = "otpauth://totp/Example:%20alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=6&period=30"
    info = parse_otpauth_uri(uri)
    assert info["issuer"] == "Example"
    assert info["account"] == "alice@example.com"
    assert info["secret"] == "JBSWY3DPEHPK3PXP"
    assert info["algorithm"] == "SHA256"
    assert info["digits"] == 6
    assert info["period"] == 30


def test_encrypted_storage_roundtrip_and_tamper(tmp_path: Path):
    spath = tmp_path / "secrets.enc"
    accounts = {"github": {"secret": "JBSWY3DPEHPK3PXP", "digits": 6, "period": 30, "algorithm": "SHA1", "last_counter": 42}}
    save_store(spath, "pw123", accounts, time_cost=1, memory_cost=8192, parallelism=1)

    loaded = load_store(spath, "pw123")
    assert loaded["github"]["last_counter"] == 42

    with pytest.raises(StorageError):
        load_store(spath, "wrong")
