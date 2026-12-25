"""Tests for HOTP/TOTP authenticator and encrypted secret storage."""

import io
import os
import stat
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cli as cli_mod
from cli import main as cli_main
from otp import (
    VerificationStatus,
    decode_base32,
    detect_clock_drift,
    hotp,
    parse_otpauth_uri,
    totp,
    verify,
    verify_detailed,
)
from storage import (
    HDR_FMT,
    HDR_SIZE,
    KdfParams,
    MAGIC,
    MAX_MEMORY_COST_KIB,
    MAX_PARALLELISM,
    MAX_TIME_COST,
    VERSION,
    StorageError,
    load_store,
    load_store_with_params,
    save_store,
)

FAST_KDF = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)
CUSTOM_KDF = KdfParams(time_cost=2, memory_cost=16384, parallelism=2)


def test_rfc4226_hotp_vectors():
    secret = b"12345678901234567890"
    expected = [
        "755224", "287082", "359152", "969429", "338314",
        "254676", "287922", "162583", "399871", "520489",
    ]
    for counter, exp in enumerate(expected):
        assert hotp(secret, counter) == exp


def test_rfc6238_totp_vectors_all_algorithms():
    s1 = b"12345678901234567890"
    s256 = b"12345678901234567890123456789012"
    s512 = b"1234567890123456789012345678901234567890123456789012345678901234"
    assert totp(s1, timestamp=59, period=30, digits=8, algorithm="SHA1") == "94287082"
    assert totp(s256, timestamp=59, period=30, digits=8, algorithm="SHA256") == "46119246"
    assert totp(s512, timestamp=59, period=30, digits=8, algorithm="SHA512") == "90693936"


def test_base32_flexible_decode_and_invalid_padding():
    raw = decode_base32("jbsw y3dp-ehpk 3pxp")
    assert raw == decode_base32("JBSWY3DPEHPK3PXP")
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

    # detect_clock_drift starts at window + 1, so +/-1 step is NOT falsely reported as drift
    assert detect_clock_drift(secret, code_30s_ago, timestamp=now, window=1) is None

    # verify_detailed classifies replay accurately as REPLAYED, not CLOCK_DRIFT
    res_replay = verify_detailed(secret, code_30s_ago, timestamp=now, window=1, last_counter=matched)
    assert res_replay.status is VerificationStatus.REPLAYED
    assert res_replay.drift_seconds is None

    # 3 minutes ago is outside +/- 1 window and reported as CLOCK_DRIFT (-180s)
    ok_old, _ = verify(secret, code_3m_ago, timestamp=now, window=1)
    assert ok_old is False
    assert detect_clock_drift(secret, code_3m_ago, timestamp=now, window=1) == -180
    res_drift = verify_detailed(secret, code_3m_ago, timestamp=now, window=1)
    assert res_drift.status is VerificationStatus.CLOCK_DRIFT
    assert res_drift.drift_seconds == -180

    # Completely invalid code
    res_inv = verify_detailed(secret, "000000", timestamp=now, window=1)
    assert res_inv.status is VerificationStatus.INVALID


def test_verify_and_drift_parameter_validation():
    secret = b"12345678901234567890"
    with pytest.raises(ValueError, match="non-negative"):
        verify(secret, "123456", timestamp=-1.0)
    with pytest.raises(ValueError, match="non-negative"):
        detect_clock_drift(secret, "123456", timestamp=-5.0)
    with pytest.raises(ValueError, match="Period"):
        detect_clock_drift(secret, "123456", timestamp=100.0, period=0)
    with pytest.raises(ValueError, match="max_steps"):
        detect_clock_drift(secret, "123456", timestamp=100.0, max_steps=0)
    with pytest.raises(ValueError, match="Window"):
        detect_clock_drift(secret, "123456", timestamp=100.0, window=-1)


def test_parse_otpauth_uri_valid_and_invalid():
    uri = "otpauth://totp/Example:%20alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=6&period=30"
    info = parse_otpauth_uri(uri)
    assert info["issuer"] == "Example"
    assert info["account"] == "alice@example.com"
    assert info["secret"] == "JBSWY3DPEHPK3PXP"
    assert info["algorithm"] == "SHA256"
    assert info["digits"] == 6
    assert info["period"] == 30

    bad_uris = [
        "https://example.com/totp?secret=JBSWY3DPEHPK3PXP",  # wrong scheme
        "otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP",  # hotp unsupported
        "otpauth://totp/Example:alice?issuer=Example",  # missing secret
        "otpauth://totp/Example:alice?secret=NOT!BASE32",  # invalid base32
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",  # unsupported algo
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=4",  # digits < 6
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=12",  # digits > 10
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=abc",  # non-int digits
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=0",  # period <= 0
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=-30",  # negative period
    ]
    for bad in bad_uris:
        with pytest.raises(ValueError):
            parse_otpauth_uri(bad)


def test_encrypted_storage_roundtrip_permissions_tamper_and_missing(tmp_path: Path):
    spath = tmp_path / "secrets.enc"

    # Missing store raises FileNotFoundError by default, returns {} only when allow_missing=True
    with pytest.raises(FileNotFoundError):
        load_store(spath, "pw123")
    assert load_store(spath, "pw123", allow_missing=True) == {}

    accounts = {
        "github": {
            "secret": "JBSWY3DPEHPK3PXP",
            "digits": 6,
            "period": 30,
            "algorithm": "SHA1",
            "last_counter": 42,
        }
    }
    save_store(spath, "pw123", accounts, params=CUSTOM_KDF)

    # Strict 0600 file permissions
    assert stat.S_IMODE(spath.stat().st_mode) == 0o600

    loaded, loaded_kdf = load_store_with_params(spath, "pw123")
    assert loaded["github"]["last_counter"] == 42
    assert loaded_kdf == CUSTOM_KDF

    # Wrong password
    with pytest.raises(StorageError):
        load_store(spath, "wrong")

    orig = spath.read_bytes()

    # Ciphertext tampering
    ct_tamp = bytearray(orig)
    ct_tamp[-1] ^= 0xFF
    spath.write_bytes(bytes(ct_tamp))
    with pytest.raises(StorageError):
        load_store(spath, "pw123")

    # Header / AAD tampering (flip bit in salt)
    aad_tamp = bytearray(orig)
    aad_tamp[HDR_SIZE] ^= 0x01
    spath.write_bytes(bytes(aad_tamp))
    with pytest.raises(StorageError):
        load_store(spath, "pw123")


def test_storage_kdf_validation_dos_bounds_and_fd_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    spath = tmp_path / "kdf.enc"

    # Invalid KDF params rejected BEFORE struct.pack (e.g. negative values)
    with pytest.raises(StorageError):
        save_store(spath, "pw", {}, time_cost=-1, memory_cost=8192, parallelism=1)
    with pytest.raises(StorageError):
        save_store(spath, "pw", {}, time_cost=MAX_TIME_COST + 1, memory_cost=8192, parallelism=1)
    with pytest.raises(StorageError):
        save_store(spath, "pw", {}, time_cost=1, memory_cost=MAX_MEMORY_COST_KIB + 1, parallelism=1)
    with pytest.raises(StorageError):
        save_store(spath, "pw", {}, time_cost=1, memory_cost=8192, parallelism=MAX_PARALLELISM + 1)

    # Tightened DoS decode cap on crafted header
    save_store(spath, "pw", {}, params=FAST_KDF)
    raw = bytearray(spath.read_bytes())
    raw[:HDR_SIZE] = struct.pack(HDR_FMT, MAGIC, VERSION, MAX_TIME_COST + 1, 8192, 1)
    spath.write_bytes(bytes(raw))
    with pytest.raises(StorageError, match="time_cost"):
        load_store(spath, "pw")

    # fd leak cleanup when fchmod fails
    closed_fds: list[int] = []
    real_close = os.close

    def track_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    monkeypatch.setattr(os, "fchmod", lambda fd, mode: (_ for _ in ()).throw(OSError("boom")))
    monkeypatch.setattr(os, "close", track_close)

    with pytest.raises(OSError, match="boom"):
        save_store(tmp_path / "leak.enc", "pw", {}, params=FAST_KDF)
    assert len(closed_fds) == 1
    assert list(tmp_path.glob(".otp_*")) == []


def test_storage_wraps_argon2_hashing_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from argon2.exceptions import HashingError
    import storage as storage_mod

    monkeypatch.setattr(
        storage_mod,
        "hash_secret_raw",
        lambda *args, **kwargs: (_ for _ in ()).throw(HashingError("kdf failure")),
    )
    with pytest.raises(StorageError, match="Argon2 key derivation failed"):
        save_store(tmp_path / "err.enc", "pw", {}, params=FAST_KDF)


def test_cli_full_workflow_validation_stdin_uri_replay_and_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    spath = tmp_path / "cli_totp.enc"

    # Missing store fails cleanly on read commands
    assert cli_main(["--store", str(spath), "list"], prompt_fn=lambda _: "pw") == 1
    assert "not found" in capsys.readouterr().err

    # Invalid add parameters rejected immediately
    assert cli_main(["--store", str(spath), "add", "acc", "--algorithm", "MD5"], prompt_fn=lambda _: "pw") == 1
    assert "Unsupported algorithm" in capsys.readouterr().err
    assert cli_main(["--store", str(spath), "add", "acc", "--digits", "5"], prompt_fn=lambda _: "pw") == 1
    assert "Digits" in capsys.readouterr().err
    assert cli_main(["--store", str(spath), "add", "acc", "--period", "0"], prompt_fn=lambda _: "pw") == 1
    assert "Period" in capsys.readouterr().err

    # Pre-seed store with CUSTOM_KDF to verify KDF preservation across CLI writes
    save_store(spath, "pw", {}, params=CUSTOM_KDF)

    # import rejects empty alias when URI has no label and no --name
    rc = cli_main(
        ["--store", str(spath), "import", "otpauth://totp/?secret=JBSWY3DPEHPK3PXP"],
        prompt_fn=lambda _: "pw",
    )
    assert rc == 1
    assert "alias must not be empty" in capsys.readouterr().err

    # add with --uri - reading from stdin (non-tty)
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example\n"),
    )
    rc = cli_main(
        ["--store", str(spath), "add", "github", "--uri", "-"],
        prompt_fn=lambda _: "pw",
    )
    assert rc == 0
    assert "Saved account 'github'" in capsys.readouterr().out

    # Verify CUSTOM_KDF was preserved
    _, kdf_after_add = load_store_with_params(spath, "pw")
    assert kdf_after_add == CUSTOM_KDF

    # import with explicit --name
    rc = cli_main(
        ["--store", str(spath), "import", "otpauth://totp/?secret=JBSWY3DPEHPK3PXP", "--name", "corp"],
        prompt_fn=lambda _: "pw",
    )
    assert rc == 0
    assert "Imported 'corp':" in capsys.readouterr().out

    # list
    assert cli_main(["--store", str(spath), "list"], prompt_fn=lambda _: "pw") == 0
    assert capsys.readouterr().out.splitlines() == ["corp", "github"]

    # Freeze time for deterministic code / verify / replay / drift checks
    fixed_now = 1_700_000_000.0
    monkeypatch.setattr("otp.time.time", lambda: fixed_now)
    sec_bytes = decode_base32("JBSWY3DPEHPK3PXP")

    # code
    assert cli_main(["--store", str(spath), "code", "github"], prompt_fn=lambda _: "pw") == 0
    current_code = capsys.readouterr().out.strip()
    assert current_code == totp(sec_bytes, timestamp=fixed_now)

    # First verify succeeds and persists last_counter preserving CUSTOM_KDF
    assert cli_main(["--store", str(spath), "verify", "github", current_code], prompt_fn=lambda _: "pw") == 0
    assert "VALID" in capsys.readouterr().out
    _, kdf_after_ver = load_store_with_params(spath, "pw")
    assert kdf_after_ver == CUSTOM_KDF

    # Replaying the exact same code reports replay rejection, NOT clock drift
    assert cli_main(["--store", str(spath), "verify", "github", current_code], prompt_fn=lambda _: "pw") == 1
    err = capsys.readouterr().err
    assert "replay" in err.lower()
    assert "clock offset" not in err.lower()

    # Replaying code from -30s (within window) also reports replay rejection, NOT -30s drift
    prev_code = totp(sec_bytes, timestamp=fixed_now - 30)
    assert cli_main(["--store", str(spath), "verify", "github", prev_code], prompt_fn=lambda _: "pw") == 1
    err_prev = capsys.readouterr().err
    assert "replay" in err_prev.lower()
    assert "clock offset" not in err_prev.lower()

    # Code from 180s ago reports clock drift accurately
    drift_code = totp(sec_bytes, timestamp=fixed_now - 180)
    assert cli_main(["--store", str(spath), "verify", "github", drift_code], prompt_fn=lambda _: "pw") == 1
    assert "-180s" in capsys.readouterr().err
