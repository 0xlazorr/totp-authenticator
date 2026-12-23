"""Encrypted secret storage for TOTP accounts using Argon2id and AES-256-GCM."""

import json
import os
import struct
import tempfile
from pathlib import Path
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"OTP1"
VERSION = 1
HDR_FMT = ">4sBIII"
HDR_SIZE = struct.calcsize(HDR_FMT)
SALT_LEN = 16
NONCE_LEN = 12


class StorageError(Exception):
    """Raised when encrypted TOTP storage cannot be decrypted or parsed."""


def _zeroize(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def _derive(password: str, salt: bytes, t: int, m: int, p: int) -> bytearray:
    if not (1 <= t <= 64 and 1 <= p <= 64 and 8 * p <= m <= 4 * 1024 * 1024):
        raise StorageError("Invalid KDF parameters in storage header")
    pw = bytearray(password.encode("utf-8"))
    try:
        raw = hash_secret_raw(bytes(pw), salt, t, m, p, 32, Type.ID)
        return bytearray(raw)
    finally:
        _zeroize(pw)


def save_store(
    path: str | Path,
    password: str,
    accounts: dict,
    time_cost: int = 2,
    memory_cost: int = 32768,
    parallelism: int = 2,
) -> None:
    p = Path(path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    header = struct.pack(HDR_FMT, MAGIC, VERSION, time_cost, memory_cost, parallelism)
    aad = header + salt

    key = _derive(password, salt, time_cost, memory_cost, parallelism)
    pt = bytearray(json.dumps(accounts, sort_keys=True).encode("utf-8"))
    try:
        ct = AESGCM(bytes(key)).encrypt(nonce, bytes(pt), aad)
    finally:
        _zeroize(key)
        _zeroize(pt)

    fd, tmp = tempfile.mkstemp(prefix=".otp_", dir=str(p.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(aad + nonce + ct)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
        dir_fd = os.open(str(p.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_store(path: str | Path, password: str) -> dict:
    p = Path(path)
    if not p.exists():
        return {}
    raw = p.read_bytes()
    if len(raw) < HDR_SIZE + SALT_LEN + NONCE_LEN + 16:
        raise StorageError("Corrupted TOTP store file")

    magic, ver, t, m, par = struct.unpack(HDR_FMT, raw[:HDR_SIZE])
    if magic != MAGIC or ver != VERSION:
        raise StorageError("Unrecognized TOTP store format")

    salt = raw[HDR_SIZE : HDR_SIZE + SALT_LEN]
    nonce = raw[HDR_SIZE + SALT_LEN : HDR_SIZE + SALT_LEN + NONCE_LEN]
    ct = raw[HDR_SIZE + SALT_LEN + NONCE_LEN :]
    aad = raw[: HDR_SIZE + SALT_LEN]

    key = _derive(password, salt, t, m, par)
    try:
        pt = AESGCM(bytes(key)).decrypt(nonce, ct, aad)
        data = json.loads(pt.decode("utf-8"))
    except (InvalidTag, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StorageError("Wrong password or tampered TOTP store") from exc
    finally:
        _zeroize(key)

    if not isinstance(data, dict):
        raise StorageError("Invalid TOTP store structure")
    return data
