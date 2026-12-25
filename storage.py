"""Encrypted secret storage for TOTP accounts using Argon2id and AES-256-GCM."""

from dataclasses import dataclass
import json
import os
import struct
import tempfile
from pathlib import Path
from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"OTP1"
VERSION = 1
HDR_FMT = ">4sBIII"
HDR_SIZE = struct.calcsize(HDR_FMT)
SALT_LEN = 16
NONCE_LEN = 12

MIN_TIME_COST = 1
MAX_TIME_COST = 16
MIN_PARALLELISM = 1
MAX_PARALLELISM = 16
MAX_MEMORY_COST_KIB = 512 * 1024  # 512 MiB pre-auth DoS cap


class StorageError(Exception):
    """Raised when encrypted TOTP storage cannot be decrypted or parsed."""


@dataclass(frozen=True)
class KdfParams:
    time_cost: int = 2
    memory_cost: int = 32768
    parallelism: int = 2

    def validate(self) -> None:
        for name, val in (
            ("time_cost", self.time_cost),
            ("memory_cost", self.memory_cost),
            ("parallelism", self.parallelism),
        ):
            if not isinstance(val, int) or isinstance(val, bool):
                raise StorageError(f"Invalid KDF parameter {name}: {val!r}")
        if not (MIN_TIME_COST <= self.time_cost <= MAX_TIME_COST):
            raise StorageError(f"Invalid KDF time_cost: {self.time_cost}")
        if not (MIN_PARALLELISM <= self.parallelism <= MAX_PARALLELISM):
            raise StorageError(f"Invalid KDF parallelism: {self.parallelism}")
        if not (8 * self.parallelism <= self.memory_cost <= MAX_MEMORY_COST_KIB):
            raise StorageError(f"Invalid KDF memory_cost: {self.memory_cost}")


def _zeroize(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def _derive(password: str, salt: bytes, params: KdfParams) -> bytearray:
    params.validate()
    pw = bytearray(password.encode("utf-8"))
    try:
        raw = hash_secret_raw(
            bytes(pw),
            salt,
            params.time_cost,
            params.memory_cost,
            params.parallelism,
            32,
            Type.ID,
        )
        return bytearray(raw)
    except HashingError as exc:
        raise StorageError(f"Argon2 key derivation failed: {exc}") from exc
    finally:
        _zeroize(pw)


def save_store(
    path: str | Path,
    password: str,
    accounts: dict,
    time_cost: int = 2,
    memory_cost: int = 32768,
    parallelism: int = 2,
    *,
    params: KdfParams | None = None,
) -> None:
    kdf = params or KdfParams(
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    kdf.validate()

    p = Path(path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    header = struct.pack(
        HDR_FMT, MAGIC, VERSION, kdf.time_cost, kdf.memory_cost, kdf.parallelism
    )
    aad = header + salt

    key = _derive(password, salt, kdf)
    pt = bytearray(json.dumps(accounts, sort_keys=True).encode("utf-8"))
    try:
        ct = AESGCM(bytes(key)).encrypt(nonce, bytes(pt), aad)
    finally:
        _zeroize(key)
        _zeroize(pt)

    fd, tmp = tempfile.mkstemp(prefix=".otp_", dir=str(p.parent))
    try:
        os.fchmod(fd, 0o600)
        f = os.fdopen(fd, "wb")
        fd = -1
        with f:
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
        if fd != -1:
            os.close(fd)
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_store_with_params(
    path: str | Path,
    password: str,
    *,
    allow_missing: bool = False,
) -> tuple[dict, KdfParams | None]:
    p = Path(path)
    if not p.exists():
        if allow_missing:
            return {}, None
        raise FileNotFoundError(f"TOTP store not found: {p}")

    raw = p.read_bytes()
    if len(raw) < HDR_SIZE + SALT_LEN + NONCE_LEN + 16:
        raise StorageError("Corrupted TOTP store file")

    magic, ver, t, m, par = struct.unpack(HDR_FMT, raw[:HDR_SIZE])
    if magic != MAGIC or ver != VERSION:
        raise StorageError("Unrecognized TOTP store format")

    kdf = KdfParams(time_cost=t, memory_cost=m, parallelism=par)
    kdf.validate()

    salt = raw[HDR_SIZE : HDR_SIZE + SALT_LEN]
    nonce = raw[HDR_SIZE + SALT_LEN : HDR_SIZE + SALT_LEN + NONCE_LEN]
    ct = raw[HDR_SIZE + SALT_LEN + NONCE_LEN :]
    aad = raw[: HDR_SIZE + SALT_LEN]

    key = _derive(password, salt, kdf)
    pt_buf = bytearray()
    try:
        pt = AESGCM(bytes(key)).decrypt(nonce, ct, aad)
        pt_buf.extend(pt)
        data = json.loads(pt_buf.decode("utf-8"))
    except (InvalidTag, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StorageError("Wrong password or tampered TOTP store") from exc
    finally:
        _zeroize(key)
        _zeroize(pt_buf)

    if not isinstance(data, dict):
        raise StorageError("Invalid TOTP store structure")
    return data, kdf


def load_store(
    path: str | Path,
    password: str,
    *,
    allow_missing: bool = False,
) -> dict:
    data, _ = load_store_with_params(path, password, allow_missing=allow_missing)
    return data
