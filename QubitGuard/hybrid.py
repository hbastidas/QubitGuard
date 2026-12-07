"""Transparent hybrid post-quantum API, unified key bundles, and v2 packet format.

Provides:
- ``PublicKeyBundle`` & ``Identity``: single-file key bundles supporting optional
  passphrase encryption (Argon2id or scrypt, with AES-256-GCM) for private keys.
- Self-describing ``v2`` packet format (``QGV2``) and detached signature format
  (``QGS2``) with full header AAD authentication and anti-downgrade multi-signing.
- ``inspect_packet``: inspects v1 and v2 packets without requiring keys.
- ``QubitGuard``: high-level crypto-agile facade where algorithm selection and
  combination happen automatically and transparently.
"""

import base64
import datetime
import hashlib
import json
import os
import re
import struct
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

import oqs as OQS
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    _HAS_ARGON2 = True
except ImportError:  # pragma: no cover - fallback for older cryptography
    _HAS_ARGON2 = False

from .combiners import (
    decode_multi_signature,
    generate_kem_keypair,
    generate_sig_keypair,
    hybrid_decapsulate,
    hybrid_encapsulate,
    multi_sign,
    multi_verify,
)
from .suites import CipherSuite, CipherSuiteRegistry


PACKET_V2_MAGIC = b"QGV2"
SIGNATURE_V2_MAGIC = b"QGS2"
PACKET_V1_VERSION = b"\x01"
KEYSTORE_AAD = b"QubitGuard-KeyStore-v2"
PUBLIC_KEY_FORMAT = "qubitguard-public-key-v2"
PRIVATE_KEY_FORMAT = "qubitguard-private-key-v2"
KEYPAIR_LOCK_FILENAME = ".qubitguard-genkeys.lock"
KEYPAIR_JOURNAL_FILENAME = ".qubitguard-rotation.json"

SALT_LEN = 32
IV_LEN = 12
TAG_LEN = 16
V1_SALT_LEN = 16
V1_KYBER512_CT_LEN = 768
VALID_INSPECT_TYPES = ("auto", "packet", "signature", "v1-signature")

_ARGON2_ITERATIONS_MIN = 1
_ARGON2_ITERATIONS_MAX = 10
_ARGON2_LANES_MIN = 1
_ARGON2_LANES_MAX = 8
_ARGON2_MEMORY_MIN = 8 * 1024
_ARGON2_MEMORY_MAX = 256 * 1024

_SCRYPT_N_MIN = 2**14
_SCRYPT_N_MAX = 2**20
_SCRYPT_R_MIN = 1
_SCRYPT_R_MAX = 16
_SCRYPT_P_MIN = 1
_SCRYPT_P_MAX = 8
_SCRYPT_MEMORY_MAX = 256 * 1024 * 1024


_PRIV_TMP_RE = re.compile(r"^\.private\.qgk\.[^/\\]+\.tmp$")
_PUB_TMP_RE = re.compile(r"^\.public\.qgk\.[^/\\]+\.tmp$")
_PRIV_BAK_RE = re.compile(r"^\.private\.qgk\.[^/\\]+\.bak$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_RESERVED_KEYPAIR_FILES = frozenset(
    {"public.qgk", "private.qgk", KEYPAIR_LOCK_FILENAME, KEYPAIR_JOURNAL_FILENAME}
)


class KeypairRotationError(RuntimeError):
    """Raised when a v2 keypair rotation journal is corrupt or unrecoverable."""


def _remove_file_quietly(path: Optional[Path]) -> None:
    if path is None:
        return
    try:
        if path.is_symlink():
            return
        path.unlink()
    except OSError:
        pass


def _validate_rotation_artifact(
    directory: Path,
    name: object,
    pattern: re.Pattern,
    role: str,
    *,
    allow_none: bool = False,
) -> Optional[Path]:
    """Validate that *name* matches the exact staging/backup filename rule for *role*."""
    if name is None:
        if allow_none:
            return None
        raise KeypairRotationError(f"Rotation journal missing required '{role}' artifact")
    if (
        not isinstance(name, str)
        or name in _RESERVED_KEYPAIR_FILES
        or Path(name).name != name
        or not pattern.match(name)
    ):
        raise KeypairRotationError(
            f"Rotation journal contains invalid '{role}' artifact name: {name!r}"
        )
    candidate = directory / name
    if candidate.is_symlink():
        raise KeypairRotationError(
            f"Rotation journal '{role}' artifact must not be a symlink: {candidate}"
        )
    return candidate


def _write_json_atomic(target: Path, data: dict, mode: int = 0o600) -> None:
    """Atomically write *data* as JSON to *target* with fsync."""
    payload = json.dumps(data, indent=2).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp"
    )
    try:
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, mode)
            except OSError:
                pass
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        _remove_file_quietly(Path(tmp_name))
        raise


@contextmanager
def keypair_lock(directory: Path):
    """Acquire a cross-platform exclusive file lock for v2 keypair updates & recovery."""
    # Keep the lock file in place so all writers/readers lock the same inode.
    # Closing the handle releases the OS lock, including when the process exits.
    with (directory / KEYPAIR_LOCK_FILENAME).open("a+b") as handle:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield


def _recover_pending_rotation_locked(directory: Path) -> bool:
    """Recover an interrupted v2 keypair rotation while holding *keypair_lock*.

    Returns True if a pending rotation journal was found and recovered.
    """
    journal_path = directory / KEYPAIR_JOURNAL_FILENAME
    if not journal_path.exists():
        return False
    if journal_path.is_symlink():
        raise KeypairRotationError(
            f"Rotation journal at {journal_path} must not be a symlink"
        )

    try:
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
        if not isinstance(journal, dict):
            raise ValueError("rotation journal is not a JSON object")
    except Exception as exc:
        raise KeypairRotationError(
            f"Corrupted keypair rotation journal at {journal_path}; "
            "resolve or remove it after verifying keypair consistency"
        ) from exc

    if journal.get("version") != 1:
        raise KeypairRotationError(
            f"Unsupported keypair rotation journal version at {journal_path}: "
            f"{journal.get('version')!r}"
        )

    had_existing_priv = journal.get("had_existing_priv")
    if not isinstance(had_existing_priv, bool):
        raise KeypairRotationError(
            f"Invalid 'had_existing_priv' flag in rotation journal at {journal_path}"
        )

    priv_tmp = _validate_rotation_artifact(
        directory, journal.get("priv_tmp"), _PRIV_TMP_RE, "priv_tmp"
    )
    pub_tmp = _validate_rotation_artifact(
        directory, journal.get("pub_tmp"), _PUB_TMP_RE, "pub_tmp"
    )
    priv_backup = _validate_rotation_artifact(
        directory,
        journal.get("priv_backup"),
        _PRIV_BAK_RE,
        "priv_backup",
        allow_none=not had_existing_priv,
    )
    if not had_existing_priv and priv_backup is not None:
        raise KeypairRotationError(
            f"Rotation journal at {journal_path} specifies 'priv_backup' with had_existing_priv=False"
        )

    original_priv_sha256 = journal.get("original_priv_sha256")
    if had_existing_priv:
        if not isinstance(original_priv_sha256, str) or not _SHA256_HEX_RE.match(
            original_priv_sha256
        ):
            raise KeypairRotationError(
                f"Rotation journal at {journal_path} missing valid 'original_priv_sha256'"
            )
    elif original_priv_sha256 is not None:
        raise KeypairRotationError(
            f"Rotation journal at {journal_path} specifies 'original_priv_sha256' with had_existing_priv=False"
        )

    artifact_paths = [p for p in (priv_tmp, pub_tmp, priv_backup) if p is not None]
    if len(set(artifact_paths)) != len(artifact_paths):
        raise KeypairRotationError(
            f"Rotation journal at {journal_path} contains duplicate artifact paths"
        )

    priv_target = directory / "private.qgk"
    priv_tmp_exists = priv_tmp.exists()
    pub_tmp_exists = pub_tmp.exists()

    if pub_tmp_exists and not priv_tmp_exists:
        # Interrupted AFTER replacing private.qgk and BEFORE replacing public.qgk.
        # Restore the prior private bundle (or confirm it is already back in place).
        if had_existing_priv:
            if priv_backup is None:
                raise KeypairRotationError(
                    f"Rotation journal at {journal_path} missing 'priv_backup'"
                )
            if priv_backup.exists():
                os.replace(priv_backup, priv_target)
            else:
                restored_ok = (
                    priv_target.exists()
                    and not priv_target.is_symlink()
                    and hashlib.sha256(priv_target.read_bytes()).hexdigest()
                    == original_priv_sha256
                )
                if not restored_ok:
                    raise KeypairRotationError(
                        f"Unresolved interrupted keypair rotation in {directory}: "
                        f"backup {priv_backup.name} is missing and live private.qgk "
                        "does not match the original private bundle"
                    )
        elif priv_target.exists() and not priv_target.is_symlink():
            priv_target.unlink()
        _remove_file_quietly(pub_tmp)
    elif not pub_tmp_exists and not priv_tmp_exists:
        # Both live files were already committed; clean up leftover backup.
        _remove_file_quietly(priv_backup)
    else:
        # Neither live file was replaced yet (priv_tmp still present).
        _remove_file_quietly(priv_tmp)
        _remove_file_quietly(pub_tmp)
        _remove_file_quietly(priv_backup)

    _remove_file_quietly(journal_path)
    return True


def _is_managed_keypair_dir(directory: Path) -> bool:
    """Return True if *directory* appears to be a locally managed v2 keypair directory."""
    return (
        (directory / KEYPAIR_LOCK_FILENAME).exists()
        or (directory / "private.qgk").exists()
    )


def recover_pending_keypair_rotation(directory: Union[str, Path]) -> bool:
    """Recover any interrupted v2 keypair rotation in a managed keypair *directory*."""
    dir_path = Path(directory)
    if not (dir_path / KEYPAIR_JOURNAL_FILENAME).exists():
        return False
    with keypair_lock(dir_path):
        return _recover_pending_rotation_locked(dir_path)


def load_managed_public_bundle(directory: Union[str, Path]) -> "PublicKeyBundle":
    """Load ``public.qgk`` from a locally managed keypair directory under the rotation lock."""
    dir_path = Path(directory)
    target = dir_path / "public.qgk"
    if (
        (dir_path / KEYPAIR_JOURNAL_FILENAME).exists()
        or (dir_path / KEYPAIR_LOCK_FILENAME).exists()
    ):
        with keypair_lock(dir_path):
            _recover_pending_rotation_locked(dir_path)
            raw_text = target.read_text(encoding="utf-8")
    else:
        raw_text = target.read_text(encoding="utf-8")
    return PublicKeyBundle.from_json(raw_text)


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _parse_int_param(params: dict, key: str) -> int:
    value = params[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Parameter '{key}' must be an integer")
    return value


def _validate_kdf_params(kdf_name: str, params: dict) -> dict:
    if not isinstance(params, dict):
        raise ValueError(f"Invalid KDF parameters for {kdf_name}")
    try:
        if kdf_name == "argon2id":
            iterations = _parse_int_param(params, "iterations")
            lanes = _parse_int_param(params, "lanes")
            memory_cost = _parse_int_param(params, "memory_cost")
            if not (_ARGON2_ITERATIONS_MIN <= iterations <= _ARGON2_ITERATIONS_MAX):
                raise ValueError("Invalid Argon2id iterations parameter")
            if not (_ARGON2_LANES_MIN <= lanes <= _ARGON2_LANES_MAX):
                raise ValueError("Invalid Argon2id lanes parameter")
            if not (_ARGON2_MEMORY_MIN <= memory_cost <= _ARGON2_MEMORY_MAX):
                raise ValueError("Invalid Argon2id memory_cost parameter")
            return {
                "iterations": iterations,
                "lanes": lanes,
                "memory_cost": memory_cost,
            }
        if kdf_name == "scrypt":
            n = _parse_int_param(params, "n")
            r = _parse_int_param(params, "r")
            p = _parse_int_param(params, "p")
            if n < _SCRYPT_N_MIN or n > _SCRYPT_N_MAX or (n & (n - 1)) != 0:
                raise ValueError("Invalid scrypt n parameter")
            if not (_SCRYPT_R_MIN <= r <= _SCRYPT_R_MAX):
                raise ValueError("Invalid scrypt r parameter")
            if not (_SCRYPT_P_MIN <= p <= _SCRYPT_P_MAX):
                raise ValueError("Invalid scrypt p parameter")
            # OpenSSL 3.0.16 allocates B (128*r*p) and V/XY (128*r*(n+2)).
            # cryptography 44.0.0 passes usize::MAX/2 as maxmem; apply our
            # tighter bundle limit before passing untrusted inputs to it.
            if 128 * r * (p + n + 2) > _SCRYPT_MEMORY_MAX:
                raise ValueError("scrypt working memory exceeds limit")
            return {"n": n, "r": r, "p": p}
    except (KeyError, TypeError, ValueError):
        raise ValueError(f"Invalid KDF parameters for {kdf_name}")
    raise ValueError(f"Unsupported keystore KDF: {kdf_name}")


def _derive_keystore_key(passphrase: str, salt: bytes, kdf_name: str, params: dict) -> bytes:
    params = _validate_kdf_params(kdf_name, params)
    password_bytes = passphrase.encode("utf-8")
    if kdf_name == "argon2id":
        if not _HAS_ARGON2:
            raise UnsupportedAlgorithm("Argon2id KDF is not available in this cryptography build")
        kdf = Argon2id(
            salt=salt,
            length=32,
            iterations=int(params["iterations"]),
            lanes=int(params["lanes"]),
            memory_cost=int(params["memory_cost"]),
        )
        return kdf.derive(password_bytes)
    if kdf_name == "scrypt":
        kdf = Scrypt(
            salt=salt,
            length=32,
            n=int(params["n"]),
            r=int(params["r"]),
            p=int(params["p"]),
        )
        return kdf.derive(password_bytes)
    raise ValueError(f"Unsupported keystore KDF: {kdf_name}")


def _encode_kem_block(ciphertexts: List[bytes]) -> bytes:
    parts = [struct.pack("!B", len(ciphertexts))]
    for ct in ciphertexts:
        parts.append(struct.pack("!I", len(ct)))
        parts.append(ct)
    return b"".join(parts)


def _decode_kem_block(data: bytes, offset: int) -> Tuple[List[bytes], int]:
    if offset + 1 > len(data):
        raise ValueError("Truncated KEM count in packet")
    count = data[offset]
    offset += 1
    ciphertexts: List[bytes] = []
    for _ in range(count):
        if offset + 4 > len(data):
            raise ValueError("Truncated KEM ciphertext length in packet")
        (ct_len,) = struct.unpack("!I", data[offset : offset + 4])
        offset += 4
        if offset + ct_len > len(data):
            raise ValueError("Truncated KEM ciphertext data in packet")
        ciphertexts.append(data[offset : offset + ct_len])
        offset += ct_len
    return ciphertexts, offset


def is_v2_key_bundle_file(path: Union[str, Path]) -> bool:
    """Return True if *path* points to a JSON v2 QubitGuard key bundle."""
    try:
        with open(path, "rb") as f:
            head = f.read(256).lstrip()
        if not head.startswith(b"{"):
            return False
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
        return isinstance(obj, dict) and obj.get("format") in (
            PUBLIC_KEY_FORMAT,
            PRIVATE_KEY_FORMAT,
        )
    except Exception:
        return False


def is_v2_packet(data: bytes) -> bool:
    """Return True if *data* begins with the v2 encrypted packet magic."""
    return len(data) >= 4 and data[:4] == PACKET_V2_MAGIC


def is_v2_signature(data: bytes) -> bool:
    """Return True if *data* begins with the v2 detached signature magic."""
    return len(data) >= 4 and data[:4] == SIGNATURE_V2_MAGIC


@dataclass
class PublicKeyBundle:
    """Shareable unified public key bundle containing all algorithms for an identity."""

    profile: str
    default_suite_id: int
    supported_suites: List[int]
    kem_public_keys: Dict[str, bytes]
    sig_public_keys: Dict[str, bytes]
    owner: str = "user"
    created_at: str = ""

    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {
            "format": PUBLIC_KEY_FORMAT,
            "version": 2,
            "profile": self.profile,
            "default_suite_id": self.default_suite_id,
            "supported_suites": list(self.supported_suites),
            "owner": self.owner,
            "created_at": self.created_at,
            "kem_public_keys": {k: _b64e(v) for k, v in self.kem_public_keys.items()},
            "sig_public_keys": {k: _b64e(v) for k, v in self.sig_public_keys.items()},
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_dict(cls, data: dict) -> "PublicKeyBundle":
        if data.get("format") != PUBLIC_KEY_FORMAT or data.get("version") != 2:
            raise ValueError("Invalid or unsupported public key bundle format")
        return cls(
            profile=data["profile"],
            default_suite_id=int(data["default_suite_id"]),
            supported_suites=[int(s) for s in data["supported_suites"]],
            kem_public_keys={k: _b64d(v) for k, v in data["kem_public_keys"].items()},
            sig_public_keys={k: _b64d(v) for k, v in data["sig_public_keys"].items()},
            owner=data.get("owner", "user"),
            created_at=data.get("created_at", ""),
        )

    @classmethod
    def from_json(cls, text: str) -> "PublicKeyBundle":
        return cls.from_dict(json.loads(text))

    def save(self, path: Union[str, Path]) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.to_json(), encoding="utf-8")
        return out

    @classmethod
    def load(cls, path: Union[str, Path]) -> "PublicKeyBundle":
        # Standalone public bundle loads are strictly read-only and never execute
        # recovery journals in potentially untrusted peer directories.
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


@dataclass
class Identity:
    """Unified user identity holding both public and private multi-algorithm keys."""

    public_bundle: PublicKeyBundle
    kem_private_keys: Dict[str, bytes]
    sig_private_keys: Dict[str, bytes]

    def _raw_private_payload(self) -> dict:
        return {
            "public_bundle": self.public_bundle.to_dict(),
            "kem_private_keys": {k: _b64e(v) for k, v in self.kem_private_keys.items()},
            "sig_private_keys": {k: _b64e(v) for k, v in self.sig_private_keys.items()},
        }

    def to_private_dict(self, passphrase: Optional[str] = None) -> dict:
        payload = self._raw_private_payload()
        if passphrase is not None:
            if passphrase == "":
                raise ValueError("Passphrase cannot be empty")
            salt = os.urandom(16)
            iv = os.urandom(IV_LEN)
            kdf_name = "argon2id"
            kdf_params = {"iterations": 3, "lanes": 2, "memory_cost": 65536}
            try:
                key = _derive_keystore_key(passphrase, salt, kdf_name, kdf_params)
            except UnsupportedAlgorithm:
                kdf_name = "scrypt"
                kdf_params = {"n": 2**15, "r": 8, "p": 1}
                key = _derive_keystore_key(passphrase, salt, kdf_name, kdf_params)
            plaintext = json.dumps(payload).encode("utf-8")
            ciphertext = AESGCM(key).encrypt(iv, plaintext, KEYSTORE_AAD)
            return {
                "format": PRIVATE_KEY_FORMAT,
                "version": 2,
                "encrypted": True,
                "kdf": kdf_name,
                "kdf_params": kdf_params,
                "salt": _b64e(salt),
                "iv": _b64e(iv),
                "ciphertext": _b64e(ciphertext),
            }

        return {
            "format": PRIVATE_KEY_FORMAT,
            "version": 2,
            "encrypted": False,
            "payload": payload,
        }

    def save_private(
        self, path: Union[str, Path], passphrase: Optional[str] = None
    ) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload_bytes = json.dumps(
            self.to_private_dict(passphrase=passphrase), indent=2
        ).encode("utf-8")

        fd, tmp_name = tempfile.mkstemp(
            dir=str(out.parent), prefix=f".{out.name}.", suffix=".tmp"
        )
        try:
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            with os.fdopen(fd, "wb") as f:
                fd = -1
                f.write(payload_bytes)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, out)
        except Exception:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return out

    def save_public(self, path: Union[str, Path]) -> Path:
        return self.public_bundle.save(path)

    @classmethod
    def from_private_dict(
        cls, data: dict, passphrase: Optional[str] = None
    ) -> "Identity":
        if data.get("format") != PRIVATE_KEY_FORMAT or data.get("version") != 2:
            raise ValueError("Invalid or unsupported private key bundle format")

        if data.get("encrypted"):
            if not passphrase:
                raise ValueError(
                    "Private key bundle is encrypted; a passphrase is required"
                )
            try:
                salt = _b64d(data["salt"])
                iv = _b64d(data["iv"])
                ciphertext = _b64d(data["ciphertext"])
                key = _derive_keystore_key(
                    passphrase, salt, data["kdf"], data["kdf_params"]
                )
                plaintext = AESGCM(key).decrypt(iv, ciphertext, KEYSTORE_AAD)
                payload = json.loads(plaintext.decode("utf-8"))
            except UnsupportedAlgorithm as exc:
                raise ValueError(f"Private key bundle KDF '{data['kdf']}' is not supported by this backend") from exc
            except Exception as exc:
                raise ValueError(
                    "Failed to decrypt private key bundle (invalid passphrase or corrupted file)"
                ) from exc
        else:
            payload = data["payload"]

        public_bundle = PublicKeyBundle.from_dict(payload["public_bundle"])
        kem_private = {k: _b64d(v) for k, v in payload["kem_private_keys"].items()}
        sig_private = {k: _b64d(v) for k, v in payload["sig_private_keys"].items()}
        return cls(
            public_bundle=public_bundle,
            kem_private_keys=kem_private,
            sig_private_keys=sig_private,
        )

    @classmethod
    def load_private(
        cls, path: Union[str, Path], passphrase: Optional[str] = None
    ) -> "Identity":
        target = Path(path)
        if target.name == "private.qgk" and (
            (target.parent / KEYPAIR_JOURNAL_FILENAME).exists()
            or (target.parent / KEYPAIR_LOCK_FILENAME).exists()
        ):
            with keypair_lock(target.parent):
                _recover_pending_rotation_locked(target.parent)
                raw_text = target.read_text(encoding="utf-8")
        else:
            raw_text = target.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        return cls.from_private_dict(data, passphrase=passphrase)


def _inspect_v1_signature(data: bytes, reg: CipherSuiteRegistry) -> dict:
    if not data:
        raise ValueError("Empty legacy v1 signature")
    if "Dilithium3" in reg._enabled_sigs:
        with OQS.Signature("Dilithium3") as sig:
            expected_len = sig.details["length_signature"]
        if len(data) != expected_len:
            raise ValueError(
                f"Invalid legacy v1 Dilithium3 signature length: "
                f"expected {expected_len} bytes, got {len(data)}"
            )
    return {
        "version": 1,
        "packet_type": "signature",
        "suite": {
            "suite_id": "v1-legacy",
            "name": "legacy-v1",
            "profile": "legacy",
            "kems": [],
            "signatures": ["Dilithium3"],
            "aead": "none",
            "kdf": "none",
            "security_level": 3,
        },
        "signature_count": 1,
        "signature_block_size": len(data),
        "total_size": len(data),
    }


def _inspect_v2_detached_signature(data: bytes, reg: CipherSuiteRegistry) -> dict:
    if len(data) < 6:
        raise ValueError("Truncated v2 detached signature")
    (suite_id,) = struct.unpack("!H", data[4:6])
    suite = reg.get_by_id(suite_id)
    sig_block = data[6:]
    sigs = decode_multi_signature(sig_block)
    if len(sigs) != len(suite.signatures):
        raise ValueError(
            f"Invalid v2 signature count: expected {len(suite.signatures)}, got {len(sigs)}"
        )
    return {
        "version": 2,
        "packet_type": "signature",
        "suite": suite.to_dict(),
        "signature_count": len(sigs),
        "signature_block_size": len(sig_block),
        "total_size": len(data),
    }


def inspect_packet(
    data: bytes,
    registry: Optional[CipherSuiteRegistry] = None,
    packet_type: str = "auto",
) -> dict:
    """Inspect a QubitGuard v1 or v2 packet/signature without decrypting or needing keys.

    Args:
        data: Raw packet or signature bytes.
        registry: Optional ``CipherSuiteRegistry`` for suite lookup.
        packet_type: One of ``"auto"``, ``"packet"``, ``"signature"``, or
            ``"v1-signature"``. Pass ``"v1-signature"`` (or ``"signature"``)
            when inspecting raw legacy v1 Dilithium3 signatures, which have
            no header magic.
    """
    ptype = (packet_type or "auto").strip().lower()
    if ptype not in VALID_INSPECT_TYPES:
        raise ValueError(
            f"Unknown packet_type '{packet_type}'. Valid types: {', '.join(VALID_INSPECT_TYPES)}"
        )

    reg = registry or CipherSuiteRegistry()

    if ptype == "v1-signature":
        return _inspect_v1_signature(data, reg)

    if ptype == "signature":
        if is_v2_signature(data):
            return _inspect_v2_detached_signature(data, reg)
        return _inspect_v1_signature(data, reg)

    if is_v2_packet(data):
        if len(data) < 4 + 2 + 1 + SALT_LEN + IV_LEN + 1:
            raise ValueError("Truncated v2 encrypted packet")
        suite_id, flags = struct.unpack("!HB", data[4:7])
        suite = reg.get_by_id(suite_id)
        offset = 7 + SALT_LEN + IV_LEN
        kem_cts, offset = _decode_kem_block(data, offset)
        if len(kem_cts) != len(suite.kems):
            raise ValueError(
                f"Invalid v2 KEM ciphertext count: expected {len(suite.kems)}, got {len(kem_cts)}"
            )
        if offset + TAG_LEN + 4 > len(data):
            raise ValueError("Truncated v2 packet body")
        offset += TAG_LEN
        (ciphertext_len,) = struct.unpack("!I", data[offset : offset + 4])
        offset += 4
        if offset + ciphertext_len + 4 > len(data):
            raise ValueError("Truncated v2 ciphertext or signature length")
        offset += ciphertext_len
        (sig_block_len,) = struct.unpack("!I", data[offset : offset + 4])
        offset += 4
        if offset + sig_block_len != len(data):
            raise ValueError("Invalid signature block length or trailing packet bytes")
        sig_block = data[offset : offset + sig_block_len]
        sigs = decode_multi_signature(sig_block)
        if len(sigs) != len(suite.signatures):
            raise ValueError(
                f"Invalid v2 signature count: expected {len(suite.signatures)}, got {len(sigs)}"
            )
        return {
            "version": 2,
            "packet_type": "encrypted",
            "flags": flags,
            "suite": suite.to_dict(),
            "kem_count": len(kem_cts),
            "kem_ciphertext_sizes": [len(ct) for ct in kem_cts],
            "ciphertext_size": ciphertext_len,
            "signature_count": len(sigs),
            "signature_block_size": sig_block_len,
            "total_size": len(data),
        }

    if ptype == "auto" and is_v2_signature(data):
        return _inspect_v2_detached_signature(data, reg)

    # Legacy v1 encrypted packet layout:
    # version(1) || salt(16) || iv(12) || kyber512_ct(768) || tag(16) || ct_len(4) || ct || sig_len(4) || sig
    v1_body_header_len = 1 + V1_SALT_LEN + IV_LEN + V1_KYBER512_CT_LEN + TAG_LEN
    if len(data) >= v1_body_header_len + 8 and data[:1] == PACKET_V1_VERSION:
        (ct_len,) = struct.unpack("!I", data[v1_body_header_len : v1_body_header_len + 4])
        sig_len_offset = v1_body_header_len + 4 + ct_len
        if sig_len_offset + 4 <= len(data):
            (sig_len,) = struct.unpack("!I", data[sig_len_offset : sig_len_offset + 4])
            if sig_len > 0 and sig_len_offset + 4 + sig_len == len(data):
                return {
                    "version": 1,
                    "packet_type": "encrypted",
                    "suite": {
                        "suite_id": "v1-legacy",
                        "name": "legacy-v1",
                        "profile": "legacy",
                        "kems": ["Kyber512"],
                        "signatures": [],  # The v1 packet does not encode the algorithm.
                        "aead": "AES-256-GCM",
                        "kdf": "HKDF-SHA256",
                        "security_level": 1,
                    },
                    "ciphertext_size": ct_len,
                    "signature_block_size": sig_len,
                    "total_size": len(data),
                }

    raise ValueError("Unrecognized QubitGuard packet or signature format")


class QubitGuard:
    """High-level crypto-agile facade with transparent multi-algorithm combinations."""

    def __init__(
        self,
        profile: str = "high",
        registry: Optional[CipherSuiteRegistry] = None,
        *,
        allow_ephemeral_frodo: bool = False,
    ):
        self.registry = registry or CipherSuiteRegistry(
            allow_ephemeral_frodo=allow_ephemeral_frodo
        )
        normalized = profile.strip().lower()
        # Validate profile early so typos fail fast. Allow signature-only environments.
        try:
            self.registry.resolve_profile(normalized)
        except RuntimeError:
            self.registry.resolve_signature_profile(normalized)
        self.profile = profile.strip().lower()

    def available_profiles(self) -> dict:
        """Return all available security profiles and their resolved algorithms."""
        return self.registry.list_available_profiles()

    def generate_identity(
        self, owner: str = "user", profile: Optional[str] = None
    ) -> Identity:
        """Generate a unified key bundle for *profile* (defaults to instance profile)."""
        target_profile = (profile or self.profile).strip().lower()
        suites = self.registry.suites_for_identity(target_profile)

        kem_priv: Dict[str, bytes] = {}
        kem_pub: Dict[str, bytes] = {}
        sig_priv: Dict[str, bytes] = {}
        sig_pub: Dict[str, bytes] = {}

        for suite in suites:
            for kem_alg in suite.kems:
                if kem_alg not in kem_pub:
                    provider_alg = self.registry.resolve_kem_provider(kem_alg)
                    priv, pub = generate_kem_keypair(
                        kem_alg, provider_algorithm=provider_alg
                    )
                    kem_priv[kem_alg] = priv
                    kem_pub[kem_alg] = pub
            for sig_alg in suite.signatures:
                if sig_alg not in sig_pub:
                    priv, pub = generate_sig_keypair(sig_alg)
                    sig_priv[sig_alg] = priv
                    sig_pub[sig_alg] = pub

        public_bundle = PublicKeyBundle(
            profile=target_profile,
            default_suite_id=suites[0].suite_id,
            supported_suites=[s.suite_id for s in suites],
            kem_public_keys=kem_pub,
            sig_public_keys=sig_pub,
            owner=owner,
        )
        return Identity(
            public_bundle=public_bundle,
            kem_private_keys=kem_priv,
            sig_private_keys=sig_priv,
        )

    def _select_suite_for_encryption(
        self,
        recipient_public: PublicKeyBundle,
        sender_identity: Identity,
        payload_size: int,
        archive: bool = False,
        profile: Optional[str] = None,
    ) -> CipherSuite:
        preferred = profile or self.profile
        allowed_ids = set(recipient_public.supported_suites) & set(
            sender_identity.public_bundle.supported_suites
        )
        return self.registry.select_compatible_suite(
            preferred_profile=preferred,
            recipient_kem_algs=recipient_public.kem_public_keys.keys(),
            sender_sig_algs=sender_identity.sig_private_keys.keys(),
            payload_size=payload_size,
            archive=archive,
            allowed_suite_ids=allowed_ids,
        )

    def encrypt(
        self,
        data: bytes,
        recipient_public: PublicKeyBundle,
        sender_identity: Identity,
        archive: bool = False,
        profile: Optional[str] = None,
    ) -> bytes:
        """Encrypt and multi-sign *data* using an automatically selected hybrid suite."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        data_bytes = bytes(data)

        suite = self._select_suite_for_encryption(
            recipient_public=recipient_public,
            sender_identity=sender_identity,
            payload_size=len(data_bytes),
            archive=archive,
            profile=profile,
        )

        salt = os.urandom(SALT_LEN)
        iv = os.urandom(IV_LEN)
        flags = 0

        kem_cts, aead_key = hybrid_encapsulate(
            suite_id=suite.suite_id,
            kem_algorithms=suite.kems,
            recipient_public_keys=recipient_public.kem_public_keys,
            salt=salt,
            provider_map=self.registry.kem_provider_map(suite),
        )
        kem_block = _encode_kem_block(kem_cts)

        # Authenticate the complete header (version, suite_id, flags, salt, iv, KEM ciphertexts)
        # as AES-GCM AAD to prevent metadata tampering and downgrade attacks.
        header = (
            PACKET_V2_MAGIC
            + struct.pack("!HB", suite.suite_id, flags)
            + salt
            + iv
            + kem_block
        )

        ct_with_tag = AESGCM(aead_key).encrypt(iv, data_bytes, header)
        ciphertext = ct_with_tag[:-TAG_LEN]
        tag = ct_with_tag[-TAG_LEN:]

        header_and_body = (
            header + tag + struct.pack("!I", len(ciphertext)) + ciphertext
        )
        sig_block = multi_sign(
            sig_algorithms=suite.signatures,
            message=header_and_body,
            private_keys=sender_identity.sig_private_keys,
        )

        return header_and_body + struct.pack("!I", len(sig_block)) + sig_block

    def decrypt(
        self,
        packet: bytes,
        recipient_identity: Identity,
        sender_public: PublicKeyBundle,
    ) -> bytes:
        """Automatically detect the suite from *packet*, verify all signatures, and decrypt."""
        if not is_v2_packet(packet):
            raise ValueError(
                "Expected a QubitGuard v2 packet (use CryptoManager.decrypt_data for legacy v1)"
            )

        min_header = 4 + 2 + 1 + SALT_LEN + IV_LEN + 1
        if len(packet) < min_header:
            raise ValueError("Truncated v2 packet header")

        suite_id, _flags = struct.unpack("!HB", packet[4:7])
        suite = self.registry.get_by_id(suite_id)
        if not self.registry.is_suite_supported(suite, for_decryption=True):
            raise ValueError(
                f"Cipher suite '{suite.name}' (0x{suite_id:04x}) is not supported locally"
            )
        if suite_id not in recipient_identity.public_bundle.supported_suites:
            raise ValueError(
                f"Cipher suite '{suite.name}' (0x{suite_id:04x}) is not permitted by recipient key policy"
            )
        if suite_id not in sender_public.supported_suites:
            raise ValueError(
                f"Cipher suite '{suite.name}' (0x{suite_id:04x}) is not permitted by sender key policy"
            )

        salt_start = 7
        iv_start = salt_start + SALT_LEN
        kem_start = iv_start + IV_LEN
        salt = packet[salt_start:iv_start]
        iv = packet[iv_start:kem_start]

        kem_cts, offset = _decode_kem_block(packet, kem_start)
        header = packet[:offset]

        if offset + TAG_LEN + 4 > len(packet):
            raise ValueError("Truncated v2 packet tag or ciphertext length")
        tag = packet[offset : offset + TAG_LEN]
        offset += TAG_LEN

        (ciphertext_len,) = struct.unpack("!I", packet[offset : offset + 4])
        offset += 4
        if offset + ciphertext_len + 4 > len(packet):
            raise ValueError("Truncated v2 ciphertext or signature length")
        ciphertext = packet[offset : offset + ciphertext_len]
        offset += ciphertext_len

        header_and_body = packet[:offset]

        (sig_block_len,) = struct.unpack("!I", packet[offset : offset + 4])
        offset += 4
        if offset + sig_block_len != len(packet):
            raise ValueError("Invalid signature block length or trailing packet bytes")
        sig_block = packet[offset : offset + sig_block_len]

        # 1. Verify ALL signatures over the complete header + ciphertext BEFORE decapsulation.
        if not multi_verify(
            sig_algorithms=suite.signatures,
            message=header_and_body,
            sig_block=sig_block,
            public_keys=sender_public.sig_public_keys,
        ):
            raise ValueError(
                "Multi-signature verification failed: packet tampered, downgraded, or untrusted sender"
            )

        # 2. Decapsulate all KEMs and combine secrets via transcript-bound HKDF-SHA512.
        aead_key = hybrid_decapsulate(
            suite_id=suite.suite_id,
            kem_algorithms=suite.kems,
            ciphertexts=kem_cts,
            recipient_private_keys=recipient_identity.kem_private_keys,
            recipient_public_keys=recipient_identity.public_bundle.kem_public_keys,
            salt=salt,
            provider_map=self.registry.kem_provider_map(suite, for_decryption=True),
        )

        # 3. Decrypt and verify AES-256-GCM tag + header AAD.
        try:
            return AESGCM(aead_key).decrypt(iv, ciphertext + tag, header)
        except Exception as exc:
            raise ValueError(
                "Authenticated decryption failed: ciphertext or header tampered"
            ) from exc

    def sign(
        self,
        data: bytes,
        sender_identity: Identity,
        profile: Optional[str] = None,
    ) -> bytes:
        """Create a self-describing v2 detached multi-signature for *data*."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        data_bytes = bytes(data)

        suite: Optional[CipherSuite] = None
        allowed_sender_suites = set(sender_identity.public_bundle.supported_suites)
        normalized_profile = profile.strip().lower() if profile is not None else None
        if normalized_profile is not None and normalized_profile != "auto":
            suite = self.registry.resolve_signature_profile(
                normalized_profile,
                allowed_suite_ids=allowed_sender_suites,
                sender_sig_algs=sender_identity.sig_private_keys,
            )
        else:
            # Prefer default suite of the identity if permitted and supported;
            # otherwise match the first permitted suite with available keys.
            try:
                default_suite = self.registry.get_by_id(
                    sender_identity.public_bundle.default_suite_id
                )
                if (
                    default_suite.suite_id in allowed_sender_suites
                    and self.registry.is_signature_suite_supported(default_suite)
                    and set(default_suite.signatures).issubset(
                        sender_identity.sig_private_keys.keys()
                    )
                ):
                    suite = default_suite
            except ValueError:
                pass
            if suite is None:
                for sid in sender_identity.public_bundle.supported_suites:
                    try:
                        cand = self.registry.get_by_id(sid)
                    except ValueError:
                        continue
                    if self.registry.is_signature_suite_supported(cand) and set(
                        cand.signatures
                    ).issubset(sender_identity.sig_private_keys.keys()):
                        suite = cand
                        break
            if suite is None:
                raise ValueError("No supported signing suite available in sender identity")

        prefix = SIGNATURE_V2_MAGIC + struct.pack("!H", suite.suite_id)
        sig_block = multi_sign(
            sig_algorithms=suite.signatures,
            message=prefix + data_bytes,
            private_keys=sender_identity.sig_private_keys,
        )
        return prefix + sig_block

    def verify(
        self,
        data: bytes,
        signature: bytes,
        sender_public: PublicKeyBundle,
    ) -> bool:
        """Verify a self-describing v2 detached multi-signature against *sender_public*."""
        if not is_v2_signature(signature) or len(signature) < 6:
            return False
        try:
            (suite_id,) = struct.unpack("!H", signature[4:6])
            suite = self.registry.get_by_id(suite_id)
            if not self.registry.is_signature_suite_supported(suite):
                return False
            if suite_id not in sender_public.supported_suites:
                return False
            prefix = signature[:6]
            sig_block = signature[6:]
            return multi_verify(
                sig_algorithms=suite.signatures,
                message=prefix + bytes(data),
                sig_block=sig_block,
                public_keys=sender_public.sig_public_keys,
            )
        except Exception:
            return False

    def inspect(self, packet: bytes, packet_type: str = "auto") -> dict:
        """Inspect packet/signature metadata without decrypting."""
        return inspect_packet(packet, registry=self.registry, packet_type=packet_type)
