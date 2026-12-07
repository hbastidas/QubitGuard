"""Cryptographic adapters, secure KEM combiner, and strict multi-signature combiner.

Provides uniform KEM and signature interfaces across both classical
(`X25519`, `Ed25519`) and post-quantum (`liboqs`) algorithms, plus:
- A transcript-bound HKDF-SHA512 KEM combiner (secure as long as at least one
  KEM in the suite remains unbroken).
- Strict multi-signature generation and verification (all signatures in the
  suite must verify).
"""

import struct
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import oqs as OQS


def _len_prefixed(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data


# ---------------------------------------------------------------------------
# Unified KEM primitives (X25519 + liboqs)
# ---------------------------------------------------------------------------

def _resolve_kem_provider_name(
    algorithm: str,
    provider_algorithm: Optional[str] = None,
    *,
    allow_ephemeral: bool = False,
) -> str:
    if provider_algorithm is not None:
        return provider_algorithm
    from .suites import CipherSuiteRegistry, KEM_WIRE_VARIANTS

    if algorithm in KEM_WIRE_VARIANTS:
        resolved = CipherSuiteRegistry(
            allow_ephemeral_frodo=allow_ephemeral
        ).resolve_kem_provider(algorithm)
        if resolved is None:
            raise ValueError(f"KEM wire variant '{algorithm}' is not supported by local liboqs")
        return resolved
    return algorithm


def generate_kem_keypair(
    algorithm: str, *, provider_algorithm: Optional[str] = None
) -> Tuple[bytes, bytes]:
    """Generate a ``(private_key_bytes, public_key_bytes)`` pair for *algorithm*."""
    if algorithm == "X25519":
        priv = X25519PrivateKey.generate()
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return priv_bytes, pub_bytes

    provider = _resolve_kem_provider_name(algorithm, provider_algorithm)
    with OQS.KeyEncapsulation(provider) as kem:
        pub_bytes = kem.generate_keypair()
        priv_bytes = kem.export_secret_key()
    return priv_bytes, pub_bytes


def kem_encapsulate(
    algorithm: str,
    recipient_public_key: bytes,
    *,
    provider_algorithm: Optional[str] = None,
) -> Tuple[bytes, bytes]:
    """Encapsulate a fresh shared secret; returns ``(ciphertext, shared_secret)``."""
    if algorithm == "X25519":
        recipient_pub = X25519PublicKey.from_public_bytes(recipient_public_key)
        eph_priv = X25519PrivateKey.generate()
        shared_secret = eph_priv.exchange(recipient_pub)
        ciphertext = eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return ciphertext, shared_secret

    provider = _resolve_kem_provider_name(algorithm, provider_algorithm)
    with OQS.KeyEncapsulation(provider) as kem:
        ciphertext, shared_secret = kem.encap_secret(recipient_public_key)
    return ciphertext, shared_secret


def kem_decapsulate(
    algorithm: str,
    ciphertext: bytes,
    recipient_private_key: bytes,
    *,
    provider_algorithm: Optional[str] = None,
) -> bytes:
    """Decapsulate *ciphertext* using *recipient_private_key*; returns ``shared_secret``."""
    if algorithm == "X25519":
        priv = X25519PrivateKey.from_private_bytes(recipient_private_key)
        eph_pub = X25519PublicKey.from_public_bytes(ciphertext)
        return priv.exchange(eph_pub)

    provider = _resolve_kem_provider_name(
        algorithm, provider_algorithm, allow_ephemeral=True
    )
    with OQS.KeyEncapsulation(provider, secret_key=recipient_private_key) as kem:
        return kem.decap_secret(ciphertext)


# ---------------------------------------------------------------------------
# Transcript-bound KEM Combiner (HKDF-SHA512)
# ---------------------------------------------------------------------------

def combine_kem_secrets(
    suite_id: int,
    salt: bytes,
    kem_algorithms: Sequence[str],
    public_keys: Sequence[bytes],
    ciphertexts: Sequence[bytes],
    shared_secrets: Sequence[bytes],
    key_length: int = 32,
) -> bytes:
    """Combine multiple KEM shared secrets into a single symmetric AEAD key.

    Binds the ``suite_id``, algorithm names, public keys, and ciphertexts into
    the HKDF-SHA512 info transcript so:
    1. Breaking any subset of KEMs (while at least one remains secure) does not
       compromise the derived key.
    2. Altering the suite identifier or any KEM ciphertext/public key changes
       the derived key.
    """
    if not (
        len(kem_algorithms)
        == len(public_keys)
        == len(ciphertexts)
        == len(shared_secrets)
        and len(kem_algorithms) > 0
    ):
        raise ValueError("Mismatched or empty KEM combiner inputs")

    transcript_hasher = hashes.Hash(hashes.SHA512())
    transcript_hasher.update(b"QubitGuard-v2-KEM-Combiner")
    transcript_hasher.update(struct.pack("!H", suite_id))
    for alg, pk, ct in zip(kem_algorithms, public_keys, ciphertexts):
        transcript_hasher.update(_len_prefixed(alg.encode("utf-8")))
        transcript_hasher.update(_len_prefixed(pk))
        transcript_hasher.update(_len_prefixed(ct))
    transcript_digest = transcript_hasher.finalize()

    ikm = b"".join(_len_prefixed(ss) for ss in shared_secrets)
    return HKDF(
        algorithm=hashes.SHA512(),
        length=key_length,
        salt=salt,
        info=b"QubitGuard-v2-AEAD-Key" + transcript_digest,
    ).derive(ikm)


def hybrid_encapsulate(
    suite_id: int,
    kem_algorithms: Sequence[str],
    recipient_public_keys: Dict[str, bytes],
    salt: bytes,
    *,
    provider_map: Optional[Mapping[str, str]] = None,
) -> Tuple[List[bytes], bytes]:
    """Run all KEMs in *kem_algorithms* and combine their shared secrets."""
    ciphertexts: List[bytes] = []
    shared_secrets: List[bytes] = []
    pub_keys_ordered: List[bytes] = []

    for alg in kem_algorithms:
        if alg not in recipient_public_keys:
            raise ValueError(f"Recipient public bundle missing KEM key for '{alg}'")
        pk = recipient_public_keys[alg]
        provider = provider_map.get(alg) if provider_map is not None else None
        ct, ss = kem_encapsulate(alg, pk, provider_algorithm=provider)
        pub_keys_ordered.append(pk)
        ciphertexts.append(ct)
        shared_secrets.append(ss)

    aead_key = combine_kem_secrets(
        suite_id=suite_id,
        salt=salt,
        kem_algorithms=kem_algorithms,
        public_keys=pub_keys_ordered,
        ciphertexts=ciphertexts,
        shared_secrets=shared_secrets,
    )
    return ciphertexts, aead_key


def hybrid_decapsulate(
    suite_id: int,
    kem_algorithms: Sequence[str],
    ciphertexts: Sequence[bytes],
    recipient_private_keys: Dict[str, bytes],
    recipient_public_keys: Dict[str, bytes],
    salt: bytes,
    *,
    provider_map: Optional[Mapping[str, str]] = None,
) -> bytes:
    """Decapsulate all KEM ciphertexts and re-derive the combined AEAD key."""
    if len(kem_algorithms) != len(ciphertexts):
        raise ValueError(
            f"Expected {len(kem_algorithms)} KEM ciphertexts, got {len(ciphertexts)}"
        )

    shared_secrets: List[bytes] = []
    pub_keys_ordered: List[bytes] = []

    for alg, ct in zip(kem_algorithms, ciphertexts):
        if alg not in recipient_private_keys or alg not in recipient_public_keys:
            raise ValueError(f"Recipient identity missing KEM key pair for '{alg}'")
        provider = provider_map.get(alg) if provider_map is not None else None
        ss = kem_decapsulate(alg, ct, recipient_private_keys[alg], provider_algorithm=provider)
        shared_secrets.append(ss)
        pub_keys_ordered.append(recipient_public_keys[alg])

    return combine_kem_secrets(
        suite_id=suite_id,
        salt=salt,
        kem_algorithms=kem_algorithms,
        public_keys=pub_keys_ordered,
        ciphertexts=ciphertexts,
        shared_secrets=shared_secrets,
    )


# ---------------------------------------------------------------------------
# Unified Signature primitives (Ed25519 + liboqs) & Strict Multi-Signature
# ---------------------------------------------------------------------------

def generate_sig_keypair(algorithm: str) -> Tuple[bytes, bytes]:
    """Generate a ``(private_key_bytes, public_key_bytes)`` signing pair."""
    if algorithm == "Ed25519":
        priv = Ed25519PrivateKey.generate()
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return priv_bytes, pub_bytes

    with OQS.Signature(algorithm) as signer:
        pub_bytes = signer.generate_keypair()
        priv_bytes = signer.export_secret_key()
    return priv_bytes, pub_bytes


def sign_single(algorithm: str, message: bytes, private_key: bytes) -> bytes:
    """Sign *message* with a single signature algorithm."""
    if algorithm == "Ed25519":
        priv = Ed25519PrivateKey.from_private_bytes(private_key)
        return priv.sign(message)

    with OQS.Signature(algorithm, secret_key=private_key) as signer:
        return signer.sign(message)


def verify_single(
    algorithm: str, message: bytes, signature: bytes, public_key: bytes
) -> bool:
    """Verify a single signature; returns False on any verification error."""
    try:
        if algorithm == "Ed25519":
            pub = Ed25519PublicKey.from_public_bytes(public_key)
            pub.verify(signature, message)
            return True

        with OQS.Signature(algorithm) as verifier:
            return bool(verifier.verify(message, signature, public_key))
    except Exception:
        return False


def encode_multi_signature(signatures: Sequence[bytes]) -> bytes:
    """Serialize a list of raw signatures as ``count (1B) || [len(4B) || sig]...``."""
    parts = [struct.pack("!B", len(signatures))]
    for sig in signatures:
        parts.append(struct.pack("!I", len(sig)))
        parts.append(sig)
    return b"".join(parts)


def decode_multi_signature(sig_block: bytes) -> List[bytes]:
    """Deserialize a multi-signature block, rejecting trailing or truncated bytes."""
    if len(sig_block) < 1:
        raise ValueError("Empty signature block")
    count = sig_block[0]
    offset = 1
    signatures: List[bytes] = []
    for _ in range(count):
        if offset + 4 > len(sig_block):
            raise ValueError("Truncated signature length field")
        (sig_len,) = struct.unpack("!I", sig_block[offset : offset + 4])
        offset += 4
        if offset + sig_len > len(sig_block):
            raise ValueError("Truncated signature data")
        signatures.append(sig_block[offset : offset + sig_len])
        offset += sig_len
    if offset != len(sig_block):
        raise ValueError("Unexpected trailing bytes in signature block")
    return signatures


def multi_sign(
    sig_algorithms: Sequence[str],
    message: bytes,
    private_keys: Dict[str, bytes],
) -> bytes:
    """Sign *message* with every algorithm in *sig_algorithms*."""
    raw_sigs: List[bytes] = []
    for alg in sig_algorithms:
        if alg not in private_keys:
            raise ValueError(f"Sender identity missing signing key for '{alg}'")
        raw_sigs.append(sign_single(alg, message, private_keys[alg]))
    return encode_multi_signature(raw_sigs)


def multi_verify(
    sig_algorithms: Sequence[str],
    message: bytes,
    sig_block: bytes,
    public_keys: Dict[str, bytes],
) -> bool:
    """Strictly verify that ALL signatures in *sig_block* are valid."""
    try:
        raw_sigs = decode_multi_signature(sig_block)
    except ValueError:
        return False

    if len(raw_sigs) != len(sig_algorithms):
        return False

    all_valid = True
    for alg, sig in zip(sig_algorithms, raw_sigs):
        if alg not in public_keys:
            return False
        if not verify_single(alg, message, sig, public_keys[alg]):
            all_valid = False
    return all_valid
