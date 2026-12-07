"""Crypto-agile cipher suite registry and intelligent profile selection.

Defines multi-family hybrid post-quantum suites that combine independent
mathematical assumptions (classical ECC + structured lattices + unstructured
lattices / code-based / hash-based signatures) and dynamically resolves them
against the mechanisms enabled in the local ``liboqs`` installation.
"""

from dataclasses import dataclass, replace
from typing import Dict, Iterable, Mapping, Optional, Sequence, Set, Tuple
import oqs as OQS


CLASSICAL_KEMS = frozenset({"X25519"})
CLASSICAL_SIGS = frozenset({"Ed25519"})

# Threshold (in bytes) above which the "auto" selector upgrades to paranoid
# multi-family protection since PQ key/signature overhead becomes negligible.
AUTO_PARANOID_PAYLOAD_THRESHOLD = 64 * 1024  # 64 KiB

# FrodoKEM-1344 wire ciphertext lengths distinguish the unsalted (ephemeral)
# variant (liboqs <= 0.15 "FrodoKEM-1344-*", liboqs >= 0.16 "eFrodoKEM-1344-*")
# from the salted variant introduced under "FrodoKEM-1344-*" in liboqs 0.16.0.
FRODO_1344_UNSALTED_CT_LEN = 21632
FRODO_1344_SALTED_CT_LEN = 21696

# Maps canonical QubitGuard wire/transcript KEM names to:
#   (candidate_liboqs_provider_names, expected_ciphertext_length)
KEM_WIRE_VARIANTS: Dict[str, Tuple[Tuple[str, ...], int]] = {
    "FrodoKEM-1344-SHAKE": (
        ("eFrodoKEM-1344-SHAKE", "FrodoKEM-1344-SHAKE"),
        FRODO_1344_UNSALTED_CT_LEN,
    ),
    "FrodoKEM-1344-AES": (
        ("eFrodoKEM-1344-AES", "FrodoKEM-1344-AES"),
        FRODO_1344_UNSALTED_CT_LEN,
    ),
    "FrodoKEM-1344-SHAKE-salted": (
        ("FrodoKEM-1344-SHAKE",),
        FRODO_1344_SALTED_CT_LEN,
    ),
    "FrodoKEM-1344-AES-salted": (
        ("FrodoKEM-1344-AES",),
        FRODO_1344_SALTED_CT_LEN,
    ),
}


@dataclass(frozen=True)
class CipherSuite:
    """Immutable specification of a hybrid multi-algorithm cipher suite."""

    suite_id: int
    name: str
    profile: str
    kems: Tuple[str, ...]
    signatures: Tuple[str, ...]
    aead: str = "AES-256-GCM"
    kdf: str = "HKDF-SHA512"
    security_level: int = 5
    description: str = ""

    @property
    def pq_kems(self) -> Tuple[str, ...]:
        return tuple(k for k in self.kems if k not in CLASSICAL_KEMS)

    @property
    def pq_signatures(self) -> Tuple[str, ...]:
        return tuple(s for s in self.signatures if s not in CLASSICAL_SIGS)

    def to_dict(self) -> dict:
        return {
            "suite_id": f"0x{self.suite_id:04x}",
            "suite_id_int": self.suite_id,
            "name": self.name,
            "profile": self.profile,
            "kems": list(self.kems),
            "signatures": list(self.signatures),
            "aead": self.aead,
            "kdf": self.kdf,
            "security_level": self.security_level,
            "description": self.description,
        }


# Built-in suites with stable numeric identifiers embedded in v2 packet headers.
SUITE_BALANCED = CipherSuite(
    suite_id=0x0101,
    name="balanced-v2",
    profile="balanced",
    kems=("X25519", "ML-KEM-768"),
    signatures=("Ed25519", "ML-DSA-65"),
    security_level=3,
    description="Fast NIST Level 3 hybrid (X25519 + ML-KEM-768, Ed25519 + ML-DSA-65)",
)

SUITE_HIGH = CipherSuite(
    suite_id=0x0102,
    name="high-v2",
    profile="high",
    kems=("X25519", "ML-KEM-1024"),
    signatures=("Ed25519", "ML-DSA-87"),
    security_level=5,
    description="NIST Level 5 / CNSA 2.0 hybrid (X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87)",
)

SUITE_PARANOID = CipherSuite(
    suite_id=0x0103,
    name="paranoid-v2",
    profile="paranoid",
    kems=("X25519", "ML-KEM-1024", "FrodoKEM-1344-SHAKE"),
    signatures=("Ed25519", "SPHINCS+-SHA2-256f-simple"),
    security_level=5,
    description=(
        "Multi-family defense-in-depth: ECC + structured lattice + unstructured lattice "
        "KEM and hash-based SPHINCS+ signature"
    ),
)

SUITE_PARANOID_ARCHIVE = CipherSuite(
    suite_id=0x0104,
    name="paranoid-archive-v2",
    profile="paranoid-archive",
    kems=("X25519", "ML-KEM-1024", "Classic-McEliece-6960119f"),
    signatures=("Ed25519", "SPHINCS+-SHAKE-256s-simple"),
    security_level=5,
    description=(
        "Long-term archival multi-family suite: ECC + ML-KEM-1024 + Classic McEliece "
        "(code-based) and compact hash-based SPHINCS+ signature"
    ),
)

# Fallbacks that preserve equal or stronger post-quantum guarantees when a
# specific liboqs build omits one variant (never silently downgrades to classical-only).
SUITE_BALANCED_FALLBACK = CipherSuite(
    suite_id=0x0111,
    name="balanced-legacy-pqc-v2",
    profile="balanced",
    kems=("X25519", "Kyber768"),
    signatures=("Ed25519", "Dilithium3"),
    security_level=3,
    description="NIST Level 3 hybrid fallback (X25519 + Kyber768, Ed25519 + Dilithium3)",
)

SUITE_HIGH_FALLBACK = CipherSuite(
    suite_id=0x0112,
    name="high-legacy-pqc-v2",
    profile="high",
    kems=("X25519", "Kyber1024"),
    signatures=("Ed25519", "Dilithium5"),
    security_level=5,
    description="NIST Level 5 hybrid fallback (X25519 + Kyber1024, Ed25519 + Dilithium5)",
)

SUITE_PARANOID_FALLBACK = CipherSuite(
    suite_id=0x0113,
    name="paranoid-aes-v2",
    profile="paranoid",
    kems=("X25519", "ML-KEM-1024", "FrodoKEM-1344-AES"),
    signatures=("Ed25519", "SPHINCS+-SHAKE-256f-simple"),
    security_level=5,
    description=(
        "Multi-family fallback: ECC + ML-KEM-1024 + FrodoKEM-1344-AES "
        "and hash-based SPHINCS+ signature"
    ),
)

# SLH-DSA variants have distinct wire IDs from their SPHINCS+ counterparts.
# Unsalted (21,632 B) and salted (21,696 B) FrodoKEM wire formats also carry
# distinct suite IDs so liboqs 0.15 and 0.16 peers never negotiate incompatible
# ciphertexts under a shared suite ID.
SUITE_PARANOID_SLH_DSA = replace(
    SUITE_PARANOID, suite_id=0x0123, name="paranoid-slh-dsa-v2",
    signatures=("Ed25519", "SLH_DSA_PURE_SHA2_256F"),
    description=SUITE_PARANOID.description.replace("SPHINCS+", "SLH-DSA"),
)
SUITE_PARANOID_ARCHIVE_SLH_DSA = replace(
    SUITE_PARANOID_ARCHIVE, suite_id=0x0124, name="paranoid-archive-slh-dsa-v2",
    signatures=("Ed25519", "SLH_DSA_PURE_SHAKE_256S"),
    description=SUITE_PARANOID_ARCHIVE.description.replace("SPHINCS+", "SLH-DSA"),
)
SUITE_PARANOID_FALLBACK_SLH_DSA = replace(
    SUITE_PARANOID_FALLBACK, suite_id=0x0133, name="paranoid-aes-slh-dsa-v2",
    signatures=("Ed25519", "SLH_DSA_PURE_SHAKE_256F"),
    description=SUITE_PARANOID_FALLBACK.description.replace("SPHINCS+", "SLH-DSA"),
)
SUITE_PARANOID_SALTED_SLH_DSA = replace(
    SUITE_PARANOID_SLH_DSA,
    suite_id=0x0143,
    name="paranoid-salted-slh-dsa-v2",
    kems=("X25519", "ML-KEM-1024", "FrodoKEM-1344-SHAKE-salted"),
    description=(
        "Multi-family defense-in-depth (salted FrodoKEM + SLH-DSA): ECC + "
        "ML-KEM-1024 + salted FrodoKEM-1344-SHAKE KEM and hash-based SLH-DSA signature"
    ),
)
SUITE_PARANOID_FALLBACK_SALTED_SLH_DSA = replace(
    SUITE_PARANOID_FALLBACK_SLH_DSA,
    suite_id=0x0153,
    name="paranoid-aes-salted-slh-dsa-v2",
    kems=("X25519", "ML-KEM-1024", "FrodoKEM-1344-AES-salted"),
    description=(
        "Multi-family fallback (salted FrodoKEM-AES + SLH-DSA): ECC + "
        "ML-KEM-1024 + salted FrodoKEM-1344-AES KEM and hash-based SLH-DSA signature"
    ),
)

ALL_SUITES: Tuple[CipherSuite, ...] = (
    SUITE_BALANCED,
    SUITE_HIGH,
    SUITE_PARANOID,
    SUITE_PARANOID_ARCHIVE,
    SUITE_BALANCED_FALLBACK,
    SUITE_HIGH_FALLBACK,
    SUITE_PARANOID_FALLBACK,
    SUITE_PARANOID_SLH_DSA,
    SUITE_PARANOID_ARCHIVE_SLH_DSA,
    SUITE_PARANOID_FALLBACK_SLH_DSA,
    SUITE_PARANOID_SALTED_SLH_DSA,
    SUITE_PARANOID_FALLBACK_SALTED_SLH_DSA,
)

PROFILE_CANDIDATES = {
    "balanced": (SUITE_BALANCED, SUITE_BALANCED_FALLBACK),
    "high": (SUITE_HIGH, SUITE_HIGH_FALLBACK),
    "paranoid": (
        SUITE_PARANOID_SALTED_SLH_DSA,
        SUITE_PARANOID,
        SUITE_PARANOID_SLH_DSA,
        SUITE_PARANOID_FALLBACK_SALTED_SLH_DSA,
        SUITE_PARANOID_FALLBACK,
        SUITE_PARANOID_FALLBACK_SLH_DSA,
        SUITE_PARANOID_ARCHIVE_SLH_DSA,
        SUITE_PARANOID_ARCHIVE,
    ),
    "paranoid-archive": (
        SUITE_PARANOID_ARCHIVE,
        SUITE_PARANOID_ARCHIVE_SLH_DSA,
    ),
}

VALID_PROFILES = ("balanced", "high", "paranoid", "paranoid-archive", "auto")


class CipherSuiteRegistry:
    """Discovers locally enabled liboqs mechanisms and resolves security profiles."""

    def __init__(
        self,
        enabled_kems: Optional[Iterable[str]] = None,
        enabled_sigs: Optional[Iterable[str]] = None,
        suites: Sequence[CipherSuite] = ALL_SUITES,
        kem_ciphertext_lengths: Optional[Mapping[str, int]] = None,
        *,
        allow_ephemeral_frodo: bool = False,
    ):
        self._using_live_kems = enabled_kems is None
        self._enabled_kems: Set[str] = set(
            enabled_kems if enabled_kems is not None else OQS.get_enabled_kem_mechanisms()
        )
        self._enabled_sigs: Set[str] = set(
            enabled_sigs if enabled_sigs is not None else OQS.get_enabled_sig_mechanisms()
        )
        self._explicit_kem_ct_lengths: Optional[Dict[str, int]] = (
            dict(kem_ciphertext_lengths) if kem_ciphertext_lengths is not None else None
        )
        self._allow_ephemeral_frodo = bool(allow_ephemeral_frodo)
        self._kem_ct_len_cache: Dict[str, int] = {}
        self._suites_by_id = {s.suite_id: s for s in suites}

    def _get_provider_ciphertext_length(self, provider_name: str) -> Optional[int]:
        if self._explicit_kem_ct_lengths is not None:
            if provider_name in self._explicit_kem_ct_lengths:
                return self._explicit_kem_ct_lengths[provider_name]
            if provider_name.startswith("eFrodoKEM-1344-"):
                return FRODO_1344_UNSALTED_CT_LEN
            return None
        if provider_name in self._kem_ct_len_cache:
            return self._kem_ct_len_cache[provider_name]

        ct_len: Optional[int] = None
        if self._using_live_kems:
            try:
                with OQS.KeyEncapsulation(provider_name) as kem:
                    ct_len = int(kem.details["length_ciphertext"])
            except Exception:
                return None
        else:
            if provider_name.startswith("eFrodoKEM-1344-"):
                ct_len = FRODO_1344_UNSALTED_CT_LEN
            elif provider_name in ("FrodoKEM-1344-SHAKE", "FrodoKEM-1344-AES"):
                if f"e{provider_name}" in self._enabled_kems:
                    ct_len = FRODO_1344_SALTED_CT_LEN
                else:
                    try:
                        with OQS.KeyEncapsulation(provider_name) as kem:
                            ct_len = int(kem.details["length_ciphertext"])
                    except Exception:
                        # Never infer or cache unsalted length for an ambiguous
                        # FrodoKEM provider when probing fails; retry later.
                        return None

        if ct_len is not None:
            self._kem_ct_len_cache[provider_name] = ct_len
        return ct_len

    def resolve_kem_provider(
        self, kem_algorithm: str, *, allow_ephemeral: Optional[bool] = None
    ) -> Optional[str]:
        """Map a canonical wire KEM name to the matching local liboqs mechanism name.

        On liboqs >= 0.16, ``eFrodoKEM-1344-*`` is bounded to < 256 ciphertexts per
        keypair and is excluded from automatic selection for reusable identities
        unless *allow_ephemeral* (or ``allow_ephemeral_frodo=True``) is explicitly
        enabled, while remaining available for decryption compatibility.
        """
        if kem_algorithm in CLASSICAL_KEMS:
            return kem_algorithm
        if kem_algorithm not in KEM_WIRE_VARIANTS:
            return kem_algorithm if kem_algorithm in self._enabled_kems else None

        ephemeral_ok = (
            self._allow_ephemeral_frodo if allow_ephemeral is None else allow_ephemeral
        )
        candidates, expected_ct_len = KEM_WIRE_VARIANTS[kem_algorithm]
        for provider_name in candidates:
            if provider_name not in self._enabled_kems:
                continue
            if provider_name.startswith("eFrodoKEM-") and not ephemeral_ok:
                continue
            if self._get_provider_ciphertext_length(provider_name) == expected_ct_len:
                return provider_name
        return None

    def kem_provider_map(
        self, suite: CipherSuite, *, for_decryption: bool = False
    ) -> Dict[str, str]:
        """Return ``{wire_kem_name: local_provider_name}`` for all KEMs in *suite*."""
        mapping: Dict[str, str] = {}
        allow_ephemeral = True if for_decryption else None
        for kem_alg in suite.kems:
            provider = self.resolve_kem_provider(
                kem_alg, allow_ephemeral=allow_ephemeral
            )
            if provider is None:
                raise ValueError(
                    f"KEM '{kem_alg}' required by suite '{suite.name}' "
                    f"(0x{suite.suite_id:04x}) is not supported locally"
                )
            mapping[kem_alg] = provider
        return mapping

    def is_suite_supported(
        self, suite: CipherSuite, *, for_decryption: bool = False
    ) -> bool:
        """Return True iff *suite* is registered, PQ-safe, and locally enabled."""
        registered = self._suites_by_id.get(suite.suite_id)
        if registered is None or registered != suite:
            return False
        if not suite.pq_kems or not suite.pq_signatures:
            # Never allow a classical-only suite.
            return False
        allow_ephemeral = True if for_decryption else None
        kems_ok = all(
            self.resolve_kem_provider(k, allow_ephemeral=allow_ephemeral) is not None
            for k in suite.pq_kems
        )
        sigs_ok = all(s in self._enabled_sigs for s in suite.pq_signatures)
        return kems_ok and sigs_ok

    def is_signature_suite_supported(self, suite: CipherSuite) -> bool:
        """Return True iff *suite* signatures are registered, PQ-safe, and locally enabled."""
        registered = self._suites_by_id.get(suite.suite_id)
        if registered is None or registered != suite:
            return False
        if not suite.pq_signatures:
            return False
        return all(s in self._enabled_sigs for s in suite.pq_signatures)

    def get_by_id(self, suite_id: int) -> CipherSuite:
        """Lookup a cipher suite by its numeric wire identifier."""
        suite = self._suites_by_id.get(suite_id)
        if suite is None:
            raise ValueError(f"Unsupported or unknown cipher suite id: 0x{suite_id:04x}")
        return suite

    def resolve_profile(
        self,
        profile: str = "high",
        payload_size: Optional[int] = None,
        archive: bool = False,
    ) -> CipherSuite:
        """Resolve a user-facing profile name into a concrete supported CipherSuite.

        For ``profile="auto"``, selects ``paranoid-archive`` when *archive* is True,
        ``paranoid`` for larger payloads (where multi-family overhead is negligible),
        and ``high`` for small/interactive payloads.
        """
        normalized = (profile or "high").strip().lower()
        if normalized not in VALID_PROFILES:
            raise ValueError(
                f"Unknown profile '{profile}'. Valid profiles: {', '.join(VALID_PROFILES)}"
            )

        if normalized == "auto":
            if archive:
                target = "paranoid-archive"
            elif payload_size is not None and payload_size > AUTO_PARANOID_PAYLOAD_THRESHOLD:
                target = "paranoid"
            else:
                target = "high"
            candidates = PROFILE_CANDIDATES[target]
            # For auto mode, allow falling back from paranoid -> high -> balanced,
            # while never dropping post-quantum protection.
            fallback_order = list(candidates)
            for extra in ("paranoid", "high", "balanced"):
                if extra != target:
                    fallback_order.extend(PROFILE_CANDIDATES[extra])
            for suite in fallback_order:
                if self.is_suite_supported(suite):
                    return suite
            raise RuntimeError(
                "No post-quantum hybrid cipher suite is supported by the installed liboqs"
            )

        for suite in PROFILE_CANDIDATES[normalized]:
            if self.is_suite_supported(suite):
                return suite

        if normalized == "paranoid-archive":
            raise RuntimeError(
                "Profile 'paranoid-archive' requires a supported Classic McEliece suite"
            )
        raise RuntimeError(
            f"Profile '{normalized}' is not supported by the installed liboqs "
            f"(refusing to downgrade security level or drop post-quantum protection)"
        )

    def resolve_signature_profile(
        self,
        profile: str = "high",
        payload_size: Optional[int] = None,
        archive: bool = False,
        *,
        allowed_suite_ids: Optional[Iterable[int]] = None,
        sender_sig_algs: Optional[Iterable[str]] = None,
    ) -> CipherSuite:
        """Resolve profile using local signature support and optional sender constraints."""
        normalized = (profile or "high").strip().lower()
        if normalized not in VALID_PROFILES:
            raise ValueError(
                f"Unknown profile '{profile}'. Valid profiles: {', '.join(VALID_PROFILES)}"
            )

        if normalized == "auto":
            if archive:
                target = "paranoid-archive"
            elif payload_size is not None and payload_size > AUTO_PARANOID_PAYLOAD_THRESHOLD:
                target = "paranoid"
            else:
                target = "high"
            candidates = PROFILE_CANDIDATES[target]
            fallback_order = list(candidates)
            for extra in ("paranoid", "high", "balanced"):
                if extra != target:
                    fallback_order.extend(PROFILE_CANDIDATES[extra])
        else:
            fallback_order = PROFILE_CANDIDATES[normalized]

        supported = [suite for suite in fallback_order if self.is_signature_suite_supported(suite)]
        if not supported:
            if normalized == "auto":
                raise RuntimeError(
                    "No post-quantum hybrid signature suite is supported by the installed liboqs"
                )
            raise RuntimeError(
                f"Profile '{normalized}' is not supported by the installed liboqs "
                f"for detached signatures"
            )

        if allowed_suite_ids is not None:
            allowed_ids = set(allowed_suite_ids)
            supported = [suite for suite in supported if suite.suite_id in allowed_ids]
            if not supported:
                raise ValueError(f"No signing suite for profile '{normalized}' is permitted by sender key policy")
        signing_keys = set(sender_sig_algs) if sender_sig_algs is not None else None
        for suite in supported:
            if signing_keys is None or signing_keys.issuperset(suite.signatures):
                return suite
        raise ValueError(f"Sender identity does not contain signing keys for profile '{normalized}'")

    def suites_for_identity(self, profile: str = "high") -> Tuple[CipherSuite, ...]:
        """Return the concrete suite(s) an identity generated with *profile* should carry.

        An ``auto`` identity carries keys for all locally supported candidate
        suites across ``high``, ``paranoid``, ``paranoid-archive``, and
        ``balanced`` (including supported fallback variants) so encryption can
        transparently pick the optimal suite per payload or peer policy without
        regenerating keys.
        """
        normalized = (profile or "high").strip().lower()
        if normalized == "auto":
            selected = []
            seen_ids = set()
            for p in ("high", "paranoid", "paranoid-archive", "balanced"):
                for suite in PROFILE_CANDIDATES[p]:
                    if suite.suite_id not in seen_ids and self.is_suite_supported(suite):
                        selected.append(suite)
                        seen_ids.add(suite.suite_id)
            if not selected:
                raise RuntimeError("No supported post-quantum suites available for 'auto' profile")
            return tuple(selected)
        return (self.resolve_profile(normalized),)

    def select_compatible_suite(
        self,
        preferred_profile: str,
        recipient_kem_algs: Iterable[str],
        sender_sig_algs: Iterable[str],
        payload_size: Optional[int] = None,
        archive: bool = False,
        allowed_suite_ids: Optional[Iterable[int]] = None,
    ) -> CipherSuite:
        """Intelligently choose the best suite supported by liboqs, recipient, and sender.

        When *allowed_suite_ids* is provided (e.g., the intersection of suites
        declared by recipient and sender key bundles), never selects a suite
        outside that policy set (preventing unintended downgrade from e.g.
        ``paranoid`` to ``high``).
        """
        recipient_kems = set(recipient_kem_algs)
        sender_sigs = set(sender_sig_algs)
        allowed_ids = set(allowed_suite_ids) if allowed_suite_ids is not None else None

        def is_usable(suite: CipherSuite) -> bool:
            if allowed_ids is not None and suite.suite_id not in allowed_ids:
                return False
            return (
                self.is_suite_supported(suite)
                and set(suite.kems).issubset(recipient_kems)
                and set(suite.signatures).issubset(sender_sigs)
            )

        normalized = (preferred_profile or "high").strip().lower()
        if normalized not in VALID_PROFILES:
            raise ValueError(
                f"Unknown profile '{preferred_profile}'. Valid profiles: {', '.join(VALID_PROFILES)}"
            )

        if normalized != "auto":
            for suite in PROFILE_CANDIDATES[normalized]:
                if is_usable(suite):
                    return suite
            raise ValueError(
                f"No mutually compatible cipher suite found for requested profile "
                f"'{normalized}'"
            )

        # For auto profile, transparently negotiate the strongest mutually compatible suite.
        if archive:
            preference_order = ("paranoid-archive", "paranoid", "high", "balanced")
        elif payload_size is not None and payload_size > AUTO_PARANOID_PAYLOAD_THRESHOLD:
            preference_order = ("paranoid", "paranoid-archive", "high", "balanced")
        else:
            preference_order = ("high", "paranoid", "balanced", "paranoid-archive")
        for p in preference_order:
            for suite in PROFILE_CANDIDATES[p]:
                if is_usable(suite):
                    return suite

        raise ValueError(
            "No mutually compatible post-quantum cipher suite found between "
            "recipient public keys and sender signing keys"
        )

    def list_available_profiles(self) -> dict:
        """Return a summary of every profile and the concrete suite it resolves to."""
        summary = {}
        for profile in ("balanced", "high", "paranoid", "paranoid-archive"):
            try:
                suite = self.resolve_profile(profile)
                summary[profile] = suite.to_dict()
            except RuntimeError as exc:
                summary[profile] = {"supported": False, "reason": str(exc)}
        return summary
