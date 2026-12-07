"""Comprehensive tests for crypto-agile QubitGuard v2 hybrid suites,
KEM/multi-signature combiners, transparent auto-selection, passphrase-protected
key bundles, anti-downgrade tamper resistance, CLI workflows, and v1 compatibility.
"""

import base64
import json
import os
import stat
import struct
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from dataclasses import replace
from threading import Event
from pathlib import Path

import oqs
import pytest
from click.testing import CliRunner

from QubitGuard import (
    CipherSuiteRegistry,
    CryptoManager,
    Identity,
    PublicKeyBundle,
    QubitGuard,
    SUITE_BALANCED,
    SUITE_HIGH,
    SUITE_PARANOID,
    inspect_packet,
)
from QubitGuard.cli import cli
from QubitGuard.combiners import combine_kem_secrets, decode_multi_signature, encode_multi_signature
from QubitGuard.suites import (
    AUTO_PARANOID_PAYLOAD_THRESHOLD,
    FRODO_1344_SALTED_CT_LEN,
    FRODO_1344_UNSALTED_CT_LEN,
    SUITE_HIGH_FALLBACK,
    SUITE_PARANOID_ARCHIVE,
    SUITE_PARANOID_ARCHIVE_SLH_DSA,
    SUITE_PARANOID_FALLBACK,
    SUITE_PARANOID_FALLBACK_SALTED_SLH_DSA,
    SUITE_PARANOID_FALLBACK_SLH_DSA,
    SUITE_PARANOID_SALTED_SLH_DSA,
    SUITE_PARANOID_SLH_DSA,
)
from QubitGuard.combiners import generate_sig_keypair


@pytest.fixture
def legacy_mechanisms():
    if not (
        "Dilithium3" in oqs.get_enabled_sig_mechanisms()
        and "Kyber512" in oqs.get_enabled_kem_mechanisms()
    ):
        pytest.skip("Requires liboqs with Dilithium3 and Kyber512")


def _flip_byte(data: bytes, index: int) -> bytes:
    buf = bytearray(data)
    buf[index] ^= 0xFF
    return bytes(buf)


# ---------------------------------------------------------------------------
# 1. Profile round-trips & transparent auto-selection
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("profile", ["balanced", "high", "paranoid"])
def test_encrypt_decrypt_all_core_profiles(profile):
    qg = QubitGuard(profile=profile)
    alice = qg.generate_identity(owner="alice")
    bob = qg.generate_identity(owner="bob")

    message = f"Hola mundo seguro con perfil {profile}".encode("utf-8")
    packet = qg.encrypt(message, recipient_public=bob.public_bundle, sender_identity=alice)

    meta = qg.inspect(packet)
    assert meta["version"] == 2
    assert meta["packet_type"] == "encrypted"
    assert meta["suite"]["profile"] == profile

    # Decryptor does not need to know which profile was used.
    decoder = QubitGuard(profile="auto")
    recovered = decoder.decrypt(packet, recipient_identity=bob, sender_public=alice.public_bundle)
    assert recovered == message


def test_paranoid_archive_code_based_and_hash_based():
    qg = QubitGuard(profile="paranoid-archive")
    alice = qg.generate_identity(owner="alice")
    bob = qg.generate_identity(owner="bob")

    payload = b"Datos de archivo a 30+ anos con Classic McEliece + SPHINCS+"
    packet = qg.encrypt(payload, recipient_public=bob.public_bundle, sender_identity=alice)

    meta = inspect_packet(packet)
    assert "Classic-McEliece-6960119f" in meta["suite"]["kems"]
    assert meta["suite"]["signatures"][1] in {
        "SPHINCS+-SHAKE-256s-simple", "SLH_DSA_PURE_SHAKE_256S",
    }
    assert qg.decrypt(packet, recipient_identity=bob, sender_public=alice.public_bundle) == payload


def test_auto_profile_adapts_to_payload_size():
    qg = QubitGuard(profile="auto")
    alice = qg.generate_identity(owner="alice")
    bob = qg.generate_identity(owner="bob")

    small_msg = b"hola mundo"
    small_packet = qg.encrypt(small_msg, recipient_public=bob.public_bundle, sender_identity=alice)
    small_meta = qg.inspect(small_packet)
    assert small_meta["suite"]["profile"] == "high"
    assert qg.decrypt(small_packet, recipient_identity=bob, sender_public=alice.public_bundle) == small_msg

    large_msg = os.urandom(AUTO_PARANOID_PAYLOAD_THRESHOLD + 1024)
    large_packet = qg.encrypt(large_msg, recipient_public=bob.public_bundle, sender_identity=alice)
    large_meta = qg.inspect(large_packet)
    for primary in (SUITE_PARANOID, SUITE_PARANOID_SALTED_SLH_DSA, SUITE_PARANOID_SLH_DSA):
        if qg.registry.is_suite_supported(primary):
            assert large_meta["suite"]["suite_id_int"] == primary.suite_id
            break
    assert qg.decrypt(large_packet, recipient_identity=bob, sender_public=alice.public_bundle) == large_msg


@pytest.mark.parametrize(
    "fallback",
    [
        SUITE_PARANOID_FALLBACK,
        SUITE_PARANOID_FALLBACK_SALTED_SLH_DSA,
        SUITE_PARANOID_FALLBACK_SLH_DSA,
    ],
)
def test_auto_large_payload_uses_frodo_aes_fallback(fallback):
    enabled_kems = set(oqs.get_enabled_kem_mechanisms()) - {
        "FrodoKEM-1344-SHAKE",
        "eFrodoKEM-1344-SHAKE",
    }
    registry = CipherSuiteRegistry(
        enabled_kems=enabled_kems,
        suites=(
            SUITE_HIGH,
            SUITE_PARANOID,
            SUITE_PARANOID_SALTED_SLH_DSA,
            SUITE_PARANOID_SLH_DSA,
            SUITE_PARANOID_ARCHIVE,
            SUITE_PARANOID_ARCHIVE_SLH_DSA,
            fallback,
        ),
    )
    if not registry.is_suite_supported(fallback):
        pytest.skip(f"Requires liboqs support for {fallback.name}")
    qg = QubitGuard(profile="auto", registry=registry)
    alice = qg.generate_identity(owner="alice")
    bob = qg.generate_identity(owner="bob")
    payload = b"x" * (AUTO_PARANOID_PAYLOAD_THRESHOLD + 1)
    packet = qg.encrypt(payload, bob.public_bundle, alice)
    assert qg.inspect(packet)["suite"]["suite_id_int"] == fallback.suite_id
    assert qg.decrypt(packet, bob, alice.public_bundle) == payload


def test_transparent_cross_profile_negotiation():
    """Auto sender transparently negotiates with single-profile recipient."""
    auto_qg = QubitGuard(profile="auto")
    alice = auto_qg.generate_identity(owner="alice")

    bob_balanced = QubitGuard(profile="balanced").generate_identity(owner="bob-balanced")
    bob_paranoid = QubitGuard(profile="paranoid").generate_identity(owner="bob-paranoid")

    pkt_b = auto_qg.encrypt(b"para bob balanced", bob_balanced.public_bundle, alice)
    assert inspect_packet(pkt_b)["suite"]["profile"] == "balanced"
    assert auto_qg.decrypt(pkt_b, bob_balanced, alice.public_bundle) == b"para bob balanced"

    pkt_p = auto_qg.encrypt(b"para bob paranoid", bob_paranoid.public_bundle, alice)
    assert inspect_packet(pkt_p)["suite"]["profile"] == "paranoid"
    assert auto_qg.decrypt(pkt_p, bob_paranoid, alice.public_bundle) == b"para bob paranoid"


# ---------------------------------------------------------------------------
# 2. Tamper resistance, anti-downgrade, and strict multi-signature
# ---------------------------------------------------------------------------

def test_tampering_any_packet_section_fails_decryption():
    qg = QubitGuard(profile="paranoid")
    alice = qg.generate_identity(owner="alice")
    bob = qg.generate_identity(owner="bob")

    packet = qg.encrypt(b"secreto critico", bob.public_bundle, alice)

    # Locate offsets inside the v2 packet structure
    # magic(4) | suite_id(2) | flags(1) | salt(32) | iv(12) | kem_count(1) | ...
    suite_id_offset = 4
    flags_offset = 6
    salt_offset = 7
    iv_offset = 7 + 32
    kem_count_offset = 7 + 32 + 12

    kem_count = packet[kem_count_offset]
    assert kem_count == 3  # X25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE

    offset = kem_count_offset + 1
    kem_ct_positions = []
    for _ in range(kem_count):
        (ct_len,) = struct.unpack("!I", packet[offset : offset + 4])
        offset += 4
        kem_ct_positions.append(offset + ct_len // 2)
        offset += ct_len

    tag_offset = offset
    offset += 16
    (ct_len,) = struct.unpack("!I", packet[offset : offset + 4])
    offset += 4
    payload_offset = offset + ct_len // 2
    offset += ct_len

    (sig_block_len,) = struct.unpack("!I", packet[offset : offset + 4])
    sig_block_start = offset + 4
    sig_block = packet[sig_block_start : sig_block_start + sig_block_len]
    sigs = decode_multi_signature(sig_block)
    assert len(sigs) == 2  # Ed25519 + SPHINCS+

    # Compute positions inside each individual signature (Ed25519 and SPHINCS+)
    sig_positions = []
    s_off = sig_block_start + 1
    for s in sigs:
        s_off += 4
        sig_positions.append(s_off + len(s) // 2)
        s_off += len(s)

    # Downgrade attempt: rewrite suite_id from paranoid (0x0103) to balanced (0x0101)
    downgraded = bytearray(packet)
    downgraded[4:6] = struct.pack("!H", SUITE_BALANCED.suite_id)
    with pytest.raises(ValueError):
        qg.decrypt(bytes(downgraded), bob, alice.public_bundle)

    # Every single-byte tamper position must fail decryption
    tamper_offsets = [
        suite_id_offset,
        flags_offset,
        salt_offset,
        iv_offset,
        *kem_ct_positions,
        tag_offset,
        payload_offset,
        *sig_positions,
    ]
    for pos in tamper_offsets:
        mutated = _flip_byte(packet, pos)
        with pytest.raises(ValueError):
            qg.decrypt(mutated, bob, alice.public_bundle)


def test_wrong_keys_rejected():
    qg = QubitGuard(profile="high")
    alice = qg.generate_identity(owner="alice")
    bob = qg.generate_identity(owner="bob")
    eve = qg.generate_identity(owner="eve")

    packet = qg.encrypt(b"solo para bob", bob.public_bundle, alice)

    # Wrong recipient
    with pytest.raises(ValueError):
        qg.decrypt(packet, eve, alice.public_bundle)

    # Wrong sender public key
    with pytest.raises(ValueError):
        qg.decrypt(packet, bob, eve.public_bundle)


@pytest.mark.parametrize("profile", ["balanced", "high", "paranoid"])
def test_detached_multi_signature_strict_verification(profile):
    qg = QubitGuard(profile=profile)
    alice = qg.generate_identity(owner="alice")

    msg = b"Documento firmado con multiples familias"
    sig = qg.sign(msg, sender_identity=alice)

    meta = qg.inspect(sig)
    assert meta["version"] == 2
    assert meta["packet_type"] == "signature"
    assert meta["suite"]["profile"] == profile

    assert qg.verify(msg, sig, alice.public_bundle) is True
    assert qg.verify(b"Documento alterado", sig, alice.public_bundle) is False

    # Corrupt each individual signature component independently; BOTH must fail.
    prefix = sig[:6]
    raw_sigs = decode_multi_signature(sig[6:])
    assert len(raw_sigs) == 2

    for idx in range(len(raw_sigs)):
        corrupted = list(raw_sigs)
        corrupted[idx] = _flip_byte(corrupted[idx], len(corrupted[idx]) // 2)
        tampered_sig = prefix + encode_multi_signature(corrupted)
        assert qg.verify(msg, tampered_sig, alice.public_bundle) is False


# ---------------------------------------------------------------------------
# 3. KEM Combiner & Registry fallback / no-downgrade guarantees
# ---------------------------------------------------------------------------

def test_kem_combiner_binds_all_inputs():
    salt = b"\x11" * 32
    algs = ("X25519", "ML-KEM-1024")
    pks = (b"pk1", b"pk2")
    cts = (b"ct1", b"ct2")
    secrets = (b"ss1", b"ss2")

    base = combine_kem_secrets(0x0102, salt, algs, pks, cts, secrets)
    assert len(base) == 32

    assert combine_kem_secrets(0x0103, salt, algs, pks, cts, secrets) != base
    assert combine_kem_secrets(0x0102, b"other salt", algs, pks, cts, secrets) != base
    assert combine_kem_secrets(0x0102, salt, ("X25519", "other"), pks, cts, secrets) != base
    assert combine_kem_secrets(0x0102, salt, algs, (b"pkX", b"pk2"), cts, secrets) != base
    assert combine_kem_secrets(0x0102, salt, algs, pks, (b"ct1", b"ctX"), secrets) != base
    assert combine_kem_secrets(0x0102, salt, algs, pks, cts, (b"ssX", b"ss2")) != base
    assert combine_kem_secrets(0x0102, salt, algs, pks, cts, (b"ss1", b"ssX")) != base


def test_registry_safe_fallback_and_no_classical_downgrade():
    # Simulate a liboqs build that only has Kyber1024 + Dilithium5 (no ML-KEM/ML-DSA)
    fallback_reg = CipherSuiteRegistry(
        enabled_kems={"Kyber1024"},
        enabled_sigs={"Dilithium5"},
    )
    resolved = fallback_reg.resolve_profile("high")
    assert resolved == SUITE_HIGH_FALLBACK

    # Simulate a liboqs build with NO post-quantum algorithms at all:
    # MUST refuse rather than silently downgrading to classical-only.
    empty_reg = CipherSuiteRegistry(enabled_kems=set(), enabled_sigs=set())
    with pytest.raises(RuntimeError):
        empty_reg.resolve_profile("high")
    with pytest.raises(RuntimeError):
        empty_reg.resolve_profile("auto")


# ---------------------------------------------------------------------------
# 4. Unified Key Bundles & Passphrase Protection (Argon2id + AES-256-GCM)
# ---------------------------------------------------------------------------

def test_key_bundle_persistence_and_passphrase_protection(tmp_path):
    qg = QubitGuard(profile="high")
    alice = qg.generate_identity(owner="alice")

    pub_path = tmp_path / "alice_public.qgk"
    priv_path = tmp_path / "alice_private.qgk"

    alice.save_public(pub_path)
    alice.save_private(priv_path, passphrase="mi-clave-super-secreta")

    # Verify private bundle on disk is encrypted and has 0600 permissions
    raw_disk = json.loads(priv_path.read_text(encoding="utf-8"))
    assert raw_disk["encrypted"] is True
    assert raw_disk["kdf"] in ("argon2id", "scrypt")
    assert "kem_private_keys" not in raw_disk
    mode = stat.S_IMODE(os.stat(priv_path).st_mode)
    assert mode == 0o600

    # Missing or wrong passphrase must fail
    with pytest.raises(ValueError):
        Identity.load_private(priv_path)
    with pytest.raises(ValueError):
        Identity.load_private(priv_path, passphrase="clave-incorrecta")

    # Correct passphrase restores full identity cleanly
    loaded_alice = Identity.load_private(priv_path, passphrase="mi-clave-super-secreta")
    loaded_pub = PublicKeyBundle.load(pub_path)
    assert loaded_pub.kem_public_keys == alice.public_bundle.kem_public_keys

    packet = qg.encrypt(b"mensaje con keystore cifrado", loaded_pub, loaded_alice)
    assert qg.decrypt(packet, loaded_alice, loaded_pub) == b"mensaje con keystore cifrado"


def test_key_bundle_rejects_empty_passphrase_and_excessive_kdf_params(tmp_path):
    from QubitGuard.hybrid import _validate_kdf_params

    qg = QubitGuard(profile="high")
    alice = qg.generate_identity(owner="alice")

    with pytest.raises(ValueError, match="Passphrase cannot be empty"):
        alice.to_private_dict(passphrase="")

    priv_path = tmp_path / "alice_private.qgk"
    alice.save_private(priv_path, passphrase="valid-passphrase")
    original = json.loads(priv_path.read_text(encoding="utf-8"))
    kdf_name = original["kdf"]

    # Mutate excessive parameter belonging to the bundle's actual KDF
    tampered_excessive = json.loads(json.dumps(original))
    if kdf_name == "argon2id":
        tampered_excessive["kdf_params"]["memory_cost"] = 10**9
    else:
        tampered_excessive["kdf_params"]["n"] = 2**25
    priv_path.write_text(json.dumps(tampered_excessive), encoding="utf-8")

    with pytest.raises(ValueError, match="Failed to decrypt private key bundle"):
        Identity.load_private(priv_path, passphrase="valid-passphrase")

    # Restore valid params and mutate a boolean into an integer parameter of the actual KDF
    tampered_bool = json.loads(json.dumps(original))
    if kdf_name == "argon2id":
        tampered_bool["kdf_params"]["iterations"] = True
    else:
        tampered_bool["kdf_params"]["p"] = True
    priv_path.write_text(json.dumps(tampered_bool), encoding="utf-8")

    with pytest.raises(ValueError, match="Failed to decrypt private key bundle"):
        Identity.load_private(priv_path, passphrase="valid-passphrase")

    # Explicitly validate both Argon2id and Scrypt parameter guards regardless of active build
    with pytest.raises(ValueError):
        _validate_kdf_params("argon2id", {"iterations": 3, "lanes": 2, "memory_cost": 10**9})
    with pytest.raises(ValueError):
        _validate_kdf_params("argon2id", {"iterations": True, "lanes": 2, "memory_cost": 65536})
    with pytest.raises(ValueError):
        _validate_kdf_params("scrypt", {"n": 2**25, "r": 8, "p": 1})
    with pytest.raises(ValueError):
        _validate_kdf_params("scrypt", {"n": 2**15, "r": 8, "p": True})
    # The ROMix table alone fits at 256 MiB, but B and XY exceed the budget.
    with pytest.raises(ValueError, match="Invalid KDF parameters for scrypt"):
        _validate_kdf_params("scrypt", {"n": 2**17, "r": 16, "p": 1})
    assert _validate_kdf_params("scrypt", {"n": 2**15, "r": 8, "p": 1}) == {
        "n": 2**15,
        "r": 8,
        "p": 1,
    }


# ---------------------------------------------------------------------------
# 5. Backwards compatibility with legacy v1 packets
# ---------------------------------------------------------------------------

@pytest.mark.usefixtures("legacy_mechanisms")
def test_v1_legacy_packet_inspection_and_compatibility():
    cm = CryptoManager()
    priv_kem, pub_kem = cm.generate_key_exchange_pair()
    priv_sig, pub_sig = cm.generate_signing_pair()
    cm.signing_private_key = priv_sig
    cm.signing_public_key = pub_sig

    v1_packet = cm.encrypt_data(b"hola desde v1", pub_kem)
    meta = inspect_packet(v1_packet)
    assert meta["version"] == 1
    assert meta["suite"]["kems"] == ["Kyber512"]
    assert meta["suite"]["signatures"] == []

    assert cm.decrypt_data(v1_packet, priv_kem, pub_sig) == b"hola desde v1"


# ---------------------------------------------------------------------------
# 6. CLI End-to-End Tests for v2 Transparent Workflow
# ---------------------------------------------------------------------------

def test_cli_v2_transparent_workflow_and_inspect(tmp_path):
    runner = CliRunner()
    fs = str(tmp_path)
    if True:
        # 1. List profiles
        res_profiles = runner.invoke(cli, ["profiles"])
        assert res_profiles.exit_code == 0
        assert "balanced" in res_profiles.output
        assert "paranoid" in res_profiles.output

        # 2. Generate Alice (auto, passphrase protected) and Bob (paranoid, passphrase protected)
        alice_dir = os.path.join(fs, "alice_keys")
        bob_dir = os.path.join(fs, "bob_keys")

        res_a = runner.invoke(
            cli,
            ["genkeys", "-o", alice_dir, "--profile", "auto", "--passphrase", "alice-pass"],
        )
        assert res_a.exit_code == 0, res_a.output
        assert os.path.exists(os.path.join(alice_dir, "public.qgk"))
        assert os.path.exists(os.path.join(alice_dir, "private.qgk"))

        res_b = runner.invoke(
            cli,
            ["genkeys", "-o", bob_dir, "--profile", "paranoid", "--passphrase", "bob-pass"],
        )
        assert res_b.exit_code == 0, res_b.output

        # 3. Export and import v2 public key bundle
        exported_bob = os.path.join(fs, "bob_shared.qgk")
        res_exp = runner.invoke(cli, ["export-keys", exported_bob, "--key-dir", bob_dir])
        assert res_exp.exit_code == 0, res_exp.output

        imported_bob_dir = os.path.join(fs, "alice_contacts", "bob")
        res_imp = runner.invoke(cli, ["import-keys", exported_bob, "-o", imported_bob_dir])
        assert res_imp.exit_code == 0, res_imp.output

        # 4. Alice encrypts to Bob transparently (auto negotiates paranoid with Bob!)
        enc_file = os.path.join(fs, "hola.enc")
        res_enc = runner.invoke(
            cli,
            [
                "encrypt",
                "hola mundo post-cuantico",
                "-k", os.path.join(imported_bob_dir, "public.qgk"),
                "-s", os.path.join(alice_dir, "private.qgk"),
                "--passphrase", "alice-pass",
                "-o", enc_file,
            ],
        )
        assert res_enc.exit_code == 0, res_enc.output

        # 5. Inspect packet without keys
        res_ins = runner.invoke(cli, ["inspect", enc_file, "--json-output"])
        assert res_ins.exit_code == 0, res_ins.output
        inspected = json.loads(res_ins.output)
        assert inspected["version"] == 2
        assert inspected["suite"]["profile"] == "paranoid"
        assert inspected["suite"]["suite_id_int"] == PublicKeyBundle.load(Path(bob_dir) / "public.qgk").default_suite_id

        # 6. Bob decrypts with wrong passphrase -> fails
        res_bad = runner.invoke(
            cli,
            [
                "decrypt",
                enc_file,
                "-k", os.path.join(bob_dir, "private.qgk"),
                "-s", os.path.join(alice_dir, "public.qgk"),
                "--passphrase", "wrong-pass",
            ],
        )
        assert res_bad.exit_code != 0

        # 7. Bob decrypts with right passphrase (no profile/algorithm flags needed!)
        res_dec = runner.invoke(
            cli,
            [
                "decrypt",
                enc_file,
                "-k", os.path.join(bob_dir, "private.qgk"),
                "-s", os.path.join(alice_dir, "public.qgk"),
                "--passphrase", "bob-pass",
            ],
        )
        assert res_dec.exit_code == 0, res_dec.output
        assert "hola mundo post-cuantico" in res_dec.output

        # 8. Sign and verify with v2 multi-signature
        sig_file = os.path.join(fs, "msg.sig")
        res_sign = runner.invoke(
            cli,
            [
                "sign",
                "contrato autentico",
                "-s", os.path.join(bob_dir, "private.qgk"),
                "--passphrase", "bob-pass",
                "-o", sig_file,
            ],
        )
        assert res_sign.exit_code == 0, res_sign.output

        res_ver_ok = runner.invoke(
            cli,
            ["verify", "contrato autentico", sig_file, "-k", os.path.join(bob_dir, "public.qgk")],
        )
        assert res_ver_ok.exit_code == 0
        assert "Valid signature" in res_ver_ok.output

        res_ver_bad = runner.invoke(
            cli,
            ["verify", "contrato alterado", sig_file, "-k", os.path.join(bob_dir, "public.qgk")],
        )
        assert res_ver_bad.exit_code == 0
        assert "Invalid signature" in res_ver_bad.output


# ---------------------------------------------------------------------------
# 7. PR Review Regression Tests
# ---------------------------------------------------------------------------

def test_save_private_atomic_permissions_and_cleanup_on_failure(tmp_path, monkeypatch):
    qg = QubitGuard(profile="balanced")
    alice = qg.generate_identity(owner="alice")

    # Failure during os.replace must clean up the temporary file and leave no destination.
    target = tmp_path / "fail_private.qgk"

    def boom(_src, _dst):
        raise OSError("simulated atomic replace failure")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        alice.save_private(target)
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []


def test_oqs_handles_use_context_managers(monkeypatch):
    import oqs as OQS
    from QubitGuard import combiners

    kem_exits = 0
    sig_exits = 0
    orig_kem = OQS.KeyEncapsulation
    orig_sig = OQS.Signature

    class TrackedKEM(orig_kem):
        def __exit__(self, *args):
            nonlocal kem_exits
            kem_exits += 1
            return super().__exit__(*args)

    class TrackedSig(orig_sig):
        def __exit__(self, *args):
            nonlocal sig_exits
            sig_exits += 1
            return super().__exit__(*args)

    monkeypatch.setattr(combiners.OQS, "KeyEncapsulation", TrackedKEM)
    monkeypatch.setattr(combiners.OQS, "Signature", TrackedSig)

    priv_k, pub_k = combiners.generate_kem_keypair("ML-KEM-768")
    ct, ss1 = combiners.kem_encapsulate("ML-KEM-768", pub_k)
    ss2 = combiners.kem_decapsulate("ML-KEM-768", ct, priv_k)
    assert ss1 == ss2
    assert kem_exits == 3

    priv_s, pub_s = combiners.generate_sig_keypair("ML-DSA-65")
    sig = combiners.sign_single("ML-DSA-65", b"hello", priv_s)
    assert combiners.verify_single("ML-DSA-65", b"hello", sig, pub_s) is True
    assert sig_exits == 3


def test_inspect_rejects_truncated_and_trailing_v2_packets_and_signatures():
    qg = QubitGuard(profile="balanced")
    alice = qg.generate_identity(owner="alice")
    bob = qg.generate_identity(owner="bob")

    packet = qg.encrypt(b"integrity check", bob.public_bundle, alice)
    # Valid packet inspects cleanly
    meta = inspect_packet(packet)
    assert meta["signature_count"] == 2

    # Trailing bytes on encrypted packet must be rejected
    with pytest.raises(ValueError):
        inspect_packet(packet + b"\x00")

    # Stripping signature block while retaining its length field must be rejected
    sig_len = meta["signature_block_size"]
    with pytest.raises(ValueError):
        inspect_packet(packet[:-sig_len])

    # Detached signature with no signature block must be rejected
    empty_detached = b"QGS2" + struct.pack("!H", SUITE_HIGH.suite_id)
    with pytest.raises(ValueError):
        inspect_packet(empty_detached)

    # Detached signature with wrong signature count (1 instead of 2) must be rejected
    one_sig_detached = b"QGS2" + struct.pack("!H", SUITE_HIGH.suite_id) + encode_multi_signature([b"abc"])
    with pytest.raises(ValueError):
        inspect_packet(one_sig_detached)

    # Truncated detached signature component must be rejected
    valid_sig = qg.sign(b"hello", alice)
    with pytest.raises(ValueError):
        inspect_packet(valid_sig[:-5])


@pytest.mark.usefixtures("legacy_mechanisms")
def test_inspect_legacy_v1_detached_signature():
    cm = CryptoManager()
    priv_sig, pub_sig = cm.generate_signing_pair()
    cm.signing_private_key = priv_sig
    cm.signing_public_key = pub_sig

    v1_sig = cm.sign_data(b"legacy signed message")
    meta = inspect_packet(v1_sig, packet_type="v1-signature")
    assert meta["version"] == 1
    assert meta["packet_type"] == "signature"
    assert meta["suite"]["signatures"] == ["Dilithium3"]
    assert meta["signature_block_size"] == len(v1_sig)


def test_cli_inspect_legacy_signatures_requires_type_hint(tmp_path, monkeypatch):
    monkeypatch.setattr(oqs, "get_enabled_sig_mechanisms", lambda: [])
    fake_01_sig = b"\x01" + bytes(32)
    with pytest.raises(ValueError):
        inspect_packet(fake_01_sig, packet_type="auto")
    assert inspect_packet(fake_01_sig, packet_type="v1-signature")["packet_type"] == "signature"

    # CLI inspect --type v1-signature works end-to-end
    sig_path = tmp_path / "legacy.sig"
    sig_path.write_bytes(fake_01_sig)
    runner = CliRunner()
    res = runner.invoke(cli, ["inspect", str(sig_path), "--type", "v1-signature", "--json-output"])
    assert res.exit_code == 0, res.output
    cli_meta = json.loads(res.output)
    assert cli_meta["version"] == 1
    assert cli_meta["packet_type"] == "signature"


def test_sender_suite_policy_enforced_on_decrypt_sign_and_verify():
    qg = QubitGuard(profile="auto")
    alice = qg.generate_identity(owner="alice")
    bob = qg.generate_identity(owner="bob")

    # Produce a valid high-v2 packet and detached signature under Alice's initial policy
    packet = qg.encrypt(b"policy test", bob.public_bundle, alice, profile="high")
    detached = qg.sign(b"policy test", alice, profile="high")
    assert inspect_packet(packet)["suite"]["suite_id_int"] == SUITE_HIGH.suite_id
    assert inspect_packet(detached)["suite"]["suite_id_int"] == SUITE_HIGH.suite_id

    # Restrict Alice's bundle policy to paranoid only while retaining her high keys
    paranoid_suite = qg.registry.resolve_profile("paranoid")
    restricted_alice_pub = PublicKeyBundle(
        profile="paranoid",
        default_suite_id=SUITE_HIGH.suite_id,  # intentionally mismatched default
        supported_suites=[paranoid_suite.suite_id],
        kem_public_keys=dict(alice.public_bundle.kem_public_keys),
        sig_public_keys=dict(alice.public_bundle.sig_public_keys),
        owner="alice",
    )
    restricted_alice = Identity(
        public_bundle=restricted_alice_pub,
        kem_private_keys=dict(alice.kem_private_keys),
        sig_private_keys=dict(alice.sig_private_keys),
    )

    # Decrypt and verify MUST reject the high-v2 artifacts under the restricted sender policy
    with pytest.raises(ValueError, match="sender key policy"):
        qg.decrypt(packet, recipient_identity=bob, sender_public=restricted_alice_pub)
    assert qg.verify(b"policy test", detached, restricted_alice_pub) is False

    # Explicit signing with disallowed profile MUST fail
    with pytest.raises(ValueError, match="sender key policy"):
        qg.sign(b"policy test", restricted_alice, profile="high")

    # Default signing MUST skip disallowed default_suite_id and pick allowed paranoid suite
    allowed_sig = qg.sign(b"policy test", restricted_alice)
    assert inspect_packet(allowed_sig)["suite"]["suite_id_int"] == paranoid_suite.suite_id
    assert qg.verify(b"policy test", allowed_sig, restricted_alice_pub) is True

    # profile=auto must use permitted sender suites instead of global profile resolution
    allowed_sig_auto = qg.sign(b"policy test", restricted_alice, profile="auto")
    assert inspect_packet(allowed_sig_auto)["suite"]["suite_id_int"] == paranoid_suite.suite_id
    assert qg.verify(b"policy test", allowed_sig_auto, restricted_alice_pub) is True


def test_explicit_profile_does_not_cross_profile_downgrade():
    qg = QubitGuard(profile="auto")
    alice = qg.generate_identity(owner="alice")
    bob_balanced = QubitGuard(profile="balanced").generate_identity(owner="bob-balanced")

    with pytest.raises(ValueError, match="requested profile 'paranoid'"):
        qg.encrypt(
            b"must stay paranoid",
            recipient_public=bob_balanced.public_bundle,
            sender_identity=alice,
            profile="paranoid",
        )


def test_signature_operations_do_not_require_unrelated_kem_support():
    sig_priv, sig_pub = generate_sig_keypair("ML-DSA-65")
    ed_priv, ed_pub = generate_sig_keypair("Ed25519")
    reg = CipherSuiteRegistry(enabled_kems=set(), enabled_sigs={"ML-DSA-65"})
    assert reg.is_suite_supported(SUITE_BALANCED) is False
    assert reg.is_signature_suite_supported(SUITE_BALANCED) is True

    qg = QubitGuard(profile="balanced", registry=reg)
    sender_pub = PublicKeyBundle(
        profile="balanced",
        default_suite_id=SUITE_BALANCED.suite_id,
        supported_suites=[SUITE_BALANCED.suite_id],
        kem_public_keys={},
        sig_public_keys={"Ed25519": ed_pub, "ML-DSA-65": sig_pub},
        owner="alice",
    )
    sender = Identity(
        public_bundle=sender_pub,
        kem_private_keys={},
        sig_private_keys={"Ed25519": ed_priv, "ML-DSA-65": sig_priv},
    )

    msg = b"signature-only path"
    signature = qg.sign(msg, sender_identity=sender, profile="balanced")
    assert qg.verify(msg, signature, sender_pub) is True


def test_registry_respects_allowed_suites_argument():
    restricted_reg = CipherSuiteRegistry(suites=(SUITE_HIGH,))
    assert restricted_reg.is_suite_supported(SUITE_HIGH) is True
    assert restricted_reg.is_suite_supported(SUITE_BALANCED) is False
    assert restricted_reg.resolve_profile("high") == SUITE_HIGH
    with pytest.raises(RuntimeError):
        restricted_reg.resolve_profile("balanced")


def test_auto_identity_includes_archival_and_fallback_suites():
    # Live auto identities can transparently negotiate paranoid-archive when archive=True
    qg = QubitGuard(profile="auto")
    alice = qg.generate_identity(owner="alice")
    bob = qg.generate_identity(owner="bob")

    archival = qg.registry.suites_for_identity("paranoid-archive")[0]
    assert archival.suite_id in alice.public_bundle.supported_suites
    arch_packet = qg.encrypt(b"30-year archive", bob.public_bundle, alice, archive=True)
    meta = qg.inspect(arch_packet)
    assert meta["suite"]["profile"] == "paranoid-archive"
    assert "Classic-McEliece-6960119f" in meta["suite"]["kems"]
    assert qg.decrypt(arch_packet, bob, alice.public_bundle) == b"30-year archive"

    # Registry with both primary and fallback enabled includes both in auto suites
    reg = CipherSuiteRegistry(
        enabled_kems={"ML-KEM-1024", "Kyber1024"},
        enabled_sigs={"ML-DSA-87", "Dilithium5"},
    )
    auto_ids = {s.suite_id for s in reg.suites_for_identity("auto")}
    assert SUITE_HIGH.suite_id in auto_ids
    assert SUITE_HIGH_FALLBACK.suite_id in auto_ids


@pytest.mark.usefixtures("legacy_mechanisms")
def test_cli_legacy_genkeys_succeeds_without_v2(tmp_path, monkeypatch):
    from QubitGuard import cli as cli_module

    runner = CliRunner()
    # Simulate liboqs without v2 profiles: default genkeys still creates legacy .bin keys
    legacy_dir = tmp_path / "legacy_only"

    class NoV2QubitGuard:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("Profile 'high' is not supported by the installed liboqs")

    monkeypatch.setattr(cli_module, "QubitGuard", NoV2QubitGuard)
    res_legacy = runner.invoke(cli, ["genkeys", "-o", str(legacy_dir)])
    assert res_legacy.exit_code == 0, res_legacy.output
    assert (legacy_dir / "kyber_public_key.bin").exists()
    assert (legacy_dir / "dilithium_public_key.bin").exists()


def test_cli_export_keys_prefers_newer_v2_bundle_over_stale_v1(tmp_path):
    registry = CipherSuiteRegistry()
    selected_profile = None
    for candidate in ("paranoid", "high", "balanced"):
        try:
            registry.resolve_profile(candidate)
            selected_profile = candidate
            break
        except RuntimeError:
            continue
    if selected_profile is None:
        pytest.skip("Requires at least one supported v2 profile")

    runner = CliRunner()
    mixed_dir = tmp_path / "mixed_keys"
    mixed_dir.mkdir()
    # Place stale legacy .bin files in the directory before generating the v2 bundle
    (mixed_dir / "kyber_public_key.bin").write_bytes(b"stale-kyber-pub")
    (mixed_dir / "dilithium_public_key.bin").write_bytes(b"stale-dilithium-pub")

    res_gen = runner.invoke(
        cli, ["genkeys", "-o", str(mixed_dir), "--profile", selected_profile]
    )
    assert res_gen.exit_code == 0, res_gen.output

    # Exporting to .qgk AND to .json must select the newer v2 bundle, not stale .bin
    out_qgk = tmp_path / "exported.qgk"
    res_qgk = runner.invoke(cli, ["export-keys", str(out_qgk), "-k", str(mixed_dir)])
    assert res_qgk.exit_code == 0, res_qgk.output
    assert PublicKeyBundle.load(out_qgk).profile == selected_profile

    out_json = tmp_path / "exported.json"
    res_json = runner.invoke(cli, ["export-keys", str(out_json), "-k", str(mixed_dir)])
    assert res_json.exit_code == 0, res_json.output
    assert PublicKeyBundle.load(out_json).profile == selected_profile

    # Explicit --format v1 still exports the legacy .bin keys when requested
    out_v1 = tmp_path / "exported_v1.json"
    res_v1 = runner.invoke(cli, ["export-keys", str(out_v1), "-k", str(mixed_dir), "--format", "v1"])
    assert res_v1.exit_code == 0, res_v1.output
    v1_data = json.loads(out_v1.read_text(encoding="utf-8"))
    assert "public_key" in v1_data and "signing_public_key" in v1_data


def test_cli_genkeys_skips_legacy_when_v1_unavailable_and_fails_if_none(tmp_path, monkeypatch):
    from QubitGuard import cli as cli_module

    runner = CliRunner()
    monkeypatch.setattr(cli_module.OQS, "get_enabled_kem_mechanisms", lambda: ["ML-KEM-768"])
    monkeypatch.setattr(cli_module.OQS, "get_enabled_sig_mechanisms", lambda: ["ML-DSA-65"])

    class FakeIdentity:
        class FakePublic:
            kem_public_keys = {"X25519": b"k", "ML-KEM-768": b"k2"}
            sig_public_keys = {"Ed25519": b"s", "ML-DSA-65": b"s2"}

        public_bundle = FakePublic()

        def save_public(self, path):
            Path(path).write_text("{}", encoding="utf-8")
            return Path(path)

        def save_private(self, path, passphrase=None):
            Path(path).write_text("{}", encoding="utf-8")
            return Path(path)

    class FakeQubitGuard:
        def __init__(self, *args, **kwargs):
            pass

        def generate_identity(self, owner, profile):
            return FakeIdentity()

    monkeypatch.setattr(cli_module, "QubitGuard", FakeQubitGuard)
    out_dir = tmp_path / "no_v1"
    ok = runner.invoke(cli, ["genkeys", "-o", str(out_dir)])
    assert ok.exit_code == 0, ok.output
    assert (out_dir / "public.qgk").exists()
    assert (out_dir / "private.qgk").exists()
    assert not (out_dir / "kyber_public_key.bin").exists()
    assert "Skipped optional legacy v1 keys" in ok.output

    class FailingQubitGuard:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("v2 unavailable")

    monkeypatch.setattr(cli_module, "QubitGuard", FailingQubitGuard)
    fail = runner.invoke(cli, ["genkeys", "-o", str(tmp_path / "none_supported")])
    assert fail.exit_code != 0
    assert "Unable to generate keys" in fail.output
    explicit = runner.invoke(cli, ["genkeys", "-o", str(tmp_path / "v2_fail"), "--profile", "high"])
    assert explicit.exit_code != 0
    assert "v2 unavailable" in explicit.output


def test_cli_rejects_v2_only_options_with_legacy_keys(tmp_path):
    runner = CliRunner()
    recipient_pub_path = tmp_path / "recipient_pub.bin"
    signer_priv_path = tmp_path / "signer_priv.bin"
    signer_pub_path = tmp_path / "dilithium_public_key.bin"
    for path in (recipient_pub_path, signer_priv_path, signer_pub_path):
        path.write_bytes(b"legacy key placeholder")

    enc = runner.invoke(
        cli,
        [
            "encrypt",
            "legacy message",
            "-k",
            str(recipient_pub_path),
            "-s",
            str(signer_priv_path),
            "--profile",
            "paranoid",
        ],
    )
    assert enc.exit_code != 0
    assert "--profile/--archive/--passphrase" in enc.output

    enc_pw = runner.invoke(
        cli,
        [
            "encrypt",
            "legacy message",
            "-k",
            str(recipient_pub_path),
            "-s",
            str(signer_priv_path),
            "--passphrase",
            "secret",
        ],
    )
    assert enc_pw.exit_code != 0
    assert "--passphrase" in enc_pw.output

    v1_pkt_path = tmp_path / "legacy.enc"
    v1_pkt_path.write_bytes(b"\x01" + bytes(32))
    rec_priv_path = tmp_path / "recipient_priv.bin"
    rec_priv_path.write_bytes(b"legacy key placeholder")

    dec_pw = runner.invoke(
        cli,
        [
            "decrypt",
            str(v1_pkt_path),
            "-k",
            str(rec_priv_path),
            "-s",
            str(signer_pub_path),
            "--passphrase",
            "secret",
        ],
    )
    assert dec_pw.exit_code != 0
    assert "--passphrase" in dec_pw.output

    empty_pw = runner.invoke(
        cli,
        ["genkeys", "-o", str(tmp_path / "empty_pw"), "--profile", "balanced", "--passphrase", ""],
    )
    assert empty_pw.exit_code != 0
    assert "Passphrase cannot be empty" in empty_pw.output

    sign_res = runner.invoke(
        cli,
        [
            "sign",
            "legacy sign",
            "-s",
            str(signer_priv_path),
            "--profile",
            "paranoid",
        ],
    )
    assert sign_res.exit_code != 0
    assert "--profile/--passphrase" in sign_res.output


@pytest.mark.parametrize("failure", [OSError, KeyboardInterrupt])
def test_cli_genkeys_preserves_existing_keypair_on_failure(tmp_path, monkeypatch, failure):
    runner = CliRunner()
    key_dir = tmp_path / "existing_keys"
    res = runner.invoke(cli, ["genkeys", "-o", str(key_dir), "--profile", "balanced"])
    assert res.exit_code == 0, res.output

    orig_pub = (key_dir / "public.qgk").read_text(encoding="utf-8")
    orig_priv = (key_dir / "private.qgk").read_text(encoding="utf-8")

    # 1. Regenerating with an empty passphrase must fail without overwriting public.qgk or private.qgk
    bad_pw = runner.invoke(
        cli, ["genkeys", "-o", str(key_dir), "--profile", "balanced", "--passphrase", ""]
    )
    assert bad_pw.exit_code != 0
    assert (key_dir / "public.qgk").read_text(encoding="utf-8") == orig_pub
    assert (key_dir / "private.qgk").read_text(encoding="utf-8") == orig_priv
    assert sorted(p.name for p in key_dir.iterdir()) == [".qubitguard-genkeys.lock", "private.qgk", "public.qgk"]

    # 2. Failure replacing public.qgk after private.qgk must roll back private.qgk
    real_replace = os.replace
    operations = []

    def fail_on_public_replace(src, dst):
        if Path(dst).name == "public.qgk":
            operations.append("public replacement rejected")
            raise failure("simulated public replace failure")
        real_replace(src, dst)
        if Path(dst).name == "private.qgk" and Path(src).suffix == ".tmp":
            operations.append("private replacement succeeded")

    monkeypatch.setattr(os, "replace", fail_on_public_replace)
    bad_io = runner.invoke(cli, ["genkeys", "-o", str(key_dir), "--profile", "balanced"])
    assert bad_io.exit_code != 0
    assert operations == ["private replacement succeeded", "public replacement rejected"]
    assert (key_dir / "public.qgk").read_text(encoding="utf-8") == orig_pub
    assert (key_dir / "private.qgk").read_text(encoding="utf-8") == orig_priv
    assert sorted(p.name for p in key_dir.iterdir()) == [".qubitguard-genkeys.lock", "private.qgk", "public.qgk"]


def test_scrypt_write_fallback_does_not_change_read_kdf(tmp_path, monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm
    from QubitGuard import hybrid

    calls = []
    derive = hybrid._derive_keystore_key

    def derive_on_backend(passphrase, salt, name, params):
        calls.append(name)
        if name == "argon2id":
            raise UnsupportedAlgorithm("Argon2id unavailable")
        return derive(passphrase, salt, name, params)

    monkeypatch.setattr(hybrid, "_derive_keystore_key", derive_on_backend)
    result = CliRunner().invoke(
        cli, ["genkeys", "-o", str(tmp_path), "--profile", "balanced", "--passphrase", "secret"]
    )
    assert result.exit_code == 0, result.output
    assert "(encrypted)" in result.output
    path = tmp_path / "private.qgk"
    saved = json.loads(path.read_text())
    assert saved["kdf"] == "scrypt"
    assert calls == ["argon2id", "scrypt"]
    identity = Identity.load_private(path, passphrase="secret")
    assert identity.public_bundle.to_dict() == PublicKeyBundle.load(tmp_path / "public.qgk").to_dict()

    calls.clear()
    saved.update(kdf="argon2id", kdf_params={"iterations": 3, "lanes": 2, "memory_cost": 65536})
    with pytest.raises(ValueError, match="KDF 'argon2id' is not supported"):
        Identity.from_private_dict(saved, passphrase="secret")
    assert calls == ["argon2id"]


def test_archive_generation_requires_code_based_suite():
    registry = CipherSuiteRegistry(
        enabled_kems=SUITE_PARANOID.pq_kems,
        enabled_sigs=SUITE_PARANOID.pq_signatures + SUITE_PARANOID_ARCHIVE.pq_signatures,
        kem_ciphertext_lengths={"FrodoKEM-1344-SHAKE": FRODO_1344_UNSALTED_CT_LEN},
    )
    # Explicit paranoid-archive resolution, profile listing, and keygen must agree
    with pytest.raises(RuntimeError, match="requires a supported Classic McEliece suite"):
        registry.resolve_profile("paranoid-archive")
    available = registry.list_available_profiles()
    assert available["paranoid-archive"]["supported"] is False
    assert available["paranoid"]["suite_id_int"] == SUITE_PARANOID.suite_id

    qg = QubitGuard(profile="paranoid-archive", registry=registry)
    with pytest.raises(RuntimeError, match="requires a supported Classic McEliece suite"):
        qg.generate_identity()

    # While auto with archive=True treats archival as a preference and falls back to paranoid
    assert registry.resolve_profile("auto", archive=True) == SUITE_PARANOID


@pytest.mark.parametrize("constraint", ["policy", "keys"])
def test_explicit_signing_uses_permitted_variant_with_keys(constraint):
    registry = CipherSuiteRegistry()
    try:
        primary = registry.resolve_signature_profile("paranoid")
    except RuntimeError:
        pytest.skip("Requires a supported paranoid signature suite")

    fallback_candidates = (
        SUITE_PARANOID_FALLBACK,
        SUITE_PARANOID_FALLBACK_SALTED_SLH_DSA,
        SUITE_PARANOID_FALLBACK_SLH_DSA,
    )
    fallback = next(
        (
            suite
            for suite in fallback_candidates
            if suite != primary
            and registry.is_suite_supported(suite)
            and suite.pq_signatures != primary.pq_signatures
        ),
        None,
    )
    if fallback is None or not registry.is_suite_supported(primary):
        pytest.skip("Requires supported primary and fallback paranoid suites")

    qg = QubitGuard(profile="paranoid", registry=registry)
    sender = qg.generate_identity(profile="auto")
    signature = qg.sign(b"payload", sender, profile="paranoid")
    assert qg.inspect(signature)["suite"]["suite_id_int"] == primary.suite_id

    if constraint == "policy":
        sender.public_bundle.supported_suites[:] = [fallback.suite_id]
    else:
        for suite in (
            primary,
            SUITE_PARANOID,
            SUITE_PARANOID_SALTED_SLH_DSA,
            SUITE_PARANOID_SLH_DSA,
        ):
            sender.sig_private_keys.pop(suite.pq_signatures[0], None)
    signature = qg.sign(b"payload", sender, profile="paranoid")
    assert qg.inspect(signature)["suite"]["suite_id_int"] == fallback.suite_id
    assert qg.verify(b"payload", signature, sender.public_bundle)


@pytest.mark.parametrize("restore_failure", [OSError, KeyboardInterrupt])
def test_genkeys_retains_backup_when_restore_fails(tmp_path, monkeypatch, restore_failure):
    runner = CliRunner()
    args = ["genkeys", "-o", str(tmp_path), "--profile", "balanced"]
    assert runner.invoke(cli, args).exit_code == 0
    original = (tmp_path / "private.qgk").read_bytes()
    real_replace = os.replace

    def failed_commit_and_restore(src, dst):
        if Path(dst).name == "public.qgk":
            raise KeyboardInterrupt()
        if Path(src).suffix == ".bak":
            raise restore_failure()
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", failed_commit_and_restore)
    result = runner.invoke(cli, args)
    assert result.exit_code != 0
    backup, = tmp_path.glob(".private.qgk.*.bak")
    assert str(backup) in result.output
    assert backup.read_bytes() == original


@pytest.mark.parametrize("after_move", ["private.qgk", "public.qgk"])
def test_genkeys_interrupt_after_rename_leaves_matching_pair(tmp_path, monkeypatch, after_move):
    runner = CliRunner()
    args = ["genkeys", "-o", str(tmp_path), "--profile", "balanced"]
    assert runner.invoke(cli, [*args, "--owner", "original"]).exit_code == 0
    real_replace = os.replace

    def interrupted_replace(src, dst):
        real_replace(src, dst)
        if Path(dst).name == after_move and Path(src).suffix == ".tmp":
            raise KeyboardInterrupt()

    monkeypatch.setattr(os, "replace", interrupted_replace)
    assert runner.invoke(cli, [*args, "--owner", "replacement"]).exit_code != 0
    bundle = PublicKeyBundle.load(tmp_path / "public.qgk")
    assert bundle.owner == ("original" if after_move == "private.qgk" else "replacement")
    assert Identity.load_private(tmp_path / "private.qgk").public_bundle.to_dict() == bundle.to_dict()
    assert not list(tmp_path.glob("*.bak"))


def test_genkeys_serializes_concurrent_replacements(tmp_path, monkeypatch):
    from QubitGuard.cli import _stage_and_save_v2_keypair

    qg = QubitGuard(profile="balanced")
    first = qg.generate_identity(owner="first")
    second = qg.generate_identity(owner="second")
    first_replaced_private = Event()
    second_attempting_lock = Event()
    finish_first = Event()
    real_replace = os.replace

    def pause_first(src, dst):
        real_replace(src, dst)
        if Path(dst).name == "private.qgk" and not first_replaced_private.is_set():
            first_replaced_private.set()
            assert finish_first.wait(5)

    monkeypatch.setattr(os, "replace", pause_first)

    if os.name == "nt":
        import msvcrt

        real_locking = msvcrt.locking

        def signal_on_lock_attempt(fd, mode, nbytes):
            if mode == msvcrt.LK_LOCK and first_replaced_private.is_set():
                second_attempting_lock.set()
            return real_locking(fd, mode, nbytes)

        monkeypatch.setattr(msvcrt, "locking", signal_on_lock_attempt)
    else:
        import fcntl

        real_flock = fcntl.flock

        def signal_on_lock_attempt(fd, operation):
            if operation == fcntl.LOCK_EX and first_replaced_private.is_set():
                second_attempting_lock.set()
            return real_flock(fd, operation)

        monkeypatch.setattr(fcntl, "flock", signal_on_lock_attempt)

    with ThreadPoolExecutor(max_workers=2) as pool:
        pending_first = pool.submit(_stage_and_save_v2_keypair, first, tmp_path)
        try:
            assert first_replaced_private.wait(5)
            pending_second = pool.submit(_stage_and_save_v2_keypair, second, tmp_path)
            assert second_attempting_lock.wait(5)
            with pytest.raises(TimeoutError):
                pending_second.result(timeout=0.2)
        finally:
            finish_first.set()
        pending_first.result()
        pending_second.result()
    assert PublicKeyBundle.load(tmp_path / "public.qgk").owner == "second"
    assert Identity.load_private(tmp_path / "private.qgk").public_bundle.owner == "second"


def test_interrupted_rotation_recovered_before_opening_keypair(tmp_path):
    import hashlib
    from QubitGuard.hybrid import (
        KEYPAIR_JOURNAL_FILENAME,
        KEYPAIR_LOCK_FILENAME,
        KeypairRotationError,
        load_managed_public_bundle,
        recover_pending_keypair_rotation,
    )

    qg = QubitGuard(profile="balanced")
    sender = qg.generate_identity(owner="sender")
    original = qg.generate_identity(owner="original")
    replacement = qg.generate_identity(owner="replacement")

    # 1. Simulate SIGKILL AFTER replacing private.qgk and BEFORE replacing public.qgk
    key_dir = tmp_path / "sigkill_mid_rotation"
    key_dir.mkdir()
    original.save_public(key_dir / "public.qgk")
    original.save_private(key_dir / "private.qgk")
    orig_priv_bytes = (key_dir / "private.qgk").read_bytes()
    orig_priv_sha256 = hashlib.sha256(orig_priv_bytes).hexdigest()
    packet = qg.encrypt(b"secret for original", original.public_bundle, sender)

    # Emulate crashed mid-rotation state left on disk
    bak_path = key_dir / ".private.qgk.crash.bak"
    bak_path.write_bytes(orig_priv_bytes)
    replacement.save_private(key_dir / "private.qgk")
    pub_tmp = key_dir / ".public.qgk.crash.tmp"
    replacement.save_public(pub_tmp)
    (key_dir / KEYPAIR_JOURNAL_FILENAME).write_text(
        json.dumps(
            {
                "version": 1,
                "priv_tmp": ".private.qgk.crash.tmp",
                "pub_tmp": pub_tmp.name,
                "priv_backup": bak_path.name,
                "had_existing_priv": True,
                "original_priv_sha256": orig_priv_sha256,
            }
        ),
        encoding="utf-8",
    )

    # Opening private.qgk (as decrypt does) must automatically roll back to original
    loaded_priv = Identity.load_private(key_dir / "private.qgk")
    assert loaded_priv.public_bundle.owner == "original"
    assert qg.decrypt(packet, loaded_priv, sender.public_bundle) == b"secret for original"
    assert PublicKeyBundle.load(key_dir / "public.qgk").owner == "original"
    assert not (key_dir / KEYPAIR_JOURNAL_FILENAME).exists()
    assert not bak_path.exists()
    assert not pub_tmp.exists()

    # 2. Simulate SIGKILL AFTER both os.replace calls completed (journal + .bak left behind)
    committed_dir = tmp_path / "sigkill_after_commit"
    committed_dir.mkdir()
    replacement.save_public(committed_dir / "public.qgk")
    replacement.save_private(committed_dir / "private.qgk")
    leftover_bak = committed_dir / ".private.qgk.after.bak"
    original.save_private(leftover_bak)
    (committed_dir / KEYPAIR_JOURNAL_FILENAME).write_text(
        json.dumps(
            {
                "version": 1,
                "priv_tmp": ".private.qgk.after.tmp",
                "pub_tmp": ".public.qgk.after.tmp",
                "priv_backup": leftover_bak.name,
                "had_existing_priv": True,
                "original_priv_sha256": orig_priv_sha256,
            }
        ),
        encoding="utf-8",
    )
    assert load_managed_public_bundle(committed_dir).owner == "replacement"
    assert Identity.load_private(committed_dir / "private.qgk").public_bundle.owner == "replacement"
    assert not leftover_bak.exists()
    assert not (committed_dir / KEYPAIR_JOURNAL_FILENAME).exists()

    # 3. Simulate SIGKILL during initial generation (no prior private.qgk)
    initial_dir = tmp_path / "sigkill_initial"
    initial_dir.mkdir()
    replacement.save_private(initial_dir / "private.qgk")
    init_pub_tmp = initial_dir / ".public.qgk.init.tmp"
    replacement.save_public(init_pub_tmp)
    (initial_dir / KEYPAIR_JOURNAL_FILENAME).write_text(
        json.dumps(
            {
                "version": 1,
                "priv_tmp": ".private.qgk.init.tmp",
                "pub_tmp": init_pub_tmp.name,
                "priv_backup": None,
                "had_existing_priv": False,
                "original_priv_sha256": None,
            }
        ),
        encoding="utf-8",
    )
    assert recover_pending_keypair_rotation(initial_dir) is True
    assert not (initial_dir / "private.qgk").exists()
    assert not init_pub_tmp.exists()
    assert not (initial_dir / KEYPAIR_JOURNAL_FILENAME).exists()

    # 4. Missing backup when live private.qgk does NOT match original hash must fail and keep journal;
    #    once original private.qgk IS back in place (retry after post-restore crash), cleanup succeeds.
    missing_bak_dir = tmp_path / "missing_backup"
    missing_bak_dir.mkdir()
    original.save_public(missing_bak_dir / "public.qgk")
    replacement.save_private(missing_bak_dir / "private.qgk")
    mb_pub_tmp = missing_bak_dir / ".public.qgk.mb.tmp"
    replacement.save_public(mb_pub_tmp)
    (missing_bak_dir / KEYPAIR_JOURNAL_FILENAME).write_text(
        json.dumps(
            {
                "version": 1,
                "priv_tmp": ".private.qgk.mb.tmp",
                "pub_tmp": mb_pub_tmp.name,
                "priv_backup": ".private.qgk.mb.bak",
                "had_existing_priv": True,
                "original_priv_sha256": orig_priv_sha256,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(KeypairRotationError, match="missing and live private.qgk does not match"):
        Identity.load_private(missing_bak_dir / "private.qgk")
    assert (missing_bak_dir / KEYPAIR_JOURNAL_FILENAME).exists()
    assert mb_pub_tmp.exists()

    # After original private.qgk is restored in place, retry finishes cleanup cleanly
    (missing_bak_dir / "private.qgk").write_bytes(orig_priv_bytes)
    assert Identity.load_private(missing_bak_dir / "private.qgk").public_bundle.owner == "original"
    assert not (missing_bak_dir / KEYPAIR_JOURNAL_FILENAME).exists()
    assert not mb_pub_tmp.exists()

    # 5. Untrusted peer directory: PublicKeyBundle.load must be strictly read-only
    #    and never execute an adjacent journal; recovery rejects journals naming live files.
    peer_dir = tmp_path / "peer_share"
    peer_dir.mkdir()
    original.save_public(peer_dir / "public.qgk")
    victim = peer_dir / "important.txt"
    victim.write_text("do not delete", encoding="utf-8")
    (peer_dir / KEYPAIR_JOURNAL_FILENAME).write_text(
        json.dumps(
            {
                "version": 1,
                "priv_tmp": "important.txt",
                "pub_tmp": "public.qgk",
                "priv_backup": None,
                "had_existing_priv": False,
                "original_priv_sha256": None,
            }
        ),
        encoding="utf-8",
    )
    loaded_peer = PublicKeyBundle.load(peer_dir / "public.qgk")
    assert loaded_peer.owner == "original"
    assert victim.exists()
    assert not (peer_dir / KEYPAIR_LOCK_FILENAME).exists()
    with pytest.raises(KeypairRotationError, match="invalid 'priv_tmp' artifact name"):
        recover_pending_keypair_rotation(peer_dir)
    assert victim.exists()

    # 6. Corrupt journal causes bare genkeys to FAIL (never treated as optional v2 skip)
    corrupt_dir = tmp_path / "corrupt_journal"
    corrupt_dir.mkdir()
    (corrupt_dir / KEYPAIR_JOURNAL_FILENAME).write_text("{not valid json", encoding="utf-8")
    res_corrupt = CliRunner().invoke(cli, ["genkeys", "-o", str(corrupt_dir)])
    assert res_corrupt.exit_code != 0
    assert "None" not in res_corrupt.output
    assert "Corrupted keypair rotation journal" in res_corrupt.output


def test_private_bundle_load_holds_rotation_lock_during_read(tmp_path, monkeypatch):
    from QubitGuard.cli import _stage_and_save_v2_keypair
    from QubitGuard.hybrid import KEYPAIR_LOCK_FILENAME

    qg = QubitGuard(profile="balanced")
    first = qg.generate_identity(owner="first")
    second = qg.generate_identity(owner="second")
    _stage_and_save_v2_keypair(first, tmp_path)
    assert (tmp_path / KEYPAIR_LOCK_FILENAME).exists()

    first_replaced_private = Event()
    reader_attempting_lock = Event()
    finish_writer = Event()
    real_replace = os.replace

    def pause_mid_rotation(src, dst):
        real_replace(src, dst)
        if Path(dst).name == "private.qgk" and not first_replaced_private.is_set():
            first_replaced_private.set()
            assert finish_writer.wait(5)

    monkeypatch.setattr(os, "replace", pause_mid_rotation)

    if os.name == "nt":
        import msvcrt

        real_locking = msvcrt.locking

        def track_lock(fd, mode, nbytes):
            if mode == msvcrt.LK_LOCK and first_replaced_private.is_set():
                reader_attempting_lock.set()
            return real_locking(fd, mode, nbytes)

        monkeypatch.setattr(msvcrt, "locking", track_lock)
    else:
        import fcntl

        real_flock = fcntl.flock

        def track_lock(fd, operation):
            if operation == fcntl.LOCK_EX and first_replaced_private.is_set():
                reader_attempting_lock.set()
            return real_flock(fd, operation)

        monkeypatch.setattr(fcntl, "flock", track_lock)

    with ThreadPoolExecutor(max_workers=2) as pool:
        writer_fut = pool.submit(_stage_and_save_v2_keypair, second, tmp_path)
        try:
            assert first_replaced_private.wait(5)
            reader_fut = pool.submit(Identity.load_private, tmp_path / "private.qgk")
            assert reader_attempting_lock.wait(5)
            with pytest.raises(TimeoutError):
                reader_fut.result(timeout=0.2)
        finally:
            finish_writer.set()
        writer_fut.result()
        loaded = reader_fut.result()
    assert loaded.public_bundle.owner == "second"
    assert PublicKeyBundle.load(tmp_path / "public.qgk").owner == "second"


def test_frodokem_cross_version_015_016_wire_variants_and_round_trip(monkeypatch):
    from QubitGuard import combiners as combiners_module
    from QubitGuard import suites as suites_module

    # 1. Verify distinct suite IDs prevent 0.15 (21,632 B unsalted) and salted-only
    #    0.16 (21,696 B salted) peers from falsely advertising a shared suite ID,
    #    and verify eFrodoKEM is excluded from automatic reusable selection on 0.16
    #    unless allow_ephemeral_frodo=True, while remaining decryptable.
    reg_015 = CipherSuiteRegistry(
        enabled_kems={"ML-KEM-1024", "FrodoKEM-1344-SHAKE", "FrodoKEM-1344-AES"},
        enabled_sigs={"ML-DSA-87", "SLH_DSA_PURE_SHA2_256F", "SLH_DSA_PURE_SHAKE_256F"},
        kem_ciphertext_lengths={
            "FrodoKEM-1344-SHAKE": FRODO_1344_UNSALTED_CT_LEN,
            "FrodoKEM-1344-AES": FRODO_1344_UNSALTED_CT_LEN,
        },
    )
    reg_016_salted_only = CipherSuiteRegistry(
        enabled_kems={"ML-KEM-1024", "FrodoKEM-1344-SHAKE", "FrodoKEM-1344-AES"},
        enabled_sigs={"ML-DSA-87", "SLH_DSA_PURE_SHA2_256F", "SLH_DSA_PURE_SHAKE_256F"},
        kem_ciphertext_lengths={
            "FrodoKEM-1344-SHAKE": FRODO_1344_SALTED_CT_LEN,
            "FrodoKEM-1344-AES": FRODO_1344_SALTED_CT_LEN,
        },
    )
    reg_016_both_default = CipherSuiteRegistry(
        enabled_kems={
            "ML-KEM-1024",
            "FrodoKEM-1344-SHAKE",
            "eFrodoKEM-1344-SHAKE",
            "FrodoKEM-1344-AES",
            "eFrodoKEM-1344-AES",
        },
        enabled_sigs={"ML-DSA-87", "SLH_DSA_PURE_SHA2_256F", "SLH_DSA_PURE_SHAKE_256F"},
        kem_ciphertext_lengths={
            "FrodoKEM-1344-SHAKE": FRODO_1344_SALTED_CT_LEN,
            "eFrodoKEM-1344-SHAKE": FRODO_1344_UNSALTED_CT_LEN,
            "FrodoKEM-1344-AES": FRODO_1344_SALTED_CT_LEN,
            "eFrodoKEM-1344-AES": FRODO_1344_UNSALTED_CT_LEN,
        },
    )
    reg_016_ephemeral_only = CipherSuiteRegistry(
        enabled_kems={"ML-KEM-1024", "eFrodoKEM-1344-SHAKE"},
        enabled_sigs={"ML-DSA-87", "SLH_DSA_PURE_SHA2_256F"},
        kem_ciphertext_lengths={"eFrodoKEM-1344-SHAKE": FRODO_1344_UNSALTED_CT_LEN},
    )
    reg_016_ephemeral_optin = CipherSuiteRegistry(
        enabled_kems={"ML-KEM-1024", "eFrodoKEM-1344-SHAKE"},
        enabled_sigs={"ML-DSA-87", "SLH_DSA_PURE_SHA2_256F"},
        kem_ciphertext_lengths={"eFrodoKEM-1344-SHAKE": FRODO_1344_UNSALTED_CT_LEN},
        allow_ephemeral_frodo=True,
    )

    assert reg_015.resolve_profile("paranoid") == SUITE_PARANOID_SLH_DSA
    assert reg_015.is_suite_supported(SUITE_PARANOID_SALTED_SLH_DSA) is False
    assert reg_015.resolve_kem_provider("FrodoKEM-1344-SHAKE") == "FrodoKEM-1344-SHAKE"

    assert reg_016_salted_only.resolve_profile("paranoid") == SUITE_PARANOID_SALTED_SLH_DSA
    assert reg_016_salted_only.is_suite_supported(SUITE_PARANOID_SLH_DSA) is False
    assert reg_016_salted_only.is_suite_supported(SUITE_PARANOID_FALLBACK_SLH_DSA) is False
    assert (
        reg_016_salted_only.is_suite_supported(SUITE_PARANOID_FALLBACK_SALTED_SLH_DSA)
        is True
    )
    assert reg_016_salted_only.resolve_kem_provider("FrodoKEM-1344-SHAKE-salted") == "FrodoKEM-1344-SHAKE"

    # On 0.16 with both salted and eFrodoKEM: default prefers salted and excludes eFrodoKEM
    # from reusable identity selection, while allowing decryption of incoming 0x0123 packets.
    assert reg_016_both_default.resolve_profile("paranoid") == SUITE_PARANOID_SALTED_SLH_DSA
    assert reg_016_both_default.is_suite_supported(SUITE_PARANOID_SLH_DSA) is False
    assert reg_016_both_default.is_suite_supported(SUITE_PARANOID_SLH_DSA, for_decryption=True) is True
    assert reg_016_both_default.resolve_kem_provider("FrodoKEM-1344-SHAKE") is None
    assert reg_016_both_default.resolve_kem_provider("FrodoKEM-1344-SHAKE", allow_ephemeral=True) == "eFrodoKEM-1344-SHAKE"
    assert reg_016_both_default.resolve_kem_provider("FrodoKEM-1344-SHAKE-salted") == "FrodoKEM-1344-SHAKE"

    # An eFrodoKEM-only 0.16 build refuses automatic reusable paranoid generation
    with pytest.raises(RuntimeError):
        reg_016_ephemeral_only.resolve_profile("paranoid")
    assert reg_016_ephemeral_only.is_suite_supported(SUITE_PARANOID_SLH_DSA, for_decryption=True) is True
    assert reg_016_ephemeral_optin.resolve_profile("paranoid") == SUITE_PARANOID_SLH_DSA
    assert reg_016_ephemeral_optin.resolve_kem_provider("FrodoKEM-1344-SHAKE") == "eFrodoKEM-1344-SHAKE"

    # 2. Failed length probe on an ambiguous bare FrodoKEM provider must NOT be cached
    #    as unsalted; retrying once the probe succeeds must classify it accurately.
    probe_attempts = []

    class TransientProbeOQS:
        @staticmethod
        def KeyEncapsulation(alg):
            probe_attempts.append(alg)
            if len(probe_attempts) == 1:
                raise RuntimeError("transient probe failure")

            class _FakeSaltedKem:
                details = {"length_ciphertext": FRODO_1344_SALTED_CT_LEN}

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            return _FakeSaltedKem()

    monkeypatch.setattr(suites_module, "OQS", TransientProbeOQS)
    reg_ambiguous = CipherSuiteRegistry(
        enabled_kems={"ML-KEM-1024", "FrodoKEM-1344-SHAKE"},
        enabled_sigs={"ML-DSA-87", "SLH_DSA_PURE_SHA2_256F"},
    )
    assert reg_ambiguous.is_suite_supported(SUITE_PARANOID_SLH_DSA) is False
    assert reg_ambiguous.is_suite_supported(SUITE_PARANOID_SALTED_SLH_DSA) is True
    assert reg_ambiguous.is_suite_supported(SUITE_PARANOID_SLH_DSA) is False
    monkeypatch.setattr(suites_module, "OQS", oqs)

    # 3. Cross-version round-trip: liboqs 0.15 peer ("FrodoKEM-1344-SHAKE" -> 21,632 B)
    #    interoperates with liboqs 0.16 peer ("eFrodoKEM-1344-SHAKE" -> 21,632 B)
    #    over shared suite 0x0123 using the canonical wire transcript name.
    enabled_live_kems = set(oqs.get_enabled_kem_mechanisms())
    enabled_live_sigs = set(oqs.get_enabled_sig_mechanisms())
    live_frodo_unsalted = None
    for candidate in ("eFrodoKEM-1344-SHAKE", "FrodoKEM-1344-SHAKE"):
        if candidate in enabled_live_kems:
            with oqs.KeyEncapsulation(candidate) as probe_kem:
                if int(probe_kem.details["length_ciphertext"]) == FRODO_1344_UNSALTED_CT_LEN:
                    live_frodo_unsalted = candidate
                    break
    live_sig_backend = (
        "SLH_DSA_PURE_SHA2_256F"
        if "SLH_DSA_PURE_SHA2_256F" in enabled_live_sigs
        else ("SPHINCS+-SHA2-256f-simple" if "SPHINCS+-SHA2-256f-simple" in enabled_live_sigs else None)
    )
    if live_frodo_unsalted is None or "ML-KEM-1024" not in enabled_live_kems or live_sig_backend is None:
        pytest.skip("Requires local unsalted (21,632 B) FrodoKEM-1344-SHAKE, ML-KEM-1024, and hash-based signature")

    real_kem_cls = oqs.KeyEncapsulation
    real_sig_cls = oqs.Signature
    observed_kem_providers = []

    class CrossVersionOQS:
        @staticmethod
        def KeyEncapsulation(alg, *args, **kwargs):
            observed_kem_providers.append(alg)
            if alg in ("FrodoKEM-1344-SHAKE", "eFrodoKEM-1344-SHAKE"):
                return real_kem_cls(live_frodo_unsalted, *args, **kwargs)
            return real_kem_cls(alg, *args, **kwargs)

        @staticmethod
        def Signature(alg, *args, **kwargs):
            if alg == "SLH_DSA_PURE_SHA2_256F":
                return real_sig_cls(live_sig_backend, *args, **kwargs)
            return real_sig_cls(alg, *args, **kwargs)

    monkeypatch.setattr(combiners_module, "OQS", CrossVersionOQS)

    # 0.15 peer ("FrodoKEM-1344-SHAKE") and 0.16 bounded-use opt-in peer ("eFrodoKEM-1344-SHAKE"),
    # plus a default 0.16 peer (allow_ephemeral_frodo=False) verifying decryption compatibility.
    qg_015 = QubitGuard(profile="paranoid", registry=reg_015)
    qg_016_optin = QubitGuard(profile="auto", registry=reg_016_ephemeral_optin)
    qg_016_decrypt_only = QubitGuard(profile="high", registry=reg_016_ephemeral_only)

    peer_015 = qg_015.generate_identity(owner="peer-015")
    peer_016 = qg_016_optin.generate_identity(owner="peer-016", profile="paranoid")
    assert peer_015.public_bundle.default_suite_id == SUITE_PARANOID_SLH_DSA.suite_id
    assert peer_016.public_bundle.default_suite_id == SUITE_PARANOID_SLH_DSA.suite_id

    observed_kem_providers.clear()
    pkt_15_to_16 = qg_015.encrypt(b"hello from 0.15", peer_016.public_bundle, peer_015)
    assert "FrodoKEM-1344-SHAKE" in observed_kem_providers
    meta_15_to_16 = qg_016_optin.inspect(pkt_15_to_16)
    assert meta_15_to_16["suite"]["suite_id_int"] == SUITE_PARANOID_SLH_DSA.suite_id
    assert meta_15_to_16["kem_ciphertext_sizes"][2] == FRODO_1344_UNSALTED_CT_LEN

    # Default 0.16 peer (without allow_ephemeral_frodo) can still decrypt compatibility packet
    observed_kem_providers.clear()
    assert qg_016_decrypt_only.decrypt(pkt_15_to_16, peer_016, peer_015.public_bundle) == b"hello from 0.15"
    assert "eFrodoKEM-1344-SHAKE" in observed_kem_providers

    observed_kem_providers.clear()
    pkt_16_to_15 = qg_016_optin.encrypt(b"hello from 0.16", peer_015.public_bundle, peer_016)
    assert "eFrodoKEM-1344-SHAKE" in observed_kem_providers
    meta_16_to_15 = qg_015.inspect(pkt_16_to_15)
    assert meta_16_to_15["kem_ciphertext_sizes"][2] == FRODO_1344_UNSALTED_CT_LEN

    observed_kem_providers.clear()
    assert qg_015.decrypt(pkt_16_to_15, peer_015, peer_016.public_bundle) == b"hello from 0.16"
    assert "FrodoKEM-1344-SHAKE" in observed_kem_providers


def test_cli_secure_passphrase_inputs_and_post_commit_legacy_error(tmp_path, monkeypatch):
    from QubitGuard import cli as cli_module

    runner = CliRunner()
    alice_dir = tmp_path / "alice"
    bob_dir = tmp_path / "bob"

    # 1. --passphrase-stdin avoids passing secrets in CLI argv
    res_a = runner.invoke(
        cli,
        ["genkeys", "-o", str(alice_dir), "--profile", "balanced", "--passphrase-stdin"],
        input="stdin-secret\n",
    )
    assert res_a.exit_code == 0, res_a.output
    assert "(encrypted)" in res_a.output

    # 2. --passphrase-prompt with confirmation
    res_b = runner.invoke(
        cli,
        ["genkeys", "-o", str(bob_dir), "--profile", "balanced", "--passphrase-prompt"],
        input="prompt-secret\nprompt-secret\n",
    )
    assert res_b.exit_code == 0, res_b.output

    # 3. Conflicting passphrase sources are rejected cleanly
    conflict = runner.invoke(
        cli,
        [
            "genkeys",
            "-o",
            str(tmp_path / "conflict"),
            "--profile",
            "balanced",
            "--passphrase",
            "a",
            "--passphrase-stdin",
        ],
        input="b\n",
    )
    assert conflict.exit_code != 0
    assert "Specify only one of" in conflict.output

    # 4. Encrypt via --passphrase-stdin, decrypt via QUBITGUARD_PASSPHRASE envvar, sign via --passphrase-prompt
    enc_file = tmp_path / "msg.enc"
    res_enc = runner.invoke(
        cli,
        [
            "encrypt",
            "secret without argv",
            "-k",
            str(bob_dir / "public.qgk"),
            "-s",
            str(alice_dir / "private.qgk"),
            "--passphrase-stdin",
            "-o",
            str(enc_file),
        ],
        input="stdin-secret\n",
    )
    assert res_enc.exit_code == 0, res_enc.output

    res_dec = runner.invoke(
        cli,
        [
            "decrypt",
            str(enc_file),
            "-k",
            str(bob_dir / "private.qgk"),
            "-s",
            str(alice_dir / "public.qgk"),
        ],
        env={"QUBITGUARD_PASSPHRASE": "prompt-secret"},
    )
    assert res_dec.exit_code == 0, res_dec.output
    assert "secret without argv" in res_dec.output

    sig_file = tmp_path / "doc.sig"
    res_sign = runner.invoke(
        cli,
        [
            "sign",
            "signed via prompt",
            "-s",
            str(alice_dir / "private.qgk"),
            "--passphrase-prompt",
            "-o",
            str(sig_file),
        ],
        input="stdin-secret\n",
    )
    assert res_sign.exit_code == 0, res_sign.output
    res_ver = runner.invoke(
        cli,
        ["verify", "signed via prompt", str(sig_file), "-k", str(alice_dir / "public.qgk")],
    )
    assert res_ver.exit_code == 0, res_ver.output
    assert "Valid signature" in res_ver.output

    # 5. Ambient QUBITGUARD_PASSPHRASE envvar must NOT break legacy v1 encrypt/decrypt/sign
    if (
        "Kyber512" in oqs.get_enabled_kem_mechanisms()
        and "Dilithium3" in oqs.get_enabled_sig_mechanisms()
    ):
        v1_dir = tmp_path / "v1_env_compat"
        v1_dir.mkdir()
        cm = CryptoManager()
        k_priv, k_pub = cm.generate_key_exchange_pair()
        s_priv, s_pub = cm.generate_signing_pair()
        (v1_dir / "kyber_private_key.bin").write_bytes(k_priv)
        (v1_dir / "kyber_public_key.bin").write_bytes(k_pub)
        (v1_dir / "dilithium_private_key.bin").write_bytes(s_priv)
        (v1_dir / "dilithium_public_key.bin").write_bytes(s_pub)

        env_with_pw = {"QUBITGUARD_PASSPHRASE": "ambient-v2-secret"}
        v1_enc = tmp_path / "v1_env.enc"
        assert runner.invoke(
            cli,
            [
                "encrypt",
                "v1 ok with env",
                "-k",
                str(v1_dir / "kyber_public_key.bin"),
                "-s",
                str(v1_dir / "dilithium_private_key.bin"),
                "-o",
                str(v1_enc),
            ],
            env=env_with_pw,
        ).exit_code == 0
        v1_dec = runner.invoke(
            cli,
            [
                "decrypt",
                str(v1_enc),
                "-k",
                str(v1_dir / "kyber_private_key.bin"),
                "-s",
                str(v1_dir / "dilithium_public_key.bin"),
            ],
            env=env_with_pw,
        )
        assert v1_dec.exit_code == 0, v1_dec.output
        assert "v1 ok with env" in v1_dec.output
        v1_sig = tmp_path / "v1_env.sig"
        assert runner.invoke(
            cli,
            [
                "sign",
                "v1 sign with env",
                "-s",
                str(v1_dir / "dilithium_private_key.bin"),
                "-o",
                str(v1_sig),
            ],
            env=env_with_pw,
        ).exit_code == 0

    # 6. If legacy key generation or .bin write fails AFTER v2 commit in bare genkeys,
    #    v2 is still committed and its paths are reported (even if High is unavailable locally).
    if (
        "Kyber512" in oqs.get_enabled_kem_mechanisms()
        and "Dilithium3" in oqs.get_enabled_sig_mechanisms()
    ):
        import builtins

        high_supported = True
        try:
            CipherSuiteRegistry().resolve_profile("high")
        except RuntimeError:
            high_supported = False

        if not high_supported:
            balanced_qg = QubitGuard(profile="balanced")

            class ControlledV2QubitGuard:
                def __init__(self, *args, **kwargs):
                    pass

                def generate_identity(self, owner, profile):
                    return balanced_qg.generate_identity(owner=owner, profile="balanced")

            monkeypatch.setattr(cli_module, "QubitGuard", ControlledV2QubitGuard)

        real_open = builtins.open
        fail_dir = tmp_path / "legacy_fail"

        def fail_legacy_bin(file, mode="r", *args, **kwargs):
            if str(file).endswith("kyber_private_key.bin") and "w" in mode:
                raise OSError("simulated disk full on legacy write")
            return real_open(file, mode, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", fail_legacy_bin)
        res_partial = runner.invoke(cli, ["genkeys", "-o", str(fail_dir)])
        assert res_partial.exit_code != 0
        assert "Committed v2 keypair" in res_partial.output
        assert str(fail_dir / "public.qgk") in res_partial.output
        assert str(fail_dir / "private.qgk") in res_partial.output
        monkeypatch.setattr(builtins, "open", real_open)

        # Legacy keygen exception must also happen AFTER v2 commit and report v2 paths
        fail_gen_dir = tmp_path / "legacy_keygen_fail"

        def fail_legacy_keygen(self):
            raise RuntimeError("simulated legacy keygen failure")

        monkeypatch.setattr(cli_module.CryptoManager, "generate_key_exchange_pair", fail_legacy_keygen)
        res_gen_partial = runner.invoke(cli, ["genkeys", "-o", str(fail_gen_dir)])
        assert res_gen_partial.exit_code != 0
        assert "Committed v2 keypair" in res_gen_partial.output
        assert (fail_gen_dir / "public.qgk").exists()
        assert (fail_gen_dir / "private.qgk").exists()


def test_coarse_timestamp_filesystem_adjustment_escalates_or_fails(tmp_path, monkeypatch):
    from QubitGuard.cli import _stage_and_save_v2_keypair

    qg = QubitGuard(profile="balanced")
    identity = qg.generate_identity(owner="coarse")
    stale_bin = tmp_path / "kyber_public_key.bin"
    stale_bin.write_bytes(b"stale")
    base_ns = (stale_bin.stat().st_mtime_ns // 2_000_000_000) * 2_000_000_000 + 2_000_000_000
    os.utime(stale_bin, ns=(base_ns, base_ns))

    real_utime = os.utime
    recorded_deltas = []

    def fat_2s_utime(path, *, ns=None, **kwargs):
        if ns is not None and Path(path).name.startswith(".public.qgk."):
            atime_ns, mtime_ns = ns
            recorded_deltas.append(mtime_ns - base_ns)
            # Simulate 2-second FAT timestamp truncation
            quantized = (mtime_ns // 2_000_000_000) * 2_000_000_000
            return real_utime(path, ns=(atime_ns, quantized), **kwargs)
        return real_utime(path, ns=ns, **kwargs) if ns is not None else real_utime(path, **kwargs)

    monkeypatch.setattr(os, "utime", fat_2s_utime)
    pub_path, _ = _stage_and_save_v2_keypair(
        identity, tmp_path, ensure_newer_than=(stale_bin,)
    )
    assert pub_path.stat().st_mtime_ns > stale_bin.stat().st_mtime_ns
    assert 2_000_000_000 in recorded_deltas

    # If the filesystem refuses to advance mtime at all, rotation must fail cleanly
    fail_dir = tmp_path / "stuck_mtime"
    fail_dir.mkdir()
    stuck_bin = fail_dir / "kyber_public_key.bin"
    stuck_bin.write_bytes(b"stale")
    future_ns = stuck_bin.stat().st_mtime_ns + 60_000_000_000
    real_utime(stuck_bin, ns=(future_ns, future_ns))

    def noop_utime(path, *, ns=None, **kwargs):
        if Path(path).name.startswith(".public.qgk."):
            return None
        return real_utime(path, ns=ns, **kwargs) if ns is not None else real_utime(path, **kwargs)

    monkeypatch.setattr(os, "utime", noop_utime)
    with pytest.raises(OSError, match="strictly newer"):
        _stage_and_save_v2_keypair(identity, fail_dir, ensure_newer_than=(stuck_bin,))
    assert not (fail_dir / "public.qgk").exists()
    assert not (fail_dir / "private.qgk").exists()


@pytest.mark.parametrize(
    ("size_delta", "archive", "expected"),
    [
        (-1, False, SUITE_HIGH),
        (0, False, SUITE_HIGH),
        (1, False, SUITE_PARANOID),
        (1, True, SUITE_PARANOID_ARCHIVE),
    ],
)
def test_auto_negotiation_at_payload_cutoff(size_delta, archive, expected):
    registry = CipherSuiteRegistry(
        enabled_kems={"ML-KEM-1024", "FrodoKEM-1344-SHAKE", "Classic-McEliece-6960119f"},
        enabled_sigs={"ML-DSA-87", "SPHINCS+-SHA2-256f-simple", "SPHINCS+-SHAKE-256s-simple"},
        kem_ciphertext_lengths={"FrodoKEM-1344-SHAKE": FRODO_1344_UNSALTED_CT_LEN},
    )
    selected = registry.select_compatible_suite(
        "auto",
        recipient_kem_algs=set(SUITE_PARANOID.kems) | set(SUITE_PARANOID_ARCHIVE.kems),
        sender_sig_algs=set(SUITE_HIGH.signatures)
        | set(SUITE_PARANOID.signatures)
        | set(SUITE_PARANOID_ARCHIVE.signatures),
        payload_size=AUTO_PARANOID_PAYLOAD_THRESHOLD + size_delta,
        archive=archive,
    )
    assert selected == expected


@pytest.mark.parametrize(
    ("allowed_suite_ids", "missing_kem", "missing_sig"),
    [
        pytest.param([], None, None, id="empty-suite-policy"),
        pytest.param([SUITE_HIGH.suite_id], "ML-KEM-1024", None, id="recipient-missing-kem"),
        pytest.param([SUITE_HIGH.suite_id], None, "ML-DSA-87", id="sender-missing-signing-key"),
    ],
)
def test_auto_negotiation_requires_policy_and_both_parties_keys(
    allowed_suite_ids, missing_kem, missing_sig
):
    registry = CipherSuiteRegistry(enabled_kems={"ML-KEM-1024"}, enabled_sigs={"ML-DSA-87"})

    with pytest.raises(ValueError, match="No mutually compatible post-quantum cipher suite"):
        registry.select_compatible_suite(
            "auto",
            recipient_kem_algs=set(SUITE_HIGH.kems) - {missing_kem},
            sender_sig_algs=set(SUITE_HIGH.signatures) - {missing_sig},
            allowed_suite_ids=allowed_suite_ids,
        )


@pytest.mark.parametrize(
    ("algorithms", "public_keys", "ciphertexts", "secrets"),
    [
        pytest.param((), (), (), (), id="no-components"),
        pytest.param(("X25519",), (), (b"ct",), (b"ss",), id="missing-public-key"),
        pytest.param(("X25519",), (b"pk",), (), (b"ss",), id="missing-ciphertext"),
        pytest.param(("X25519",), (b"pk",), (b"ct",), (b"ss", b"extra"), id="extra-secret"),
    ],
)
def test_kem_combiner_rejects_unpaired_inputs(algorithms, public_keys, ciphertexts, secrets):
    with pytest.raises(ValueError, match="Mismatched or empty KEM combiner inputs"):
        combine_kem_secrets(
            SUITE_BALANCED.suite_id, b"salt", algorithms, public_keys, ciphertexts, secrets
        )


def test_decrypt_checks_recipient_policy_and_signature_before_decapsulation(monkeypatch):
    from QubitGuard import hybrid

    qg = QubitGuard(profile="balanced")
    sender = qg.generate_identity(owner="sender")
    recipient = qg.generate_identity(owner="recipient")
    packet = qg.encrypt(b"", recipient.public_bundle, sender)
    assert qg.decrypt(packet, recipient, sender.public_bundle) == b""

    restricted_recipient = replace(
        recipient, public_bundle=replace(recipient.public_bundle, supported_suites=[])
    )

    def unexpected_decapsulation(*args, **kwargs):
        pytest.fail("Decapsulation must run only after policy and signature checks pass")

    monkeypatch.setattr(hybrid, "hybrid_decapsulate", unexpected_decapsulation)

    with pytest.raises(ValueError, match="recipient key policy"):
        qg.decrypt(packet, restricted_recipient, sender.public_bundle)
    with pytest.raises(ValueError, match="Multi-signature verification failed"):
        qg.decrypt(_flip_byte(packet, -1), recipient, sender.public_bundle)


@pytest.mark.parametrize(
    ("suffix", "format_args", "expected_version"),
    [
        (".json", [], 1),
        (".qgk", [], 2),
        (".json", ["--format", "v2"], 2),
    ],
)
def test_cli_export_selects_format_with_newer_legacy_keys(
    tmp_path, suffix, format_args, expected_version
):
    key_dir = tmp_path / "alice_keys"
    bundle = PublicKeyBundle(
        profile="balanced",
        default_suite_id=SUITE_BALANCED.suite_id,
        supported_suites=[SUITE_BALANCED.suite_id],
        kem_public_keys={"X25519": b"v2-kem"},
        sig_public_keys={"Ed25519": b"v2-signature"},
        owner="alice",
    )
    public_path = bundle.save(key_dir / "public.qgk")
    os.utime(public_path, (1_700_000_000, 1_700_000_000))
    legacy_keys = {
        "kyber_public_key.bin": b"legacy-kem",
        "dilithium_public_key.bin": b"legacy-signature",
    }
    for filename, key in legacy_keys.items():
        path = key_dir / filename
        path.write_bytes(key)
        os.utime(path, (1_700_000_010, 1_700_000_010))

    runner = CliRunner()
    exported = tmp_path / f"exported{suffix}"
    result = runner.invoke(cli, ["export-keys", str(exported), "-k", str(key_dir), *format_args])
    assert result.exit_code == 0, result.output

    if expected_version == 2:
        assert PublicKeyBundle.load(exported) == bundle
    else:
        document = json.loads(exported.read_text(encoding="utf-8"))
        assert base64.b64decode(document["public_key"]) == legacy_keys["kyber_public_key.bin"]
        assert base64.b64decode(document["signing_public_key"]) == legacy_keys["dilithium_public_key.bin"]

        imported = tmp_path / "imported"
        result = runner.invoke(cli, ["import-keys", str(exported), "-o", str(imported)])
        assert result.exit_code == 0, result.output
        assert (imported / "public_key.bin").read_bytes() == legacy_keys["kyber_public_key.bin"]
        assert (imported / "signing_public_key.bin").read_bytes() == legacy_keys["dilithium_public_key.bin"]
