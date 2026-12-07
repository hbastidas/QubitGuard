"""Comprehensive tests for crypto-agile QubitGuard v2 hybrid suites,
KEM/multi-signature combiners, transparent auto-selection, passphrase-protected
key bundles, anti-downgrade tamper resistance, CLI workflows, and v1 compatibility.
"""

import json
import os
import stat
import struct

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
from QubitGuard.suites import AUTO_PARANOID_PAYLOAD_THRESHOLD, SUITE_HIGH_FALLBACK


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
    assert "SPHINCS+-SHAKE-256s-simple" in meta["suite"]["signatures"]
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
    assert large_meta["suite"]["profile"] == "paranoid"
    assert "FrodoKEM-1344-SHAKE" in large_meta["suite"]["kems"]
    assert qg.decrypt(large_packet, recipient_identity=bob, sender_public=alice.public_bundle) == large_msg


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


# ---------------------------------------------------------------------------
# 5. Backwards compatibility with legacy v1 packets
# ---------------------------------------------------------------------------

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
    assert meta["suite"]["signatures"] == ["Dilithium3"]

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
        assert "paranoid-v2" in res_enc.output

        # 5. Inspect packet without keys
        res_ins = runner.invoke(cli, ["inspect", enc_file, "--json-output"])
        assert res_ins.exit_code == 0, res_ins.output
        inspected = json.loads(res_ins.output)
        assert inspected["version"] == 2
        assert inspected["suite"]["profile"] == "paranoid"
        assert "FrodoKEM-1344-SHAKE" in inspected["suite"]["kems"]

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
