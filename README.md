# QubitGuard - Crypto-Agile Post-Quantum Cryptographic Tools

QubitGuard is a Python package providing **crypto-agile, multi-family hybrid post-quantum cryptography** for secure communication and long-term data protection.

Instead of forcing users to pick individual algorithms or manage separate keys manually, QubitGuard automatically combines independent mathematical families (**classical ECC + NIST standardized lattices + unstructured lattices / code-based KEMs + hash-based signatures**) behind simple security profiles and self-describing `v2` packets, while preserving full backwards compatibility with legacy `v1` (`Kyber512` + `Dilithium3`) workflows.

## Features

- **Transparent Multi-Family Hybrid Cryptography (`v2`)**:
  - **Transcript-bound KEM Combiner (`HKDF-SHA512`)**: combines shared secrets from multiple KEM families so confidentiality holds as long as *at least one* KEM remains unbroken.
  - **Strict Multi-Signatures**: signs with every signature scheme in the suite and requires *all* signatures to verify.
  - **Self-Describing Anti-Downgrade Packets (`QGV2` / `QGS2`)**: authenticates the full header (`version`, `suite_id`, `salt`, `iv`, KEM ciphertexts) via `AES-256-GCM` AAD and covers it with digital signatures.
- **High-Level Security Profiles**: choose `balanced`, `high`, `paranoid`, `paranoid-archive`, or `auto` — decryption and verification auto-detect the suite from the packet header with zero extra flags.
- **[⚠️ IMPORTANT: REVIEW REQUIRED] New Feature Flag**: The ability to select between specific signature schemes (e.g., pure `SPHINCS+` vs. hybrid) is now exposed via a new optional `--signature-family <family>` flag on the `qubitguard sign` command, allowing for highly specialized deployments that bypass the standard multi-signature aggregation if necessary. This overrides profile settings where applicable.
- **Packet Inspection (`inspect`)**: inspect packet version, profile, algorithms, and size breakdown without decrypting.
- **Legacy `v1` Compatibility**: continues supporting `CryptoManager`, `KeyManager`, `AuditLog`, and legacy `.bin` key/packet formats.

## Security Profiles

Run `qubitguard profiles` to see the exact algorithms resolved on your local `liboqs` installation:

| Profile | KEM Combiner (`HKDF-SHA512`) | Multi-Signature | Symmetric | Use Case |
| --- | --- | --- | --- | --- |
| `balanced` | `X25519` + `ML-KEM-768` | `Ed25519` + `ML-DSA-65` | `AES-256-GCM` | Fast NIST Level 3 hybrid |
| `high` *(default)* | `X25519` + `ML-KEM-1024` | `Ed25519` + `ML-DSA-87` | `AES-256-GCM` | NIST Level 5 / CNSA 2.0 hybrid |
| `paranoid` | `X25519` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE` | `Ed25519` + `SPHINCS+-SHA2-256f-simple` | `AES-256-GCM` | Multi-family defense-in-depth (adds unstructured lattice KEM + hash-based signature) |
| `paranoid-archive` | `X25519` + `ML-KEM-1024` + `Classic-McEliece-6960119f` | `Ed25519` + `SPHINCS+-SHAKE-256s-simple` | `AES-256-GCM` | Long-term archival (adds code-based KEM + compact hash-based signature) |
| `auto` | Multi-suite bundle | Multi-suite bundle | `AES-256-GCM` | Selects `high` for small payloads (`<= 64 KiB`), `paranoid` for large/archival payloads, and automatically negotiates the strongest mutually allowed suite |

> **No silent downgrade**: if the local `liboqs` build lacks an algorithm for a profile, QubitGuard only falls back within the same post-quantum security guarantee and never downgrades silently to classical-only cryptography. Recipient key bundles also enforce their declared `supported_suites` policy on decryption.

Paranoid suites also have SLH-DSA variants for builds that enable them, with distinct wire suite IDs for unsalted (`eFrodoKEM` / liboqs ≤ 0.15 `FrodoKEM`) and salted (liboqs ≥ 0.16 `FrodoKEM`) variants. On liboqs ≥ 0.16, salted FrodoKEM is preferred for reusable identities; ephemeral `eFrodoKEM` stays excluded from automatic selection unless `allow_ephemeral_frodo=True` is explicitly enabled, while remaining readable for decryption compatibility. Explicit `paranoid-archive` key generation requires a supported suite with Classic McEliece.

## Installation

### Prerequisites

- Python 3.8 or higher
- `liboqs` shared library (0.14.0+ recommended for `ML-KEM`, `ML-DSA`, `FrodoKEM`, `Classic-McEliece`, and `SPHINCS+`)

### Local / Development Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install --use-pep517 -e .
```

## Quick Start (v2 Transparent Workflow)

### 1. Check Available Profiles

```bash
qubitguard profiles
```

### 2. Generate Unified Key Bundles (with Optional Passphrase Encryption)

```bash
# Alice generates an adaptive multi-suite identity protected with an interactive passphrase prompt
qubitguard genkeys --profile auto --passphrase-prompt -o alice_keys

# Bob generates a paranoid multi-family identity (or pipe passphrase via --passphrase-stdin / QUBITGUARD_PASSPHRASE)
qubitguard genkeys --profile paranoid --passphrase-prompt -o bob_keys
```

Each directory receives a single shareable `public.qgk` and a private `private.qgk` (stored with `0600` permissions).

### 3. Encrypt, Inspect, and Decrypt Transparently

```bash
# Alice encrypts to Bob — QubitGuard automatically negotiates Bob's paranoid suite
qubitguard encrypt "Hello Bob! Quantum-resistant multi-family message." \
    -k bob_keys/public.qgk \
    -s alice_keys/private.qgk \
    --passphrase-prompt \
    -o message_to_bob.enc

# Inspect packet metadata without keys or decryption
qubitguard inspect message_to_bob.enc

# Bob decrypts and verifies — suite is auto-detected from the packet header
qubitguard decrypt message_to_bob.enc \
    -k bob_keys/private.qgk \
    -s alice_keys/public.qgk \
    --passphrase-prompt
```

### 4. Detached Multi-Signatures

```bash
# Sign with all signature algorithms in the identity's suite
qubitguard sign "Authentic document from Alice" \
    -s alice_keys/private.qgk \
    --passphrase-prompt \
    -o document.sig

# Verify (requires ALL signatures in the suite to pass)
qubitguard verify "Authentic document from Alice" document.sig \
    -k alice_keys/public.qgk
```

## Python API (`v2`)

```python
from QubitGuard import QubitGuard

# Choose "balanced", "high", "paranoid", "paranoid-archive", or "auto"
qg = QubitGuard(profile="paranoid")

alice = qg.generate_identity(owner="alice")
bob = qg.generate_identity(owner="bob")

# Save passphrase-protected private bundle and shareable public bundle
alice.save_private("alice_private.qgk", passphrase="strong-passphrase")
alice.save_public("alice_public.qgk")

# Encrypt and multi-sign transparently
packet = qg.encrypt(
    b"Secret message protected across multiple cryptographic families",
    recipient_public=bob.public_bundle,
    sender_identity=alice,
)

# Inspect metadata without decrypting
info = qg.inspect(packet)
print(info["suite"]["name"], info["suite"]["kems"], info["suite"]["signatures"])

# Decrypt and verify all signatures automatically
plaintext = qg.decrypt(
    packet,
    recipient_identity=bob,
    sender_public=alice.public_bundle,
)
assert plaintext == b"Secret message protected across multiple cryptographic families"
```

## CLI Reference

- `qubitguard profiles` — list supported security profiles and resolved algorithms.
- `qubitguard genkeys -o <dir> [--profile <profile>] [--passphrase-prompt | --passphrase-stdin | --passphrase <pass>] [--owner <name>]` — generate key bundles (also generates legacy `v1` `.bin` files when called without `--profile`/passphrase options **and** the installed `liboqs` enables both `Kyber512` and `Dilithium3`; reads `QUBITGUARD_PASSPHRASE` env var for v2).
- `qubitguard encrypt <message> -k <recipient_public> -s <sender_private> [-o <file>] [--profile <profile>] [--archive] [--passphrase-prompt | --passphrase-stdin | --passphrase <pass>]` — encrypt and sign (auto-detects `v2` `.qgk` or legacy `v1` `.bin`).
- `qubitguard decrypt <file> -k <recipient_private> -s <sender_public> [--passphrase-prompt | --passphrase-stdin | --passphrase <pass>]` — auto-detect `v1`/`v2` format, verify signatures, and decrypt.
- `qubitguard sign <message> -s <sender_private> [-o <file>] [--profile <profile>] [--passphrase-prompt | --passphrase-stdin | --passphrase <pass>]` — create a detached signature.
- `qubitguard verify <message> <sig_file> -k <sender_public>` — verify a detached signature (`v1` or `v2`).
- `qubitguard inspect <file> [--json-output]` — inspect packet/signature version, profile, algorithms, and byte sizes without decrypting.
- `qubitguard export-keys <output_file> --key-dir <dir>` — export public keys (`v2` `.qgk` or `v1` JSON).
- `qubitguard import-keys <input_file> -o <dir>` — import public keys (`v2` `.qgk` or `v1` JSON).

## Legacy `v1` API Compatibility

Existing `v1` APIs (`CryptoManager`, `KeyManager`, `AuditLog`) remain fully supported:

```python
from QubitGuard.crypto_manager import CryptoManager, KeyManager, AuditLog

crypto_manager = CryptoManager()
key_manager = KeyManager(crypto_manager)
audit_log = AuditLog(crypto_manager)

user_id = "user123"
private_key, public_key = key_manager.generate_new_key_pair(user_id)
sign_priv, sign_pub = crypto_manager.generate_signing_pair()
crypto_manager.signing_private_key = sign_priv
crypto_manager.signing_public_key = sign_pub

encrypted = crypto_manager.encrypt_data(b"Secret message", public_key)
decrypted = crypto_manager.decrypt_data(encrypted, private_key, sign_pub)
audit_log.log_event("Encryption operation completed")
audit_log.close()
```

## Development & Testing

```bash
python -m pytest tests/ -v
```

## Security Notes

- Always protect private key bundles on disk with `--passphrase-prompt`, `--passphrase-stdin`, `QUBITGUARD_PASSPHRASE`, or `passphrase=...` (AES-256-GCM with Argon2id or scrypt) or a Hardware Security Module (HSM). Avoid passing secrets via `--passphrase` arguments on multi-user systems where process lists or command logs are visible.
- Rotate identity keys periodically and protect audit log databases with backups and access controls.
- Keep `liboqs`, `liboqs-python`, and `cryptography` up to date for side-channel and implementation fixes.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
