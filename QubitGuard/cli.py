"""
CLI commands for QubitGuard operations.

Provides a transparent command-line interface supporting:
- Unified multi-algorithm v2 key bundles (`.qgk`) with security profiles
  (`balanced`, `high`, `paranoid`, `paranoid-archive`, `auto`) and optional
  passphrase encryption (Argon2id or scrypt, with AES-256-GCM).
- Automatic cipher-suite detection on decrypt and verify.
- Packet/signature inspection without decrypting (`inspect`).
- Full backwards compatibility with legacy v1 `.bin` key files and packets.
"""

import base64
import datetime
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

import click
import oqs as OQS

from .crypto_manager import CryptoManager
from .hybrid import (
    Identity,
    KEYPAIR_JOURNAL_FILENAME,
    KeypairRotationError,
    PublicKeyBundle,
    QubitGuard,
    VALID_INSPECT_TYPES,
    _is_managed_keypair_dir,
    _recover_pending_rotation_locked,
    _write_json_atomic,
    inspect_packet,
    is_v2_key_bundle_file,
    is_v2_packet,
    is_v2_signature,
    keypair_lock as _keypair_lock,
    load_managed_public_bundle,
    recover_pending_keypair_rotation,
)
from .suites import CipherSuiteRegistry, VALID_PROFILES


@click.group()
def cli():
    """QubitGuard CLI - Crypto-agile post-quantum cryptographic tools."""
    pass


def _resolve_passphrase(
    passphrase,
    passphrase_stdin: bool = False,
    passphrase_prompt: bool = False,
    *,
    allow_env: bool = True,
    confirm: bool = False,
):
    """Resolve a bundle passphrase from CLI option, stdin, prompt, or envvar."""
    explicit_sources = (
        (passphrase is not None)
        + bool(passphrase_stdin)
        + bool(passphrase_prompt)
    )
    if explicit_sources > 1:
        raise click.ClickException(
            "Specify only one of --passphrase, --passphrase-stdin, or --passphrase-prompt"
        )
    if passphrase_stdin:
        line = sys.stdin.readline()
        return line.rstrip("\r\n")
    if passphrase_prompt:
        return click.prompt("Passphrase", hide_input=True, confirmation_prompt=confirm)
    if passphrase is not None:
        return passphrase
    if allow_env:
        return os.environ.get("QUBITGUARD_PASSPHRASE")
    return None


def _stage_and_save_v2_keypair(
    identity, output_dir: Path, passphrase=None, *, ensure_newer_than=()
):
    """Stage both bundles, journal the rotation, and serialize replacement and recovery."""
    pub_target = output_dir / "public.qgk"
    priv_target = output_dir / "private.qgk"
    journal_path = output_dir / KEYPAIR_JOURNAL_FILENAME
    staged = []
    keep_recovery_state = False

    try:
        for target in (pub_target, priv_target):
            fd, name = tempfile.mkstemp(
                dir=str(output_dir), prefix=f".{target.name}.", suffix=".tmp"
            )
            if target is priv_target and hasattr(os, "fchmod"):
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            staged.append(Path(name))
            os.close(fd)
        pub_tmp, priv_tmp = staged
        identity.save_private(priv_tmp, passphrase=passphrase)
        identity.save_public(pub_tmp)

        with _keypair_lock(output_dir):
            _recover_pending_rotation_locked(output_dir)

            if ensure_newer_than:
                stale_mtimes = [p.stat().st_mtime_ns for p in ensure_newer_than if p.exists()]
                if stale_mtimes:
                    max_stale = max(stale_mtimes)
                    pub_stat = pub_tmp.stat()
                    if pub_stat.st_mtime_ns <= max_stale:
                        for delta_ns in (
                            1_000_000,
                            1_000_000_000,
                            2_000_000_000,
                            4_000_000_000,
                        ):
                            os.utime(
                                pub_tmp,
                                ns=(pub_stat.st_atime_ns, max_stale + delta_ns),
                            )
                            pub_stat = pub_tmp.stat()
                            if pub_stat.st_mtime_ns > max_stale:
                                break
                        else:
                            raise OSError(
                                "Failed to set v2 public bundle mtime strictly newer "
                                "than stale legacy .bin files on this filesystem"
                            )

            priv_backup = None
            original_priv_sha256 = None
            journal_written = False
            try:
                if priv_target.exists():
                    orig_priv_bytes = priv_target.read_bytes()
                    original_priv_sha256 = hashlib.sha256(orig_priv_bytes).hexdigest()
                    fd, name = tempfile.mkstemp(
                        dir=str(output_dir), prefix=".private.qgk.", suffix=".bak"
                    )
                    if hasattr(os, "fchmod"):
                        try:
                            os.fchmod(fd, 0o600)
                        except OSError:
                            pass
                    priv_backup = Path(name)
                    with os.fdopen(fd, "wb") as backup:
                        backup.write(orig_priv_bytes)
                        backup.flush()
                        os.fsync(backup.fileno())

                _write_json_atomic(
                    journal_path,
                    {
                        "version": 1,
                        "priv_tmp": priv_tmp.name,
                        "pub_tmp": pub_tmp.name,
                        "priv_backup": priv_backup.name if priv_backup is not None else None,
                        "had_existing_priv": priv_backup is not None,
                        "original_priv_sha256": original_priv_sha256,
                    },
                    mode=0o600,
                )
                journal_written = True
                keep_recovery_state = True
                os.replace(priv_tmp, priv_target)
                os.replace(pub_tmp, pub_target)
                keep_recovery_state = False
            except (OSError, KeyboardInterrupt):
                # An interrupt can arrive after replace succeeded but before
                # Python executes its next statement. The staged paths record
                # which renames actually happened while we still hold the lock.
                if pub_tmp.exists() and not priv_tmp.exists():
                    try:
                        if priv_backup is None:
                            priv_target.unlink()
                        else:
                            os.replace(priv_backup, priv_target)
                    except (OSError, KeyboardInterrupt) as exc:
                        if priv_backup is not None and priv_backup.exists():
                            recovery = f"Previous private key retained at {priv_backup}"
                        elif priv_backup is not None:
                            recovery = f"Check the restored private key at {priv_target}"
                        else:
                            recovery = f"Check for the unpaired private key at {priv_target}"
                        raise click.ClickException(
                            f"Key pair recovery was interrupted or failed. {recovery}"
                        ) from exc
                keep_recovery_state = False
                raise
            finally:
                if not keep_recovery_state:
                    if priv_backup is not None:
                        _remove_staged_file(priv_backup)
                    if journal_written:
                        _remove_staged_file(journal_path)
        return pub_target, priv_target
    finally:
        if not keep_recovery_state:
            for path in staged:
                _remove_staged_file(path)


def _remove_staged_file(path: Path):
    try:
        path.unlink()
    except OSError:
        pass


@cli.command()
def profiles():
    """List available security profiles and resolved hybrid algorithm suites."""
    registry = CipherSuiteRegistry()
    available = registry.list_available_profiles()
    click.echo("🔐 Available QubitGuard security profiles:")
    for name, info in available.items():
        if info.get("supported", True) is False:
            click.echo(f"   • {name}: unavailable ({info.get('reason')})")
            continue
        kems = " + ".join(info["kems"])
        sigs = " + ".join(info["signatures"])
        click.echo(f"   • {name} ({info['name']}, suite {info['suite_id']}, NIST L{info['security_level']}):")
        click.echo(f"       KEM:        {kems}")
        click.echo(f"       Signatures: {sigs}")
        click.echo(f"       Symmetric:  {info['aead']} / {info['kdf']}")
    click.echo(
        "   • auto: generates a multi-suite bundle and transparently selects 'high' "
        "for small payloads or 'paranoid' for large/archival payloads."
    )


@cli.command()
@click.option(
    '--output-dir', '-o', default='.',
    help='Directory to store the generated keys',
)
@click.option(
    '--profile', '-p',
    type=click.Choice(VALID_PROFILES, case_sensitive=False),
    default=None,
    help='Security profile for unified v2 hybrid key bundle (balanced, high, paranoid, paranoid-archive, auto)',
)
@click.option(
    '--passphrase',
    default=None,
    help='Optional passphrase to encrypt the private key bundle with AES-256-GCM (Argon2id or scrypt); prefer QUBITGUARD_PASSPHRASE, --passphrase-stdin, or --passphrase-prompt',
)
@click.option(
    '--passphrase-stdin',
    is_flag=True,
    default=False,
    help='Read private key bundle passphrase from standard input (avoids exposing it in process arguments)',
)
@click.option(
    '--passphrase-prompt',
    is_flag=True,
    default=False,
    help='Prompt interactively for the private key bundle passphrase without echoing',
)
@click.option(
    '--owner',
    default=None,
    help='Owner label embedded in the public key bundle',
)
def genkeys(output_dir, profile, passphrase, passphrase_stdin, passphrase_prompt, owner):
    """Generate post-quantum key pairs (unified v2 hybrid bundle + v1 compatibility)."""
    explicit_passphrase = (
        passphrase is not None or passphrase_stdin or passphrase_prompt
    )
    resolved_passphrase = _resolve_passphrase(
        passphrase, passphrase_stdin, passphrase_prompt, allow_env=True, confirm=True
    )
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    owner_name = owner or output_dir.name.replace('_keys', '') or 'user'
    target_profile = (profile or 'high').lower()
    explicit_v2 = profile is not None or explicit_passphrase

    identity = None
    pub_bundle_path = None
    priv_bundle_path = None
    v2_skip_reason = None
    stale_legacy_paths = (
        (output_dir / 'kyber_public_key.bin', output_dir / 'dilithium_public_key.bin')
        if explicit_v2
        else ()
    )

    try:
        qg = QubitGuard(profile=target_profile)
        identity = qg.generate_identity(owner=owner_name, profile=target_profile)
    except ValueError as exc:
        raise click.ClickException(str(exc))
    except RuntimeError as exc:
        if explicit_v2:
            raise click.ClickException(str(exc))
        v2_skip_reason = str(exc)

    if identity is not None:
        try:
            pub_bundle_path, priv_bundle_path = _stage_and_save_v2_keypair(
                identity,
                output_dir,
                passphrase=resolved_passphrase,
                ensure_newer_than=stale_legacy_paths,
            )
        except (ValueError, KeypairRotationError, OSError) as exc:
            raise click.ClickException(str(exc))

    # Preserve legacy v1 .bin files when invoked without explicit v2 flags so
    # existing scripts and v1 workflows remain 100% compatible even if v2
    # algorithms are not enabled in the local liboqs build.
    generated_legacy = False
    legacy_skip_reason = None
    if not explicit_v2:
        enabled_kems = set(OQS.get_enabled_kem_mechanisms())
        enabled_sigs = set(OQS.get_enabled_sig_mechanisms())
        legacy_available = "Kyber512" in enabled_kems and "Dilithium3" in enabled_sigs
        if legacy_available:
            try:
                crypto_manager = CryptoManager()
                secret_key, public_key = crypto_manager.generate_key_exchange_pair()
                signing_private_key, signing_public_key = crypto_manager.generate_signing_pair()
                key_files = {
                    output_dir / 'kyber_private_key.bin': secret_key,
                    output_dir / 'kyber_public_key.bin': public_key,
                    output_dir / 'dilithium_private_key.bin': signing_private_key,
                    output_dir / 'dilithium_public_key.bin': signing_public_key,
                }
                for filepath, key_data in key_files.items():
                    with open(filepath, 'wb') as f:
                        f.write(key_data)
                generated_legacy = True
            except Exception as exc:
                if pub_bundle_path is not None and priv_bundle_path is not None:
                    raise click.ClickException(
                        f"Committed v2 keypair ({pub_bundle_path}, {priv_bundle_path}), "
                        f"but failed generating or writing legacy v1 keys: {exc}"
                    ) from exc
                raise click.ClickException(
                    f"Failed generating or writing legacy v1 keys: {exc}"
                ) from exc
        else:
            legacy_skip_reason = (
                "legacy v1 algorithms are unavailable in this liboqs build "
                "(requires Kyber512 and Dilithium3)"
            )

    v2_committed = (
        identity is not None
        and pub_bundle_path is not None
        and priv_bundle_path is not None
    )
    if not v2_committed and not generated_legacy:
        raise click.ClickException(
            f"Unable to generate keys: {legacy_skip_reason or 'legacy v1 generation skipped'}. "
            f"{v2_skip_reason or 'v2 profiles are also unavailable.'}"
        )

    click.echo("✅ Keys generated successfully:")
    if v2_committed:
        click.echo(f"   🛡️  Profile: {target_profile}")
        click.echo(f"   🔑 KEM algorithms: {', '.join(identity.public_bundle.kem_public_keys.keys())}")
        click.echo(f"   ✍️  Signature algorithms: {', '.join(identity.public_bundle.sig_public_keys.keys())}")
        click.echo(f"   📄 Unified public bundle:  {pub_bundle_path}")
        enc_label = " (encrypted)" if resolved_passphrase is not None else ""
        click.echo(f"   📄 Unified private bundle: {priv_bundle_path}{enc_label}")
    elif v2_skip_reason is not None:
        click.echo(f"   ⚠️  Skipped optional v2 hybrid bundle: {v2_skip_reason}")
    if generated_legacy:
        click.echo(f"   📄 Kyber private key saved to: {output_dir}/kyber_private_key.bin")
        click.echo(f"   📄 Kyber public key saved to: {output_dir}/kyber_public_key.bin")
        click.echo(f"   📄 Dilithium private key saved to: {output_dir}/dilithium_private_key.bin")
        click.echo(f"   📄 Dilithium public key saved to: {output_dir}/dilithium_public_key.bin")
    elif legacy_skip_reason is not None:
        click.echo(f"   ⚠️  Skipped optional legacy v1 keys: {legacy_skip_reason}")


@cli.command()
@click.argument('message')
@click.option(
    '--public-key', '-k', required=True, type=click.Path(exists=True),
    help="File containing recipient's public key bundle (.qgk) or legacy v1 public key (.bin)",
)
@click.option(
    '--signing-key', '-s', required=True, type=click.Path(exists=True),
    help="File containing your private key bundle (.qgk) or legacy v1 signing private key (.bin)",
)
@click.option(
    '--output', '-o', default='message.enc',
    help='Output file for the encrypted message',
)
@click.option(
    '--profile', '-p',
    type=click.Choice(VALID_PROFILES, case_sensitive=False),
    default=None,
    help='Optional preferred security profile (defaults to automatic selection)',
)
@click.option(
    '--archive', is_flag=True, default=False,
    help='Prefer archival multi-family suite when supported by key bundles',
)
@click.option(
    '--passphrase', default=None,
    help='Passphrase if your private key bundle is encrypted (or set QUBITGUARD_PASSPHRASE for v2)',
)
@click.option(
    '--passphrase-stdin', is_flag=True, default=False,
    help='Read private key bundle passphrase from standard input',
)
@click.option(
    '--passphrase-prompt', is_flag=True, default=False,
    help='Prompt interactively for the private key bundle passphrase without echoing',
)
def encrypt(
    message, public_key, signing_key, output, profile, archive,
    passphrase, passphrase_stdin, passphrase_prompt,
):
    """Encrypt and sign a message (auto-detects v2 bundles or legacy v1 keys)."""
    explicit_passphrase = (
        passphrase is not None or passphrase_stdin or passphrase_prompt
    )
    pub_is_v2 = is_v2_key_bundle_file(public_key)
    sig_is_v2 = is_v2_key_bundle_file(signing_key)

    if pub_is_v2 or sig_is_v2:
        if not (pub_is_v2 and sig_is_v2):
            raise click.ClickException(
                "Cannot mix v2 (.qgk) key bundles with legacy v1 (.bin) keys"
            )
        resolved_passphrase = _resolve_passphrase(
            passphrase, passphrase_stdin, passphrase_prompt, allow_env=True
        )
        try:
            recipient_bundle = PublicKeyBundle.load(public_key)
            sender_identity = Identity.load_private(signing_key, passphrase=resolved_passphrase)
            qg = QubitGuard(profile=profile or 'auto')
            encrypted_data = qg.encrypt(
                message.encode('utf-8'),
                recipient_public=recipient_bundle,
                sender_identity=sender_identity,
                archive=archive,
                profile=profile,
            )
        except Exception as exc:
            raise click.ClickException(str(exc))

        with open(output, 'wb') as f:
            f.write(encrypted_data)

        meta = inspect_packet(encrypted_data)
        suite = meta['suite']
        click.echo(f"✅ Encrypted message saved to: {output}")
        click.echo(f"   🛡️  Suite: {suite['name']} ({suite['suite_id']})")
        click.echo(f"   🔑 KEM: {' + '.join(suite['kems'])}")
        click.echo(f"   ✍️  Signatures: {' + '.join(suite['signatures'])}")
        return

    # Legacy v1 path: ignore ambient QUBITGUARD_PASSPHRASE, reject explicit flags
    if profile is not None or archive or explicit_passphrase:
        raise click.ClickException(
            "Legacy v1 encryption does not support --profile/--archive/--passphrase; use v2 .qgk key bundles"
        )
    crypto_manager = CryptoManager()
    with open(public_key, 'rb') as f:
        recipient_public_key = f.read()
    with open(signing_key, 'rb') as f:
        crypto_manager.signing_private_key = f.read()
    pub_sig_path = Path(signing_key).parent / 'dilithium_public_key.bin'
    if pub_sig_path.exists():
        with open(pub_sig_path, 'rb') as f:
            crypto_manager.signing_public_key = f.read()

    encrypted_data = crypto_manager.encrypt_data(
        message.encode('utf-8'),
        recipient_public_key,
    )
    with open(output, 'wb') as f:
        f.write(encrypted_data)

    click.echo(f"✅ Encrypted message saved to: {output}")


@cli.command()
@click.argument('encrypted_file', type=click.Path(exists=True))
@click.option(
    '--private-key', '-k', required=True, type=click.Path(exists=True),
    help='File containing your private key bundle (.qgk) or legacy v1 private key (.bin)',
)
@click.option(
    '--sender-signing-key', '-s', required=True, type=click.Path(exists=True),
    help="File containing sender's public key bundle (.qgk) or legacy v1 signing public key (.bin)",
)
@click.option(
    '--passphrase', default=None,
    help='Passphrase if your private key bundle is encrypted (or set QUBITGUARD_PASSPHRASE for v2)',
)
@click.option(
    '--passphrase-stdin', is_flag=True, default=False,
    help='Read private key bundle passphrase from standard input',
)
@click.option(
    '--passphrase-prompt', is_flag=True, default=False,
    help='Prompt interactively for the private key bundle passphrase without echoing',
)
def decrypt(
    encrypted_file, private_key, sender_signing_key,
    passphrase, passphrase_stdin, passphrase_prompt,
):
    """Decrypt and verify a message (auto-detects v1 or v2 suite from packet header)."""
    explicit_passphrase = (
        passphrase is not None or passphrase_stdin or passphrase_prompt
    )
    with open(encrypted_file, 'rb') as f:
        encrypted_data = f.read()

    if is_v2_packet(encrypted_data):
        resolved_passphrase = _resolve_passphrase(
            passphrase, passphrase_stdin, passphrase_prompt, allow_env=True
        )
        try:
            recipient_identity = Identity.load_private(private_key, passphrase=resolved_passphrase)
            sender_bundle = PublicKeyBundle.load(sender_signing_key)
            qg = QubitGuard(profile='auto')
            decrypted_data = qg.decrypt(
                encrypted_data,
                recipient_identity=recipient_identity,
                sender_public=sender_bundle,
            )
            meta = qg.inspect(encrypted_data)
            suite = meta['suite']
            click.echo("✅ Decrypted message:")
            click.echo(f"   🛡️  Verified suite: {suite['name']} ({' + '.join(suite['kems'])} | {' + '.join(suite['signatures'])})")
            click.echo(f"   📝 {decrypted_data.decode('utf-8')}")
        except Exception as exc:
            raise click.ClickException(f"Error decrypting: {exc}")
        return

    # Legacy v1 path: ignore ambient QUBITGUARD_PASSPHRASE, reject explicit flags
    if explicit_passphrase:
        raise click.ClickException(
            "Legacy v1 decryption does not support --passphrase; use v2 .qgk key bundles"
        )
    crypto_manager = CryptoManager()
    with open(private_key, 'rb') as f:
        recipient_private_key = f.read()
    with open(sender_signing_key, 'rb') as f:
        sender_public_key = f.read()

    try:
        decrypted_data = crypto_manager.decrypt_data(
            encrypted_data,
            recipient_private_key,
            sender_public_key,
        )
        click.echo("✅ Decrypted message:")
        click.echo(f"   📝 {decrypted_data.decode('utf-8')}")
    except ValueError as e:
        click.echo(f"❌ Error decrypting: {str(e)}")


@cli.command()
@click.argument('message')
@click.option(
    '--signing-key', '-s', required=True, type=click.Path(exists=True),
    help='File containing your private key bundle (.qgk) or legacy v1 signing private key (.bin)',
)
@click.option(
    '--output', '-o', default='signature.bin',
    help='Output file for the signature',
)
@click.option(
    '--profile', '-p',
    type=click.Choice(VALID_PROFILES, case_sensitive=False),
    default=None,
    help='Optional security profile when signing with a multi-suite bundle',
)
@click.option(
    '--passphrase', default=None,
    help='Passphrase if your private key bundle is encrypted (or set QUBITGUARD_PASSPHRASE for v2)',
)
@click.option(
    '--passphrase-stdin', is_flag=True, default=False,
    help='Read private key bundle passphrase from standard input',
)
@click.option(
    '--passphrase-prompt', is_flag=True, default=False,
    help='Prompt interactively for the private key bundle passphrase without echoing',
)
def sign(
    message, signing_key, output, profile,
    passphrase, passphrase_stdin, passphrase_prompt,
):
    """Sign a message (v2 multi-signature or legacy v1 Dilithium3)."""
    explicit_passphrase = (
        passphrase is not None or passphrase_stdin or passphrase_prompt
    )
    if is_v2_key_bundle_file(signing_key):
        resolved_passphrase = _resolve_passphrase(
            passphrase, passphrase_stdin, passphrase_prompt, allow_env=True
        )
        try:
            sender_identity = Identity.load_private(signing_key, passphrase=resolved_passphrase)
            qg = QubitGuard(profile='auto')
            signature = qg.sign(
                message.encode('utf-8'),
                sender_identity=sender_identity,
                profile=profile,
            )
            with open(output, 'wb') as f:
                f.write(signature)
            meta = qg.inspect(signature)
            suite = meta['suite']
            click.echo(f"✅ Signature saved to: {output}")
            click.echo(f"   ✍️  Suite: {suite['name']} ({' + '.join(suite['signatures'])})")
        except Exception as exc:
            raise click.ClickException(f"Error signing: {exc}")
        return

    if profile is not None or explicit_passphrase:
        raise click.ClickException(
            "Legacy v1 signing does not support --profile/--passphrase; use a v2 .qgk key bundle"
        )
    crypto_manager = CryptoManager()
    with open(signing_key, 'rb') as f:
        crypto_manager.signing_private_key = f.read()

    try:
        signature = crypto_manager.sign_data(message.encode('utf-8'))
        with open(output, 'wb') as f:
            f.write(signature)
        click.echo(f"✅ Signature saved to: {output}")
    except ValueError as e:
        click.echo(f"❌ Error signing: {str(e)}")


@cli.command()
@click.argument('message')
@click.argument('signature', type=click.Path(exists=True))
@click.option(
    '--public-key', '-k', required=True, type=click.Path(exists=True),
    help="File containing signer's public key bundle (.qgk) or legacy v1 public key (.bin)",
)
def verify(message, signature, public_key):
    """Verify the signature of a message (auto-detects v2 multi-signature or v1)."""
    with open(signature, 'rb') as f:
        signature_data = f.read()

    if is_v2_signature(signature_data):
        try:
            sender_bundle = PublicKeyBundle.load(public_key)
            qg = QubitGuard(profile='auto')
            is_valid = qg.verify(
                message.encode('utf-8'),
                signature_data,
                sender_public=sender_bundle,
            )
        except Exception:
            is_valid = False
        if is_valid:
            meta = inspect_packet(signature_data)
            suite = meta['suite']
            click.echo(
                f"✅ Valid signature ({suite['name']}: {' + '.join(suite['signatures'])}): "
                "The message is authentic"
            )
        else:
            click.echo("❌ Invalid signature: The message may have been tampered with")
        return

    crypto_manager = CryptoManager()
    with open(public_key, 'rb') as f:
        public_key_data = f.read()

    is_valid = crypto_manager.verify_signature(
        message.encode('utf-8'),
        signature_data,
        public_key_data,
    )

    if is_valid:
        click.echo("✅ Valid signature: The message is authentic")
    else:
        click.echo("❌ Invalid signature: The message may have been tampered with")


@cli.command()
@click.argument('packet_file', type=click.Path(exists=True))
@click.option('--json-output', 'as_json', is_flag=True, default=False, help='Output inspection metadata as JSON')
@click.option(
    '--type', '-t', 'packet_type',
    type=click.Choice(VALID_INSPECT_TYPES, case_sensitive=False),
    default='auto',
    help='Input type hint (use signature or v1-signature for raw legacy Dilithium3 signatures)',
)
def inspect(packet_file, as_json, packet_type):
    """Inspect a QubitGuard packet or signature without decrypting."""
    data = Path(packet_file).read_bytes()
    try:
        info = inspect_packet(data, packet_type=packet_type)
    except ValueError as exc:
        raise click.ClickException(str(exc))

    if as_json:
        click.echo(json.dumps(info, indent=2))
        return

    suite = info['suite']
    click.echo(f"🔍 QubitGuard Packet Inspection: {packet_file}")
    click.echo(f"   📦 Format version: v{info['version']} ({info['packet_type']})")
    click.echo(f"   🛡️  Profile / Suite: {suite['profile']} / {suite['name']} ({suite['suite_id']})")
    if suite['kems']:
        click.echo(f"   🔑 KEMs:       {' + '.join(suite['kems'])}")
    click.echo(f"   ✍️  Signatures: {' + '.join(suite['signatures']) or 'unspecified'}")
    click.echo(f"   🔒 Symmetric:  {suite['aead']} / {suite['kdf']}")
    click.echo(f"   📏 Total size: {info['total_size']} bytes")
    if 'ciphertext_size' in info:
        kem_part = f"KEMs={info['kem_ciphertext_sizes']} B, " if 'kem_ciphertext_sizes' in info else ""
        click.echo(
            f"   📊 Breakdown:  {kem_part}"
            f"Payload={info['ciphertext_size']} B, "
            f"Signatures={info['signature_block_size']} B"
        )


@cli.command()
@click.argument('output_file', type=click.Path())
@click.option(
    '--key-dir', '-k', required=True, type=click.Path(exists=True),
    help='Directory containing your keys',
)
@click.option(
    '--format', '-f', 'export_format',
    type=click.Choice(['auto', 'v2', 'v1'], case_sensitive=False),
    default='auto',
    help='Export format: auto (default), v2 (.qgk bundle), or v1 (legacy JSON)',
)
def export_keys(output_file, key_dir, export_format):
    """Export your public keys to a file for sharing."""
    key_dir = Path(key_dir)
    if _is_managed_keypair_dir(key_dir):
        try:
            recover_pending_keypair_rotation(key_dir)
        except KeypairRotationError as exc:
            raise click.ClickException(str(exc))

    legacy_kyber = key_dir / 'kyber_public_key.bin'
    legacy_dilithium = key_dir / 'dilithium_public_key.bin'
    v2_public = key_dir / 'public.qgk'

    has_legacy = legacy_kyber.exists() and legacy_dilithium.exists()
    has_v2 = v2_public.exists()
    fmt = (export_format or 'auto').lower()

    if fmt == 'v2':
        if not has_v2:
            raise click.ClickException(f"No v2 public key bundle (public.qgk) found in {key_dir}")
        use_v2 = True
    elif fmt == 'v1':
        if not has_legacy:
            raise click.ClickException(f"No legacy v1 public keys (.bin) found in {key_dir}")
        use_v2 = False
    else:
        if Path(output_file).suffix.lower() == '.qgk':
            if not has_v2:
                raise click.ClickException(
                    f"No v2 public key bundle (public.qgk) found in {key_dir}"
                )
            use_v2 = True
        elif has_v2 and has_legacy:
            v2_mtime = v2_public.stat().st_mtime_ns
            legacy_mtime = max(
                legacy_kyber.stat().st_mtime_ns,
                legacy_dilithium.stat().st_mtime_ns,
            )
            use_v2 = v2_mtime > legacy_mtime
        elif has_v2:
            use_v2 = True
        elif has_legacy:
            use_v2 = False
        else:
            raise click.ClickException(f"No QubitGuard public keys found in {key_dir}")

    if use_v2:
        try:
            bundle = (
                load_managed_public_bundle(key_dir)
                if _is_managed_keypair_dir(key_dir)
                else PublicKeyBundle.load(v2_public)
            )
        except KeypairRotationError as exc:
            raise click.ClickException(str(exc))
        bundle.save(output_file)
        click.echo(f"✅ Public keys exported to: {output_file}")
        click.echo(f"   👤 Owner: {bundle.owner}")
        click.echo(f"   🛡️  Profile: {bundle.profile}")
        click.echo(f"   🕒 Created at: {bundle.created_at}")
        return

    key_paths = {
        'public_key': legacy_kyber,
        'signing_public_key': legacy_dilithium,
    }
    keys_data = {}
    for key_type, path in key_paths.items():
        with open(path, 'rb') as f:
            keys_data[key_type] = f.read()

    keys = {
        'public_key': base64.b64encode(keys_data['public_key']).decode('utf-8'),
        'signing_public_key': base64.b64encode(keys_data['signing_public_key']).decode('utf-8'),
        'created_at': str(datetime.datetime.now()),
        'owner': Path(key_dir).name.replace('_keys', ''),
    }
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(keys, f, indent=2)

    click.echo(f"✅ Public keys exported to: {output_file}")
    click.echo(f"   👤 Owner: {keys['owner']}")
    click.echo(f"   🕒 Created at: {keys['created_at']}")


@cli.command()
@click.argument('input_file', type=click.Path(exists=True))
@click.option(
    '--output-dir', '-o', required=True,
    help='Directory to store the imported keys',
)
def import_keys(input_file, output_dir):
    """Import public keys from another user (supports v2 .qgk and legacy v1 JSON)."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if is_v2_key_bundle_file(input_file):
        bundle = PublicKeyBundle.load(input_file)
        out_path = bundle.save(output_dir / 'public.qgk')
        click.echo(f"✅ Public keys imported to: {out_path}")
        click.echo(f"   👤 Owner: {bundle.owner}")
        click.echo(f"   🛡️  Profile: {bundle.profile}")
        click.echo(f"   🕒 Created at: {bundle.created_at}")
        return

    with open(input_file, encoding='utf-8') as f:
        keys = json.load(f)

    decoded_keys = {
        output_dir / 'public_key.bin': base64.b64decode(keys['public_key']),
        output_dir / 'signing_public_key.bin': base64.b64decode(keys['signing_public_key']),
    }
    for filepath, key_data in decoded_keys.items():
        with open(filepath, 'wb') as f:
            f.write(key_data)

    click.echo(f"✅ Public keys imported to: {output_dir}")
    click.echo(f"   👤 Owner: {keys['owner']}")
    click.echo(f"   🕒 Created at: {keys['created_at']}")


if __name__ == '__main__':
    cli()
