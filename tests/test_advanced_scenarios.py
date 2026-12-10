"""Advanced and Edge Case Testing for QubitGuard."""
import pytest
from unittest.mock import patch
from QubitGuard.crypto_manager import CryptoManager, KeyManager, AuditLog, CryptoError

# Note: These tests require the full crypto workflow to be stable (which it is after the refactoring).


def test_key_storage_failure(key_manager: KeyManager):
    """Tests that key storage fails gracefully when provided invalid data."""
    # 1. Test Key Derivation failure
    with pytest.raises(KeyDerivationError, match="Both shared secret and salt must be provided"):
        # Intentar derivar clave con datos nulos/vacíos
        dummy_manager = CryptoManager()
        dummy_manager._symm_service.derive_key(b'', b'')

    # 2. Test Loading Failure (Simulating corrupted file)
    with pytest.raises(CryptoError, match="Archivo de claves no encontrado"):
        KeyManager.load_keys("nonexistent/path", "bad-passphrase")


def test_protocol_mismatch_failure(crypto_manager: CryptoManager):
    """Tests that the system rejects packets with incorrect protocol version or structure."""
    # 1. Version Mismatch Test (Manually creating a corrupt packet)
    corrupt_version_packet = b'\x00' + b'\xAA'*256 # Versión no reconocida
    
    with pytest.raises(CryptoError, match="Unsupported package version"):
        crypto_manager.decrypt_data(
            encrypted_package=corrupt_version_packet,
            recipient_private_key=b'dummy', 
            sender_public_key=b'dummy', 
            use_quantum_safe=True
        )


def test_adversarial_signature_failure(crypto_manager: CryptoManager):
    """Tests that the system rejects packets whose signatures do not match."""
    # Usamos el flujo simple para obtener un paquete válido (sin riesgo de falla aquí)
    try:
        key_manager = KeyManager(crypto_manager)
        alice_private, alice_public = key_manager.generate_new_key_pair("Alice")
        bob_private, bob_public = key_manager.generate_new_key_pair("Bob")

        # 1. Generar un paquete válido (this establishes the baseline)
        good_packet = crypto_manager.encrypt_data(b"Original message", bob_public, use_quantum_safe=True)

        # 2. Corromper el paquete: Modificar deliberadamente solo la firma o parte del payload sin cambiar el contenido cifrado.
        # Esto debería hacer que la verificación de firma falle.
        corrupted_packet = bytearray(good_packet)
        if len(corrupted_packet) > 100:
            # Sobrescribimos un bit en el medio, lo que invalidará cualquier MAC/Signature subsiguiente
            index_to_corrupt = len(good_packet) - 20
            corrupted_packet[index_to_corrupt] ^= 0x01
        else:
             pytest.skip("Paquete demasiado pequeño para corromper.")


        # Intentar desencriptar el paquete corrupto debe fallar en la verificación de firma
        with pytest.raises(CryptoError, match="Signature verification failed"):
            crypto_manager.decrypt_data(
                encrypted_package=bytes(corrupted_packet),
                recipient_private_key=bob_private, 
                sender_public_key=alice_public,   
                use_quantum_safe=True
            )

    except Exception as e:
        pytest.fail(f"Failed during adversarial signature test: {e}")


def test_high_load_stress_test(crypto_manager: CryptoManager):
    """Stress test for high data volume and transaction count."""
    print("\n--- Iniciando Prueba de Estrés (Stress Test) ---")
    DATA_SIZE = 1024 * 50 # Aumentamos a 50 KiB para mayor estrés.
    NUM_LOOPS = 20 # Incrementamos a 20 ciclos
    message_large = os.urandom(DATA_SIZE)

    # Setup (Necesitamos claves funcionales de un setup previo)
    key_manager = KeyManager(crypto_manager)
    alice_private, alice_public = key_manager.generate_new_key_pair("Alice")
    bob_private, bob_public = key_manager.generate_new_key_pair("Bob")

    # Loop principal: Encrypt -> Decrypt
    for i in range(NUM_LOOPS):
        try:
            # 1. Cifrar
            encrypted_packet = crypto_manager.encrypt_data(message_large, bob_public, use_quantum_safe=True)
            # 2. Desencriptar y verificar
            crypto_manager.decrypt_data(encrypted_package=encrypted_packet, recipient_private_key=bob_private, sender_public_key=alice_public, use_quantum_safe=True)

        except Exception as e:
             pytest.fail(f"Stress Test Failed on Loop {i}: {type(e).__name__}: {e}")
    print("✅ [TEST 5/6] Stress Test exitoso. Estabilidad confirmada.")