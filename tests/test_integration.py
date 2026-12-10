"""Integration test suite for the entire QubitGuard crypto workflow."""
import pytest
from QubitGuard.crypto_manager import CryptoManager, KeyManager, AuditLog
# Assuming other modules like QubitGuard are imported correctly via setup.py

def test_full_crypto_workflow(key_manager: KeyManager, audit_log: AuditLog):
    """Tests the entire lifecycle from key generation to successful decryption and logging."""
    crypto_manager = CryptoManager()
    
    # --- 1. Setup Identities ---
    alice_private, alice_public = key_manager.generate_new_key_pair("Alice")
    bob_private, bob_public = key_manager.generate_new_key_pair("Bob")

    # Manually set the signing keys for demonstration purposes (assuming Alice signs)
    crypto_manager.signing_private_key = alice_private
    crypto_manager.signing_public_key = alice_public

    assert isinstance(alice_private, bytes) and len(alice_private) > 0
    print("✅ Key generation successful for both parties.")


    # --- 2. Encryption (Alice encrypts to Bob) ---
    message = b"Secret message requiring quantum resistance."
    try:
        encrypted_packet = crypto_manager.encrypt_data(
            data=message,
            recipient_public_key=bob_public, # Use Bob's public key for encapsulation
            use_quantum_safe=True
        )
        print(f"✅ Encryption successful. Packet size: {len(encrypted_packet)} bytes.")
    except CryptoError as e:
        pytest.fail(f"Encryption failed unexpectedly: {e}")


    # --- 3. Decryption and Verification (Bob decrypts using his private key) ---
    try:
        decrypted_message = crypto_manager.decrypt_data(
            encrypted_package=encrypted_packet,
            recipient_private_key=bob_private, # Bob uses his private key for decapsulation
            sender_public_key=alice_public,   # Verification needs Alice's public key
            use_quantum_safe=True
        )
        assert decrypted_message == message
        print("✅ Decryption successful and verified against original message.")
    except CryptoError as e:
        pytest.fail(f"Decryption failed unexpectedly: {e}")

    # --- 4. Auditing (Bob logs the successful event) ---
    try:
        with audit_log: # Uses context manager for clean resource handling
            audit_log.log_event("Successful communication handshake and data exchange.")
            assert audit_log.conn.total_changes > 0
            print("✅ Event logged successfully to the Audit Log.")

        # Verify integrity (Proof that no tampering occurred)
        # We check if the log entry we just created is valid using the system's current key set.
        cursor = audit_log.conn.execute("SELECT id FROM audit_log WHERE event LIKE 'Successful%'").fetchone()
        if cursor:
            entry_id = cursor[0]
            is_valid = audit_log.verify_log_entry(entry_id)
            assert is_valid == True
            print(f"✅ Audit log integrity verified successfully for entry ID {entry_id}.")

    except Exception as e:
        pytest.fail(f"Auditing/Verification failed unexpectedly: {e}")