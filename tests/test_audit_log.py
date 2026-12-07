import os
import pytest
import sqlite3
from QubitGuard.crypto_manager import CryptoManager, AuditLog

@pytest.fixture
def crypto_manager():
    return CryptoManager()

@pytest.fixture
def temp_db_path(tmp_path):
    return str(tmp_path / "test_audit.db")

@pytest.fixture
def audit_log(crypto_manager, temp_db_path):
    # Generate and set signing keys
    private_key, public_key = crypto_manager.generate_signing_pair()
    crypto_manager.signing_private_key = private_key
    crypto_manager.signing_public_key = public_key
    
    log = AuditLog(crypto_manager, temp_db_path)
    yield log
    log.close()
    if os.path.exists(temp_db_path):
        os.remove(temp_db_path)

def test_audit_log_initialization(temp_db_path, audit_log):
    """Test AuditLog initialization and database creation"""
    # Verify database file is created
    assert os.path.exists(temp_db_path)
    
    # Verify table structure
    conn = sqlite3.connect(temp_db_path)
    cursor = conn.cursor()
    
    # Get table info
    cursor.execute("PRAGMA table_info(audit_log)")
    columns = cursor.fetchall()
    
    # Verify expected columns exist
    column_names = [col[1] for col in columns]
    assert "id" in column_names
    assert "event" in column_names
    assert "signature" in column_names
    assert "public_key" in column_names
    
    conn.close()

def test_log_event(audit_log):
    """Test logging an event"""
    test_event = "Test security event"
    audit_log.log_event(test_event)
    
    # Verify event was logged
    cursor = audit_log.conn.cursor()
    cursor.execute("SELECT event, signature, public_key FROM audit_log WHERE event = ?", 
                  (test_event,))
    result = cursor.fetchone()
    
    assert result is not None
    assert result[0] == test_event
    assert result[1] is not None  # Signature exists
    assert result[2] is not None  # Public key exists

def test_verify_log_entry(audit_log):
    """Test verification of logged events"""
    test_event = "Test security event for verification"
    audit_log.log_event(test_event)
    
    # Get the ID of the logged event
    cursor = audit_log.conn.cursor()
    cursor.execute("SELECT id FROM audit_log WHERE event = ?", (test_event,))
    event_id = cursor.fetchone()[0]
    
    # Verify the event
    assert audit_log.verify_log_entry(event_id)

def test_multiple_events(audit_log):
    """Test logging and verifying multiple events"""
    test_events = [
        "First security event",
        "Second security event",
        "Third security event"
    ]
    
    # Log multiple events
    for event in test_events:
        audit_log.log_event(event)
    
    # Verify all events are logged and can be verified
    cursor = audit_log.conn.cursor()
    cursor.execute("SELECT id, event FROM audit_log")
    logged_events = cursor.fetchall()
    
    assert len(logged_events) == len(test_events)
    
    for event_id, event_text in logged_events:
        assert event_text in test_events
        assert audit_log.verify_log_entry(event_id)

def test_tamper_detection(audit_log):
    """Test detection of tampered log entries"""
    test_event = "Test event for tamper detection"
    audit_log.log_event(test_event)
    
    # Get the event ID
    cursor = audit_log.conn.cursor()
    cursor.execute("SELECT id FROM audit_log WHERE event = ?", (test_event,))
    event_id = cursor.fetchone()[0]
    
    # Tamper with the event
    cursor.execute("UPDATE audit_log SET event = ? WHERE id = ?",
                  ("Tampered event", event_id))
    audit_log.conn.commit()
    
    # Verification should fail
    assert not audit_log.verify_log_entry(event_id)

def test_tamper_detection_rejects_attacker_key_triple(audit_log):
    """Replacing event, signature, and public_key with an attacker triple must fail."""
    untouched_event = "Legitimate untouched system event"
    target_event = "Original legitimate system event"
    audit_log.log_event(untouched_event)
    audit_log.log_event(target_event)

    cursor = audit_log.conn.cursor()
    cursor.execute("SELECT id FROM audit_log WHERE event = ?", (untouched_event,))
    untouched_id = cursor.fetchone()[0]
    cursor.execute("SELECT id FROM audit_log WHERE event = ?", (target_event,))
    target_id = cursor.fetchone()[0]

    # Attacker generates an independent Dilithium keypair and signs a forged event
    attacker_cm = CryptoManager()
    attacker_priv, attacker_pub = attacker_cm.generate_signing_pair()
    attacker_cm.signing_private_key = attacker_priv
    attacker_cm.signing_public_key = attacker_pub
    forged_event = "Forged event signed by attacker key"
    forged_signature = attacker_cm.sign_data(forged_event.encode())

    # Sanity-check that the forged triple is self-consistent under the attacker key
    assert attacker_cm.verify_signature(forged_event.encode(), forged_signature, attacker_pub)

    # Replace all three mutable row columns with the attacker-generated triple
    cursor.execute(
        "UPDATE audit_log SET event = ?, signature = ?, public_key = ? WHERE id = ?",
        (forged_event, forged_signature, attacker_pub, target_id),
    )
    audit_log.conn.commit()

    # The tampered row must be rejected while the untouched system entry still verifies
    assert audit_log.verify_log_entry(target_id) is False
    assert audit_log.verify_log_entry(untouched_id) is True

def test_verify_log_entry_supports_trusted_historical_keys(crypto_manager, temp_db_path):
    """Rotated historical keys verify only when explicitly trusted."""
    old_priv, old_pub = crypto_manager.generate_signing_pair()
    crypto_manager.signing_private_key = old_priv
    crypto_manager.signing_public_key = old_pub

    with AuditLog(crypto_manager, temp_db_path) as log:
        log.log_event("Event under key v1")

        # Rotate system signing key
        new_priv, new_pub = crypto_manager.generate_signing_pair()
        crypto_manager.signing_private_key = new_priv
        crypto_manager.signing_public_key = new_pub
        log.log_event("Event under key v2")

        # Entry 1 is rejected unless old_pub is explicitly provided as trusted
        assert log.verify_log_entry(1) is False
        assert log.verify_log_entry(2) is True
        assert log.verify_log_entry(1, trusted_public_keys=[old_pub]) is True
        assert log.verify_log_entry(1) is False  # Per-call trust must not persist.

    # Also works when trusted historical keys are registered on AuditLog init
    with AuditLog(crypto_manager, temp_db_path, trusted_public_keys=[old_pub]) as log:
        assert log.verify_log_entry(1) is True
        assert log.verify_log_entry(2) is True

        # Trusting both keys does not permit changing an entry's recorded signer.
        log.conn.execute("UPDATE audit_log SET public_key = ? WHERE id = ?", (new_pub, 1))
        log.conn.commit()
        assert log.verify_log_entry(1) is False
        assert log.verify_log_entry(2) is True

def test_verify_log_entry_fails_closed_without_trusted_keys(audit_log):
    """Verification must fail closed when no trusted system key is configured."""
    audit_log.log_event("Event before key cleared")
    audit_log.crypto_manager.signing_public_key = None
    assert audit_log.verify_log_entry(1) is False

def test_nonexistent_entry(audit_log):
    """Test verification of non-existent entry"""
    # Should return False for non-existent entries
    assert not audit_log.verify_log_entry(999)  # Non-existent ID

def test_database_closure(audit_log):
    """Test proper database closure"""
    audit_log.close()
    
    # Attempting operations after closure should raise an error
    with pytest.raises(sqlite3.ProgrammingError):
        audit_log.log_event("Test event after closure")
