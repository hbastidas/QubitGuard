"""Common test fixtures and configurations for QubitGuard tests."""

import pytest
from QubitGuard.crypto_manager import CryptoManager, KeyManager, AuditLog
from contextlib import contextmanager

# --- Fixtures ---

@pytest.fixture(scope="module")
def crypto_manager():
    """Provide a fresh CryptoManager instance for each module's test session."""
    return CryptoManager()

@pytest.fixture(scope="function")
def key_manager(crypto_manager: CryptoManager):
    """Provide a KeyManager instance with a fresh CryptoManager for each function test."""
    # We pass the fixture-provided crypto_manager to ensure state isolation between tests
    return KeyManager(crypto_manager)

@pytest.fixture(scope="function")
def audit_log(crypto_manager: CryptoManager, tmp_path):
    """Provide a clean AuditLog instance backed by a temporary database for each function test."""
    # Use the provided temp directory from pytest-tmpdir fixture
    db_path = tmp_path / "test_audit.db"
    log = AuditLog(crypto_manager, str(db_path))
    yield log
    # Ensure cleanup: close connection and delete file if needed
    log.close()

@pytest.fixture(scope="function")
def sender_keys(key_manager: KeyManager):
    """Fixture to generate a fresh key pair for the sender (Alice) before each test."""
    user_id = "sender"
    private_key, public_key = key_manager.generate_new_key_pair(user_id)
    return private_key, public_key

@pytest.fixture(scope="function")
def recipient_keys(key_manager: KeyManager):
    """Fixture to generate a fresh key pair for the recipient (Bob) before each test."""
    user_id = "recipient"
    private_key, public_key = key_manager.generate_new_key_pair(user_id)
    return private_key, public_key

# Helper context managers to ensure resources are managed cleanly in tests
@pytest.contextmanager
def mock_crypto_session(crypto_manager: CryptoManager, recipient_public_key: bytes):
    """Context manager for testing the internal crypto session logic."""
    try:
        with crypto_manager._CryptoSession(recipient_public_key) as session:
            yield session
    finally:
        # Explicit cleanup check (though ContextManager handles most of this)
        pass
