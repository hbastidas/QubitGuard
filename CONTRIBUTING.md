# 🤝 Contributing to QubitGuard

Welcome! We appreciate your contribution to building the next generation of quantum-resistant cryptography. Before writing any code, please ensure you have read the [README.md](README.md) for an overview of our architecture and the security profile goals.

## Prerequisites
1.  **Python:** 3.8+
2.  **Environment:** Always use a virtual environment (`venv`).

## Development Workflow (The QubitGuard Cycle)

Due to the critical nature of cryptographic integrity, development in QubitGuard must follow a strict cycle:

### Step 0: Setup Environment
1.  Create and activate a virtual environment:
    ```bash
    python -m venv .venv
    source .venv/bin/activate
    ```
2.  Install dependencies (using the dev-extras):
    ```bash
    pip install --use-pep517 -e .[dev] 
    # Note: If the above fails due to pyproject.toml issues, use `pip install -r requirements/requirements.txt` if that file exists.
    ```

### Step 1: Run Tests (Sanity Check)
Run the existing test suite to confirm nothing has broken:
```bash
pytest tests/ -v
```

### Step 2: Implementing a Feature (The Core Loop)
When implementing new logic, do not just write code. You must pass it through three checks:

1.  **Logic Review:** Write your feature implementation in the appropriate module.
2.  **Crypto-Review:** If your feature touches any data that is sensitive (keys, messages, credentials), you *must* use the QubitGuard API functions (`QubitGuard.encrypt`, `KeyManager`, etc.) to wrap or process the data **before** it leaves your function's scope.
3.  **Test Coverage:** Write a new unit test case that proves your feature works AND write an integration test that forces the complete cryptographic cycle (e.g., generating keys, encrypting with the new profile, passing it through `qubitguard decrypt`, and asserting the plaintext).

### Step 3: Addressing Protocol Failures
**Security Protocol Validation (Mandatory for PRs)**: Before merging any PR, the author *must* run a full AppMap comparison comparing BASE vs HEAD recordings in a dedicated test branch. If `appmap-review` identifies any behavioral gap or unexpected state change, the PR must be reverted until the deviation is documented as an acceptable, intentional feature (documented in this file) or fixed.

**Key Management Updates**: Any changes to key generation or usage MUST be accompanied by updates to the AppMap setup process and must pass a dedicated `appmap-gold-traces` bless cycle.

## 🔒 Security First
Remember that QubitGuard's core strength is its defensive layering. Every piece of new code must prioritize:
1.  **Key Management:** Proper handling, storage, and usage of key material (`.qgk` files).
2.  **Protocol Enforcement:** Ensuring data remains protected at rest and in transit using the latest multi-family hybrid profiles.

Thank you for helping secure the future!