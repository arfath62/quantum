# QuantumX

QuantumX is a local proof of concept for signing software packages with **ML-DSA-65**, the NIST-standardized post-quantum digital signature algorithm in FIPS 204. It provides a compact publisher and recipient workflow: create a keypair, sign an artifact, download a detached `.qxsig` record, and verify that record before using the artifact.

The interface and requirements follow the QuantumX / Nexora HKBKCE problem statement: post-quantum key generation, digital signing, signature verification, tamper detection, clear verification status, and a simple web interface.

## Run locally

Use Python 3.10 or newer. In PowerShell, from this folder:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>. The server binds to loopback so the API is not exposed to the local network by default. Stop it with Ctrl+C.

## Signing and verification

1. Generate an ML-DSA-65 keypair in **Your key vault**. Export the `.qxkey` private-key backup and store it securely before closing the browser session. A `.qxpub` public-key export is also available. Use **Import key** to restore a `.qxkey` into a later browser session.
2. Select a package, choose a key, then generate its signature. Download the `.qxsig` file alongside the package.
3. To verify, select both the exact package and its `.qxsig` sidecar, then run **Verify integrity**. A changed package fails the hash and signature checks.

The signature covers the package bytes with a QuantumX domain prefix. The sidecar records the algorithm, file name, file size, SHA-256 digest, public key, public-key fingerprint, and detached signature. Verification uses the included public key, so a recipient can verify without a QuantumX account or a live publisher connection.

## Key and data handling

Key generation, signing, and verification run through the local Python service using the `cryptography` ML-DSA-65 implementation. The browser sends package bytes and, when signing, the selected key seed to that loopback service. No uploaded package is written to disk by the application. Private key seeds are held in the current browser tab's `sessionStorage` and may be exported as plaintext JSON. Anyone who obtains a private key can sign packages with it, so protect exported backups and clear the browser session when finished.

The detached signature file carries its own public key. A successful check proves that the package matches that key; it does not establish who owns the key. For publisher identity, compare the displayed fingerprint with one obtained through a separate trusted channel. This prototype does not include key revocation, a transparency log, or a production key vault.

## Cryptography details

- **Signature scheme:** ML-DSA-65 (FIPS 204), NIST Security Level 3.
- **Private-key export:** 32-byte ML-DSA seed, Base64 encoded in the `.qxkey` JSON file.
- **Raw public key:** 1,952 bytes. **Signature:** 3,309 bytes.
- **Package digest:** SHA-256, included as readable sidecar metadata and checked before signature verification.
- **Implementation:** [`cryptography`](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/), with FastAPI for the local service.

This is a hackathon proof of concept, not a production software distribution service. Use separate trusted channels for public-key fingerprints and securely back up private keys.
