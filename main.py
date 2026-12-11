"""QuantumX local prototype: ML-DSA-65 file signing and verification."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse

ROOT = Path(__file__).resolve().parent
MAX_FILE_SIZE = 100 * 1024 * 1024
ALGORITHM = "ML-DSA-65"
SCHEMA_VERSION = 1
DOMAIN = b"QuantumX package signature v1\x00"

app = FastAPI(title="QuantumX", docs_url=None, redoc_url=None)


@app.middleware("http")
async def local_security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response


def decode_key(value: str, label: str, expected_length: int) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"The {label} is not valid base64.") from exc
    if len(raw) != expected_length:
        raise HTTPException(status_code=400, detail=f"The {label} has an invalid length.")
    return raw


async def read_package(request: Request) -> bytes:
    length = request.headers.get("content-length")
    if length and int(length) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Files must be 100 MB or smaller.")
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > MAX_FILE_SIZE:
            raise HTTPException(status_code=413, detail="Files must be 100 MB or smaller.")
    if not data:
        raise HTTPException(status_code=400, detail="The selected package is empty.")
    return bytes(data)


def request_filename(request: Request) -> str:
    encoded = request.headers.get("x-qx-file-name", "")
    try:
        return Path(base64.b64decode(encoded, validate=True).decode("utf-8")).name or "package"
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return "package"


def canonical_file_bytes(data: bytes) -> bytes:
    return DOMAIN + data


@app.get("/api/health")
async def health():
    return {"status": "ready", "algorithm": f"{ALGORITHM} ready", "standard": "FIPS 204"}


@app.post("/api/keys")
async def generate_keypair():
    try:
        private_key = MLDSA65PrivateKey.generate()
        public_key = private_key.public_key()
        private_bytes = private_key.private_bytes_raw()
        public_bytes = public_key.public_bytes_raw()
    except UnsupportedAlgorithm as exc:
        raise HTTPException(
            status_code=503,
            detail="This Python cryptography build does not support ML-DSA-65. Install the current requirements and use a supported OpenSSL build.",
        ) from exc

    return {
        "algorithm": ALGORITHM,
        "standard": "FIPS 204",
        "private_key": base64.b64encode(private_bytes).decode("ascii"),
        "public_key": base64.b64encode(public_bytes).decode("ascii"),
    }


@app.post("/api/keys/import")
async def import_keypair(private_key: str = Form(...)):
    private_bytes = decode_key(private_key, "private key", 32)
    try:
        signer = MLDSA65PrivateKey.from_seed_bytes(private_bytes)
        public_bytes = signer.public_key().public_bytes_raw()
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise HTTPException(status_code=400, detail="This is not a valid ML-DSA-65 private key.") from exc
    return {
        "algorithm": ALGORITHM,
        "standard": "FIPS 204",
        "private_key": base64.b64encode(private_bytes).decode("ascii"),
        "public_key": base64.b64encode(public_bytes).decode("ascii"),
    }


@app.post("/api/sign")
async def sign_package(request: Request):
    data = await read_package(request)
    private_bytes = decode_key(request.headers.get("x-qx-private-key", ""), "private key", 32)
    public_bytes = decode_key(request.headers.get("x-qx-public-key", ""), "public key", 1952)
    try:
        signer = MLDSA65PrivateKey.from_seed_bytes(private_bytes)
        derived_public = signer.public_key().public_bytes_raw()
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise HTTPException(status_code=400, detail="The private key is not a valid ML-DSA-65 seed.") from exc
    if derived_public != public_bytes:
        raise HTTPException(status_code=400, detail="The selected public and private keys do not match.")

    signature = signer.sign(canonical_file_bytes(data))
    signature_file = {
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "standard": "FIPS 204",
        "file_name": request_filename(request),
        "file_size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "public_key": base64.b64encode(public_bytes).decode("ascii"),
        "public_key_fingerprint": hashlib.sha256(public_bytes).hexdigest(),
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    return {
        "file_name": signature_file["file_name"],
        "signature_size": len(signature),
        "signature_file": signature_file,
    }


@app.post("/api/verify")
async def verify_package(request: Request):
    data = await read_package(request)
    try:
        encoded_record = request.headers.get("x-qx-signature-file", "")
        record = json.loads(base64.b64decode(encoded_record, validate=True).decode("utf-8"))
    except (json.JSONDecodeError, binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="The signature file is not valid JSON.") from exc
    if not isinstance(record, dict) or record.get("schema_version") != SCHEMA_VERSION:
        raise HTTPException(status_code=400, detail="This signature file format is not supported.")
    if record.get("algorithm") != ALGORITHM or record.get("standard") != "FIPS 204":
        raise HTTPException(status_code=400, detail="The signature file does not use ML-DSA-65 (FIPS 204).")

    public_bytes = decode_key(record.get("public_key", ""), "signature public key", 1952)
    signature_bytes = decode_key(record.get("signature", ""), "signature", 3309)
    actual_hash = hashlib.sha256(data).hexdigest()
    fingerprint = hashlib.sha256(public_bytes).hexdigest()
    if record.get("public_key_fingerprint") != fingerprint:
        raise HTTPException(status_code=400, detail="The public key fingerprint does not match the key in this signature file.")
    if record.get("sha256") != actual_hash or record.get("file_size") != len(data):
        return {
            "valid": False,
            "file_name": request_filename(request),
            "sha256": actual_hash,
            "reason": "Package size or SHA-256 digest differs from the signed package.",
        }
    try:
        public_key = MLDSA65PublicKey.from_public_bytes(public_bytes)
        public_key.verify(signature_bytes, canonical_file_bytes(data))
    except InvalidSignature:
        return {
            "valid": False,
            "file_name": request_filename(request),
            "sha256": actual_hash,
            "reason": "The ML-DSA-65 signature is invalid.",
        }
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise HTTPException(status_code=400, detail="The signature or public key could not be parsed.") from exc

    return {
        "valid": True,
        "file_name": record.get("file_name") or request_filename(request),
        "sha256": actual_hash,
        "public_key_fingerprint": fingerprint,
    }


@app.get("/{path:path}")
async def serve_app(path: str):
    requested = (ROOT / path).resolve()
    if requested != ROOT and ROOT not in requested.parents:
        raise HTTPException(status_code=404, detail="Not found.")
    if requested.is_file() and requested.suffix in {".html", ".css", ".js", ".svg", ".md"}:
        return FileResponse(requested)
    if path in {"", "index.html"}:
        return FileResponse(ROOT / "index.html")
    raise HTTPException(status_code=404, detail="Not found.")
