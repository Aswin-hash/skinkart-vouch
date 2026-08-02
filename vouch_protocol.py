"""
vouch_protocol.py -- the shared core. Both the SDK and the shield import
this. If the bytes signed here don't match the bytes verified here, nothing
works, so this is the most important and most carefully tested file.

Key production decisions embodied here (from the architecture doc):
- CANONICAL serialization (RFC 8785 JCS) so signing is byte-identical
  regardless of key order / whitespace / language. NOT json.dumps.
- DUAL keypair model: the issuer signs the passport; the passport carries
  the AGENT's public key; the agent signs each request. A stolen passport
  is useless without the agent's private key (proof-of-possession).
- Request signatures cover method, path, body digest, timestamp, nonce
  (RFC 9421 style) so captured requests can't be replayed or tampered.
"""

import time
import base64
import hashlib
import secrets

import rfc8785
from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError

SPEC_VERSION = "vouch-0.1"


# ---------- small helpers ----------

def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

def b64d(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

def canonical_bytes(obj: dict) -> bytes:
    """RFC 8785 canonical JSON. Same object -> same bytes, always."""
    return rfc8785.dumps(obj)

def sha256_b64(raw: bytes) -> str:
    return b64e(hashlib.sha256(raw).digest())


# ---------- keypairs ----------

def generate_keypair():
    """Returns (signing_key_b64, verify_key_b64). Private key stays on device."""
    sk = SigningKey.generate()
    return b64e(bytes(sk)), b64e(bytes(sk.verify_key))

def _load_signing_key(sk_b64: str) -> SigningKey:
    return SigningKey(b64d(sk_b64))

def _load_verify_key(vk_b64: str) -> VerifyKey:
    return VerifyKey(b64d(vk_b64))


# ---------- passport (issued and signed by the issuer) ----------

def issue_passport(issuer_signing_key_b64: str, issuer_url: str, user_ref: str,
                   agent_pubkey_b64: str, capabilities: list, ttl_seconds: int = 600,
                   audience: str = None) -> dict:
    """
    The issuer builds and signs a passport. It binds the passport to ONE
    agent instance by embedding that agent's public key.
    Returns a dict with the passport body and the issuer signature.
    """
    body = {
        "spec_version": SPEC_VERSION,
        "passport_id": b64e(secrets.token_bytes(12)),
        "issuer": issuer_url,
        "user_ref": user_ref,                 # opaque, never raw PII
        "agent_pubkey": agent_pubkey_b64,     # proof-of-possession binding
        "capabilities": capabilities,
        "issued_at": int(time.time()),
        "expires_at": int(time.time()) + ttl_seconds,
    }
    if audience:
        body["audience"] = audience

    sk = _load_signing_key(issuer_signing_key_b64)
    signature = sk.sign(canonical_bytes(body)).signature
    return {"body": body, "issuer_sig": b64e(signature)}


def verify_passport(passport: dict, issuer_verify_key_b64: str) -> dict:
    """
    The shield checks the issuer actually signed this passport body.
    Raises on failure; returns the trusted body on success.
    """
    vk = _load_verify_key(issuer_verify_key_b64)
    body = passport["body"]
    try:
        vk.verify(canonical_bytes(body), b64d(passport["issuer_sig"]))
    except BadSignatureError:
        raise ValueError("passport issuer signature invalid")
    return body


# ---------- per-request signature (made by the agent, every request) ----------

def sign_request(agent_signing_key_b64: str, method: str, path: str,
                 body_bytes: bytes) -> dict:
    """
    The agent signs THIS request. Covers method, path, body digest,
    a fresh timestamp, and a random nonce. Returns headers to attach.
    """
    ts = int(time.time())
    nonce = b64e(secrets.token_bytes(12))
    signing_input = {
        "method": method.upper(),
        "path": path,
        "body_sha256": sha256_b64(body_bytes),
        "timestamp": ts,
        "nonce": nonce,
    }
    sk = _load_signing_key(agent_signing_key_b64)
    sig = sk.sign(canonical_bytes(signing_input)).signature
    return {
        "timestamp": str(ts),
        "nonce": nonce,
        "signature": b64e(sig),
    }


def verify_request_signature(agent_pubkey_b64: str, method: str, path: str,
                             body_bytes: bytes, timestamp: str, nonce: str,
                             signature_b64: str, max_skew_seconds: int = 60) -> None:
    """
    The shield re-derives the exact signing input and checks the agent's
    signature, the timestamp freshness, and (caller handles) the nonce.
    Raises on any failure.
    """
    ts = int(timestamp)
    now = int(time.time())
    if abs(now - ts) > max_skew_seconds:
        raise ValueError(f"request timestamp outside {max_skew_seconds}s window")

    signing_input = {
        "method": method.upper(),
        "path": path,
        "body_sha256": sha256_b64(body_bytes),
        "timestamp": ts,
        "nonce": nonce,
    }
    vk = _load_verify_key(agent_pubkey_b64)
    try:
        vk.verify(canonical_bytes(signing_input), b64d(signature_b64))
    except BadSignatureError:
        raise ValueError("request signature invalid")
