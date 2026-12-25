"""Security utilities: AES-256-GCM + RSA-OAEP hybrid encryption, JWT, bcrypt, rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any, Optional

import bcrypt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.config import settings


def _load_or_create_secret_key() -> bytes:
    if settings.secret_key:
        return hashlib.sha256(settings.secret_key.encode("utf-8")).digest()
    secret_file = settings.rsa_key_path.parent / "jwt_secret.key"
    if secret_file.exists():
        return base64.urlsafe_b64decode(secret_file.read_bytes().strip())
    generated = secrets.token_bytes(32)
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    secret_file.write_bytes(base64.urlsafe_b64encode(generated))
    try:
        os.chmod(secret_file, 0o600)
    except OSError:
        pass
    return generated


_JWT_SECRET = _load_or_create_secret_key()
_HMAC_KEY = hashlib.sha256(b"sentinelher-packet-hmac:" + _JWT_SECRET).digest()


# ---------------------------------------------------------------------------
# Password hashing (bcrypt)
# ---------------------------------------------------------------------------
def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=10)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Minimal standards-compliant JWT (HS256) with constant-time verification
# ---------------------------------------------------------------------------
def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def create_access_token(user_id: str, email: str, role: str, ttl_minutes: Optional[int] = None) -> tuple[str, int]:
    ttl_sec = (ttl_minutes or settings.token_ttl_minutes) * 60
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "iat": now,
        "exp": now + ttl_sec,
        "jti": secrets.token_hex(8),
    }
    signing_input = f"{_b64u_encode(json.dumps(header, separators=(',', ':')).encode())}.{_b64u_encode(json.dumps(payload, separators=(',', ':')).encode())}"
    sig = hmac.new(_JWT_SECRET, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64u_encode(sig)}", ttl_sec


def decode_access_token(token: str) -> Optional[dict[str, Any]]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        signing_input = f"{parts[0]}.{parts[1]}"
        expected = hmac.new(_JWT_SECRET, signing_input.encode("ascii"), hashlib.sha256).digest()
        provided = _b64u_decode(parts[2])
        if not hmac.compare_digest(expected, provided):
            return None
        payload = json.loads(_b64u_decode(parts[1]))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Hybrid Envelope Encryption: AES-256-GCM + RSA-2048-OAEP-SHA256
# ---------------------------------------------------------------------------
class HybridEnvelopeCrypto:
    """
    Production-style hybrid encryption addressing the PPT security requirement:
      1. Generates a unique random 256-bit AES-GCM Data Encryption Key (DEK) per SOS packet.
      2. Encrypts JSON payload with AES-256-GCM and a fresh 96-bit random IV.
      3. Wraps (encrypts) the DEK with the operator's RSA-2048 public key (OAEP-SHA256).
      4. Computes SHA-256 ciphertext fingerprint + HMAC-SHA256 integrity tag.
    Only the operator holding the RSA private key can unwrap the DEK and decrypt.
    """

    def __init__(self) -> None:
        self._private_key = self._load_or_create_rsa_key()
        self._public_key = self._private_key.public_key()
        self.key_id = hashlib.sha256(self.public_key_pem().encode("utf-8")).hexdigest()[:16]

    def _load_or_create_rsa_key(self) -> rsa.RSAPrivateKey:
        path = settings.rsa_key_path
        if path.exists():
            return serialization.load_pem_private_key(path.read_bytes(), password=None)
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(pem)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return private_key

    def public_key_pem(self) -> str:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

    def encrypt_packet(self, payload: dict[str, Any]) -> dict[str, Any]:
        dek = AESGCM.generate_key(bit_length=256)
        iv = os.urandom(12)
        aad = b"sentinelher:v2:sos"
        plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        aesgcm = AESGCM(dek)
        ciphertext = aesgcm.encrypt(iv, plaintext, aad)

        wrapped_dek = self._public_key.encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        fingerprint = hashlib.sha256(ciphertext).hexdigest()
        sig_input = f"{self.key_id}.{base64.b64encode(iv).decode()}.{base64.b64encode(ciphertext).decode()}.{base64.b64encode(wrapped_dek).decode()}".encode("ascii")
        hmac_sig = hmac.new(_HMAC_KEY, sig_input, hashlib.sha256).hexdigest()

        return {
            "scheme": "AES-256-GCM+RSA-2048-OAEP-SHA256",
            "key_id": self.key_id,
            "iv": base64.b64encode(iv).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "wrapped_dek": base64.b64encode(wrapped_dek).decode("ascii"),
            "fingerprint": fingerprint,
            "hmac_sha256": hmac_sig,
        }

    def decrypt_packet(self, envelope: dict[str, Any]) -> dict[str, Any]:
        if envelope.get("scheme") != "AES-256-GCM+RSA-2048-OAEP-SHA256":
            raise ValueError(f"Unsupported encryption scheme: {envelope.get('scheme')}")

        iv_b64 = envelope["iv"]
        ct_b64 = envelope["ciphertext"]
        wdek_b64 = envelope["wrapped_dek"]
        key_id = envelope.get("key_id", self.key_id)

        # Verify integrity before decrypting
        expected_sig_input = f"{key_id}.{iv_b64}.{ct_b64}.{wdek_b64}".encode("ascii")
        expected_hmac = hmac.new(_HMAC_KEY, expected_sig_input, hashlib.sha256).hexdigest()
        if "hmac_sha256" in envelope and not hmac.compare_digest(expected_hmac, envelope["hmac_sha256"]):
            raise ValueError("Packet integrity check failed (HMAC mismatch — possible tampering).")

        ciphertext = base64.b64decode(ct_b64)
        actual_fp = hashlib.sha256(ciphertext).hexdigest()
        if "fingerprint" in envelope and not hmac.compare_digest(actual_fp, envelope["fingerprint"]):
            raise ValueError("Packet fingerprint mismatch — ciphertext was altered.")

        dek = self._private_key.decrypt(
            base64.b64decode(wdek_b64),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        aesgcm = AESGCM(dek)
        plaintext = aesgcm.decrypt(base64.b64decode(iv_b64), ciphertext, b"sentinelher:v2:sos")
        return json.loads(plaintext.decode("utf-8"))


envelope_crypto = HybridEnvelopeCrypto()


# ---------------------------------------------------------------------------
# Sliding-window Rate Limiter (protects against overload / DoS attacks)
# ---------------------------------------------------------------------------
class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[client_key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0


rate_limiter = SlidingWindowRateLimiter(
    max_requests=settings.rate_limit_requests,
    window_seconds=settings.rate_limit_window_sec,
)
