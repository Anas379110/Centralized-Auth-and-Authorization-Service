import base64
import hashlib
import hmac
import os
import secrets
import time
import jwt

_raw = os.environ.get("JWT_SECRET") or os.environ.get("ADMIN_TOKEN") or "dev-only-secret-change-me"
JWT_SECRET = hashlib.sha256(("jwt|" + _raw).encode()).hexdigest()  # 64 chars, so HS256 gets a full-length key
ACCESS_TTL = 600
ISSUER = "centralized-auth-service"


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, s, h = stored.split("$")
        dk = hashlib.scrypt(pw.encode(), salt=base64.b64decode(s), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(dk, base64.b64decode(h))
    except Exception:
        return False


def sha256_hex(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


def issue_access_token(user, tenant_slug: str, client_id: str, permissions: list[str]) -> str:
    t = int(time.time())
    payload = {
        "iss": ISSUER, "sub": str(user.id), "tenant": tenant_slug, "email": user.email,
        "role": user.role, "department": user.department, "aud": client_id,
        "perms": permissions, "iat": t, "exp": t + ACCESS_TTL,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def decode_access_token(token: str) -> dict:
    return jwt.decode(token, JWT_SECRET, algorithms=["HS256"], issuer=ISSUER, options={"verify_aud": False})
