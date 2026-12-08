import os
import tempfile

_db = os.path.join(tempfile.mkdtemp(), "t.db")
os.environ["DATABASE_URL"] = os.environ.get("TEST_DATABASE_URL", f"sqlite:///{_db}")
os.environ["ADMIN_TOKEN"] = "test-admin-token"
os.environ["MAX_FAILED_ATTEMPTS"] = "3"

from urllib.parse import urlparse, parse_qs  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app.security import pkce_challenge  # noqa: E402

c = TestClient(app, follow_redirects=False)
A = {"X-Admin-Token": "test-admin-token"}
REDIR = "https://app.example.test/cb"
VERIFIER = "v" * 60


def setup_module(_):
    assert c.post("/api/tenants", json={"slug": "acme", "name": "Acme"}, headers=A).status_code == 201
    assert c.post("/api/tenants", json={"slug": "globex", "name": "Globex"}, headers=A).status_code == 201
    for slug in ("acme", "globex"):
        c.post(f"/api/tenants/{slug}/clients", json={"client_id": "web", "name": "Web", "redirect_uris": [REDIR]}, headers=A)
        c.put(f"/api/tenants/{slug}/role-permissions", json={"role": "employee", "permissions": ["records:read:own", "records:read:department"]}, headers=A)
        c.put(f"/api/tenants/{slug}/role-permissions", json={"role": "admin", "permissions": ["*"]}, headers=A)
    c.post("/api/tenants/acme/users", json={"email": "sara@acme.test", "password": "correct-horse-1", "role": "employee", "department": "sales"}, headers=A)
    c.post("/api/tenants/acme/users", json={"email": "root@acme.test", "password": "correct-horse-2", "role": "admin"}, headers=A)


def login(email, password, tenant="acme", verifier=VERIFIER):
    r = c.post("/oauth/authorize", data={"tenant": tenant, "client_id": "web", "redirect_uri": REDIR, "code_challenge": pkce_challenge(verifier), "state": "xyz", "email": email, "password": password})
    return r


def tokens(email, password, tenant="acme"):
    r = login(email, password, tenant)
    assert r.status_code == 303
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert q["state"] == ["xyz"]
    t = c.post("/oauth/token", data={"grant_type": "authorization_code", "client_id": "web", "code": q["code"][0], "redirect_uri": REDIR, "code_verifier": VERIFIER})
    assert t.status_code == 200, t.text
    return t.json()


def test_admin_endpoints_need_token():
    assert c.post("/api/tenants", json={"slug": "zzz", "name": "Z"}).status_code == 401
    assert c.get("/api/audit").status_code == 401


def test_unknown_redirect_uri_rejected():
    r = c.get("/oauth/authorize", params={"tenant": "acme", "client_id": "web", "redirect_uri": "https://evil.test/cb", "code_challenge": "x"})
    assert r.status_code == 400


def test_code_pkce_flow_and_me():
    t = tokens("sara@acme.test", "correct-horse-1")
    me = c.get("/api/me", headers={"Authorization": "Bearer " + t["access_token"]}).json()
    assert me["tenant"] == "acme" and me["role"] == "employee" and "records:read:own" in me["permissions"]


def test_pkce_wrong_verifier_and_code_single_use():
    r = login("sara@acme.test", "correct-horse-1")
    code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
    bad = c.post("/oauth/token", data={"grant_type": "authorization_code", "client_id": "web", "code": code, "redirect_uri": REDIR, "code_verifier": "w" * 60})
    assert bad.status_code == 400
    again = c.post("/oauth/token", data={"grant_type": "authorization_code", "client_id": "web", "code": code, "redirect_uri": REDIR, "code_verifier": VERIFIER})
    assert again.status_code == 400  # code already consumed


def test_refresh_rotation_and_reuse_detection():
    t = tokens("sara@acme.test", "correct-horse-1")
    r1 = c.post("/oauth/token", data={"grant_type": "refresh_token", "client_id": "web", "refresh_token": t["refresh_token"]})
    assert r1.status_code == 200
    reuse = c.post("/oauth/token", data={"grant_type": "refresh_token", "client_id": "web", "refresh_token": t["refresh_token"]})
    assert reuse.status_code == 400
    # the family is revoked, so the newest token no longer works either
    r2 = c.post("/oauth/token", data={"grant_type": "refresh_token", "client_id": "web", "refresh_token": r1.json()["refresh_token"]})
    assert r2.status_code == 400


def test_rbac_abac_decisions():
    t = tokens("sara@acme.test", "correct-horse-1")
    h = {"Authorization": "Bearer " + t["access_token"]}
    me = c.get("/api/me", headers=h).json()
    ok = c.post("/api/authorize/check", json={"permission": "records:read:own", "resource": {"owner_id": me["sub"]}}, headers=h).json()
    assert ok["allowed"] is True
    no_owner = c.post("/api/authorize/check", json={"permission": "records:read:own", "resource": {"owner_id": "999"}}, headers=h).json()
    assert no_owner["allowed"] is False
    dept = c.post("/api/authorize/check", json={"permission": "records:read:department", "resource": {"department": "hr"}}, headers=h).json()
    assert dept["allowed"] is False
    lacks = c.post("/api/authorize/check", json={"permission": "records:delete", "resource": {}}, headers=h).json()
    assert lacks["allowed"] is False
    cross = c.post("/api/authorize/check", json={"permission": "records:read:own", "resource": {"owner_id": me["sub"], "tenant": "globex"}}, headers=h).json()
    assert cross["allowed"] is False
    admin = tokens("root@acme.test", "correct-horse-2")
    ah = {"Authorization": "Bearer " + admin["access_token"]}
    assert c.post("/api/authorize/check", json={"permission": "anything:at:all", "resource": {}}, headers=ah).json()["allowed"] is True


def test_tenant_isolation_of_users():
    assert login("sara@acme.test", "correct-horse-1", tenant="globex").status_code == 401


def test_bad_token_rejected():
    assert c.get("/api/me", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401
    assert c.get("/api/me").status_code == 401


def test_bruteforce_lockout_and_audit():
    c.post("/api/tenants/acme/users", json={"email": "victim@acme.test", "password": "victim-password-1", "role": "employee"}, headers=A)
    for _ in range(3):
        assert login("victim@acme.test", "wrong-password").status_code == 401
    # locked: even the right password is refused now
    assert login("victim@acme.test", "victim-password-1").status_code == 401
    ev = {e["event"] for e in c.get("/api/audit", headers=A, params={"limit": 200}).json()["entries"]}
    assert {"account.locked", "login.failed", "login.blocked_locked", "login.success"} <= ev


def test_health():
    assert c.get("/health").json()["status"] == "ok"


def test_landing_page_has_og_tags():
    r = c.get("/")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert 'property="og:title"' in r.text and 'property="og:image"' in r.text
    assert "/docs" in r.text
