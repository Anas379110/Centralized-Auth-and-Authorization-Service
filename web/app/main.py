import datetime as dt
import hmac
import html
import json
import os
import secrets
from pathlib import Path
from urllib.parse import urlencode

import jwt
from fastapi import Depends, FastAPI, Form, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from . import security
from .db import Base, engine, get_db
from .models import AuditLog, AuthCode, Client, RefreshToken, RolePermission, Tenant, User, now

MAX_FAILED = int(os.environ.get("MAX_FAILED_ATTEMPTS", "5"))
LOCK_MINUTES = int(os.environ.get("LOCK_MINUTES", "15"))
CODE_TTL = 120
REFRESH_TTL_DAYS = 14

app = FastAPI(title="Centralized Authentication & Authorization Service", version="1.0.0")
Base.metadata.create_all(engine)


def admin_required(x_admin_token: str | None = Header(default=None)):
    expected = os.environ.get("ADMIN_TOKEN", "")
    if not expected or not x_admin_token or not hmac.compare_digest(x_admin_token, expected):
        raise HTTPException(401, "admin token required")


def audit(db: Session, event: str, tenant: str = "", actor: str = "", ip: str = "", **detail):
    db.add(AuditLog(tenant=tenant, actor=actor, event=event, ip=ip, detail=json.dumps(detail, ensure_ascii=False)))
    db.commit()


def client_ip(req: Request) -> str:
    return (req.headers.get("x-forwarded-for") or (req.client.host if req.client else "")).split(",")[0].strip()


def get_tenant(db: Session, slug: str) -> Tenant:
    t = db.scalar(select(Tenant).where(Tenant.slug == slug))
    if not t:
        raise HTTPException(404, "unknown tenant")
    return t


def permissions_for(db: Session, tenant_id: int, role: str) -> list[str]:
    rows = db.scalars(select(RolePermission.permission).where(RolePermission.tenant_id == tenant_id, RolePermission.role == role)).all()
    return sorted(set(rows))


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def landing():
    return (Path(__file__).parent / "static" / "landing.html").read_text(encoding="utf-8")


@app.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "admin_configured": bool(os.environ.get("ADMIN_TOKEN"))}


# ---------- administration (X-Admin-Token) ----------
class TenantIn(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9-]{2,60}$")
    name: str = Field(min_length=2, max_length=120)


@app.post("/api/tenants", status_code=201, dependencies=[Depends(admin_required)])
def create_tenant(body: TenantIn, req: Request, db: Session = Depends(get_db)):
    if db.scalar(select(Tenant).where(Tenant.slug == body.slug)):
        raise HTTPException(409, "tenant exists")
    t = Tenant(slug=body.slug, name=body.name)
    db.add(t)
    db.commit()
    audit(db, "tenant.created", tenant=t.slug, actor="admin", ip=client_ip(req))
    return {"id": t.id, "slug": t.slug, "name": t.name}


class UserIn(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=10, max_length=200)
    role: str = Field(default="employee", min_length=2, max_length=60)
    department: str = Field(default="", max_length=80)


@app.post("/api/tenants/{slug}/users", status_code=201, dependencies=[Depends(admin_required)])
def create_user(slug: str, body: UserIn, req: Request, db: Session = Depends(get_db)):
    t = get_tenant(db, slug)
    email = body.email.lower()
    if db.scalar(select(User).where(User.tenant_id == t.id, User.email == email)):
        raise HTTPException(409, "user exists")
    u = User(tenant_id=t.id, email=email, pw_hash=security.hash_password(body.password), role=body.role, department=body.department)
    db.add(u)
    db.commit()
    audit(db, "user.created", tenant=slug, actor="admin", ip=client_ip(req), user_id=u.id, role=u.role)
    return {"id": u.id, "email": u.email, "role": u.role, "department": u.department}


class PermIn(BaseModel):
    role: str = Field(min_length=2, max_length=60)
    permissions: list[str] = Field(min_length=1, max_length=100)


@app.put("/api/tenants/{slug}/role-permissions", dependencies=[Depends(admin_required)])
def set_role_permissions(slug: str, body: PermIn, req: Request, db: Session = Depends(get_db)):
    t = get_tenant(db, slug)
    for r in db.scalars(select(RolePermission).where(RolePermission.tenant_id == t.id, RolePermission.role == body.role)).all():
        db.delete(r)
    for p in sorted(set(body.permissions)):
        db.add(RolePermission(tenant_id=t.id, role=body.role, permission=p))
    db.commit()
    audit(db, "role.permissions.set", tenant=slug, actor="admin", ip=client_ip(req), role=body.role, count=len(set(body.permissions)))
    return {"role": body.role, "permissions": permissions_for(db, t.id, body.role)}


class ClientIn(BaseModel):
    client_id: str = Field(pattern=r"^[a-zA-Z0-9_.-]{3,80}$")
    name: str = Field(min_length=2, max_length=120)
    redirect_uris: list[str] = Field(min_length=1, max_length=10)


@app.post("/api/tenants/{slug}/clients", status_code=201, dependencies=[Depends(admin_required)])
def create_client(slug: str, body: ClientIn, req: Request, db: Session = Depends(get_db)):
    t = get_tenant(db, slug)
    if db.scalar(select(Client).where(Client.tenant_id == t.id, Client.client_id == body.client_id)):
        raise HTTPException(409, "client exists")
    for uri in body.redirect_uris:
        if not (uri.startswith("https://") or uri.startswith("http://localhost") or uri.startswith("http://127.0.0.1")):
            raise HTTPException(422, "redirect URIs must be https (or localhost)")
    c = Client(tenant_id=t.id, client_id=body.client_id, name=body.name, redirect_uris="\n".join(body.redirect_uris))
    db.add(c)
    db.commit()
    audit(db, "client.created", tenant=slug, actor="admin", ip=client_ip(req), client_id=c.client_id)
    return {"client_id": c.client_id, "name": c.name, "redirect_uris": body.redirect_uris, "public": True}


@app.get("/api/audit", dependencies=[Depends(admin_required)])
def read_audit(tenant: str | None = None, event: str | None = None, limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)):
    q = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if tenant:
        q = q.where(AuditLog.tenant == tenant)
    if event:
        q = q.where(AuditLog.event == event)
    return {"entries": [{"id": a.id, "ts": a.ts.isoformat(), "tenant": a.tenant, "actor": a.actor, "event": a.event, "ip": a.ip, "detail": json.loads(a.detail or "{}")} for a in db.scalars(q).all()]}


# ---------- OAuth2 Authorization Code + PKCE ----------
def _load_client(db: Session, tenant: Tenant, client_id: str, redirect_uri: str) -> Client:
    c = db.scalar(select(Client).where(Client.tenant_id == tenant.id, Client.client_id == client_id))
    if not c or redirect_uri not in c.redirect_uris.split("\n"):
        raise HTTPException(400, "unknown client or redirect_uri")
    return c


def _login_page(params: dict, error: str = "") -> HTMLResponse:
    hidden = "".join(f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(str(v))}">' for k, v in params.items())
    err = f'<p role="alert" style="color:#b00020">{html.escape(error)}</p>' if error else ""
    return HTMLResponse(
        "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
        "<title>Sign in</title><body style='font-family:system-ui;max-width:360px;margin:10vh auto'>"
        f"<h1>Sign in</h1>{err}<form method=post action=/oauth/authorize>{hidden}"
        "<p><input name=email type=email placeholder=Email required style='width:100%;padding:8px'></p>"
        "<p><input name=password type=password placeholder=Password required style='width:100%;padding:8px'></p>"
        "<button style='padding:8px 16px'>Sign in</button></form>",
        status_code=200 if not error else 401,
    )


@app.get("/oauth/authorize")
def authorize_form(tenant: str, client_id: str, redirect_uri: str, code_challenge: str, state: str = "",
                   response_type: str = "code", code_challenge_method: str = "S256", db: Session = Depends(get_db)):
    if response_type != "code" or code_challenge_method != "S256":
        raise HTTPException(400, "only response_type=code with PKCE S256 is supported")
    t = get_tenant(db, tenant)
    _load_client(db, t, client_id, redirect_uri)
    return _login_page({"tenant": tenant, "client_id": client_id, "redirect_uri": redirect_uri, "code_challenge": code_challenge, "state": state})


@app.post("/oauth/authorize")
def authorize_submit(req: Request, tenant: str = Form(...), client_id: str = Form(...), redirect_uri: str = Form(...),
                     code_challenge: str = Form(...), state: str = Form(""), email: str = Form(...), password: str = Form(...),
                     db: Session = Depends(get_db)):
    ip = client_ip(req)
    t = get_tenant(db, tenant)
    _load_client(db, t, client_id, redirect_uri)
    params = {"tenant": tenant, "client_id": client_id, "redirect_uri": redirect_uri, "code_challenge": code_challenge, "state": state}
    u = db.scalar(select(User).where(User.tenant_id == t.id, User.email == email.lower()))
    if u and u.locked_until and u.locked_until > now():
        audit(db, "login.blocked_locked", tenant=tenant, actor=email.lower(), ip=ip)
        return _login_page(params, "Account temporarily locked. Try again later.")
    if not u or not u.active or not security.verify_password(password, u.pw_hash):
        if u:
            u.failed_attempts += 1
            if u.failed_attempts >= MAX_FAILED:
                u.locked_until = now() + dt.timedelta(minutes=LOCK_MINUTES)
                u.failed_attempts = 0
                db.commit()
                audit(db, "account.locked", tenant=tenant, actor=u.email, ip=ip, minutes=LOCK_MINUTES)
            else:
                db.commit()
        audit(db, "login.failed", tenant=tenant, actor=email.lower(), ip=ip)
        return _login_page(params, "Invalid email or password.")
    u.failed_attempts = 0
    u.locked_until = None
    code = secrets.token_urlsafe(32)
    db.add(AuthCode(code_hash=security.sha256_hex(code), user_id=u.id, client_id=client_id, redirect_uri=redirect_uri,
                    challenge=code_challenge, expires_at=now() + dt.timedelta(seconds=CODE_TTL)))
    db.commit()
    audit(db, "login.success", tenant=tenant, actor=u.email, ip=ip, client_id=client_id)
    q = {"code": code}
    if state:
        q["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}{urlencode(q)}", status_code=303)


def _tokens(db: Session, user: User, tenant: Tenant, client_id: str, family: str | None = None) -> dict:
    perms = permissions_for(db, tenant.id, user.role)
    refresh = secrets.token_urlsafe(40)
    db.add(RefreshToken(token_hash=security.sha256_hex(refresh), family=family or secrets.token_hex(8), user_id=user.id,
                        client_id=client_id, expires_at=now() + dt.timedelta(days=REFRESH_TTL_DAYS)))
    db.commit()
    return {"access_token": security.issue_access_token(user, tenant.slug, client_id, perms), "token_type": "Bearer",
            "expires_in": security.ACCESS_TTL, "refresh_token": refresh}


@app.post("/oauth/token")
def token(req: Request, grant_type: str = Form(...), client_id: str = Form(...), code: str = Form(""), redirect_uri: str = Form(""),
          code_verifier: str = Form(""), refresh_token: str = Form(""), db: Session = Depends(get_db)):
    ip = client_ip(req)
    def err(msg: str, status: int = 400):
        return JSONResponse({"error": "invalid_grant", "error_description": msg}, status_code=status)
    if grant_type == "authorization_code":
        ac = db.scalar(select(AuthCode).where(AuthCode.code_hash == security.sha256_hex(code)))
        if not ac or ac.used or ac.expires_at < now() or ac.client_id != client_id or ac.redirect_uri != redirect_uri:
            audit(db, "token.code_rejected", ip=ip, client_id=client_id)
            return err("invalid or expired code")
        ac.used = True
        db.commit()
        if not code_verifier or not hmac.compare_digest(security.pkce_challenge(code_verifier), ac.challenge):
            audit(db, "token.pkce_failed", ip=ip, client_id=client_id)
            return err("PKCE verification failed")
        user = db.get(User, ac.user_id)
        tenant = db.get(Tenant, user.tenant_id)
        audit(db, "token.issued", tenant=tenant.slug, actor=user.email, ip=ip, client_id=client_id, grant="authorization_code")
        return _tokens(db, user, tenant, client_id)
    if grant_type == "refresh_token":
        rt = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == security.sha256_hex(refresh_token)))
        if not rt or rt.client_id != client_id or rt.expires_at < now():
            return err("invalid refresh token")
        user = db.get(User, rt.user_id)
        tenant = db.get(Tenant, user.tenant_id)
        if rt.revoked:
            # reuse of a rotated token: assume theft and revoke the whole family
            for x in db.scalars(select(RefreshToken).where(RefreshToken.family == rt.family)).all():
                x.revoked = True
            db.commit()
            audit(db, "token.refresh_reuse_detected", tenant=tenant.slug, actor=user.email, ip=ip, family=rt.family)
            return err("refresh token reuse detected; session revoked")
        if not user.active:
            return err("user disabled")
        rt.revoked = True
        db.commit()
        audit(db, "token.refreshed", tenant=tenant.slug, actor=user.email, ip=ip)
        return _tokens(db, user, tenant, client_id, family=rt.family)
    return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)


# ---------- resource side: who am I, and may I? (RBAC + ABAC) ----------
def current_claims(authorization: str | None = Header(default=None)) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "bearer token required")
    try:
        return security.decode_access_token(authorization.split(" ", 1)[1])
    except jwt.PyJWTError:
        raise HTTPException(401, "invalid or expired token")


@app.get("/api/me")
def me(c: dict = Depends(current_claims)):
    return {"sub": c["sub"], "tenant": c["tenant"], "email": c["email"], "role": c["role"], "department": c["department"], "permissions": c["perms"]}


class CheckIn(BaseModel):
    permission: str = Field(min_length=3, max_length=120)
    resource: dict = Field(default_factory=dict)


def decide(claims: dict, permission: str, resource: dict) -> tuple[bool, str]:
    """RBAC first (is the permission granted to the role?), then ABAC conditions carried in the permission suffix:
    `:own` needs resource.owner_id == subject, `:department` needs resource.department == subject department,
    and a resource from another tenant is always denied."""
    perms = set(claims.get("perms", []))
    if resource.get("tenant") not in (None, claims["tenant"]):
        return False, "cross-tenant resource"
    if permission not in perms and "*" not in perms:
        return False, "role lacks permission"
    if permission.endswith(":own") and str(resource.get("owner_id")) != claims["sub"]:
        return False, "ABAC: not the owner"
    if permission.endswith(":department") and resource.get("department") != claims.get("department"):
        return False, "ABAC: different department"
    return True, "allowed"


@app.post("/api/authorize/check")
def authorize_check(body: CheckIn, req: Request, c: dict = Depends(current_claims), db: Session = Depends(get_db)):
    allowed, reason = decide(c, body.permission, body.resource)
    audit(db, "authz.allow" if allowed else "authz.deny", tenant=c["tenant"], actor=c["email"], ip=client_ip(req), permission=body.permission, reason=reason)
    return {"allowed": allowed, "reason": reason}
