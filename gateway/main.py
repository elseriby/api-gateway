import hashlib
import hmac
import os
import re
import secrets
import time
from collections import defaultdict, deque
from urllib.parse import unquote_plus

import httpx
import jwt
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from logger import init_log_db, log_request
from ml_detector import load_model, score_request

app = FastAPI(title="Intelligent API Security Gateway")
init_log_db()
ml_model = load_model()

BACKEND_URL = "http://127.0.0.1:5000"
client = httpx.AsyncClient(base_url=BACKEND_URL, timeout=10)

# =====================================================================
# 1) Secrets and users
#    - JWT secret comes from the JWT_SECRET environment variable.
#      If it is not set, a random one is generated at startup
#      (tokens stop working after a restart, which is fine for a demo).
#    - Passwords are NOT stored in plain text: PBKDF2-HMAC-SHA256 + salt.
# =====================================================================
SECRET_KEY = os.environ.get("JWT_SECRET") or secrets.token_urlsafe(32)
ALGORITHM = "HS256"
TOKEN_TTL = 3600
PBKDF2_ITERATIONS = 120_000

USERS = {
    "admin": {"role": "admin", "salt": "a59c0f20ba0a374b",
              "hash": "7fb852fc68276cd5e7df858bc7336bbe0032028d4ed4eca53af64194c6e62465"},
    "ahmed": {"role": "user", "salt": "23614edc449ab5bf",
              "hash": "ecfdfed13d8268eb8127ce0305a169a81ef4b3a90d5526ac65b7e16af93295c1"},
}


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PBKDF2_ITERATIONS).hex()


def verify_password(username: str, password: str) -> bool:
    """Always computes a hash (even for unknown users) so timing does not reveal valid usernames."""
    user = USERS.get(username)
    salt = user["salt"] if user else "0000000000000000"
    expected = user["hash"] if user else "0" * 64
    candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, expected) and user is not None


ROUTE_ROLES = [
    ("/file", {"admin"}),
    ("/products", {"admin", "user"}),
    ("/echo", {"admin", "user"}),
]

HOP_BY_HOP = {"host", "content-length", "connection", "transfer-encoding"}
# headers we drop from the backend response (we set our own / avoid duplicates)
DROP_FROM_BACKEND = HOP_BY_HOP | {"content-encoding", "server", "date"}

# =====================================================================
# 2) Security headers added to EVERY response
# =====================================================================
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",  # only effective over HTTPS
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
}


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    return response


# =====================================================================
# 3) Rate limiting (sliding window)
# =====================================================================
RATE_LIMIT = 30
RATE_WINDOW = 60
LOGIN_LIMIT = 5
LOGIN_WINDOW = 60

hits = defaultdict(deque)


def is_rate_limited(key: str, limit: int, window: int) -> bool:
    now = time.time()
    q = hits[key]
    while q and q[0] <= now - window:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(now)
    return False


# =====================================================================
# 4) Automatic IP ban: too many malicious requests -> temporary ban
# =====================================================================
BAN_STRIKES = 10          # malicious requests (WAF/ML blocks) ...
BAN_STRIKE_WINDOW = 60    # ... within this many seconds ...
BAN_DURATION = 120        # ... ban the IP for this many seconds

strikes = defaultdict(deque)
banned_until = {}


def ban_remaining(ip: str) -> int:
    until = banned_until.get(ip, 0)
    remaining = int(until - time.time())
    if remaining <= 0:
        banned_until.pop(ip, None)
        return 0
    return remaining


def add_strike(ip: str):
    now = time.time()
    q = strikes[ip]
    while q and q[0] <= now - BAN_STRIKE_WINDOW:
        q.popleft()
    q.append(now)
    if len(q) >= BAN_STRIKES:
        banned_until[ip] = now + BAN_DURATION
        q.clear()
        print(f"[AUTO-BAN] ip={ip} banned for {BAN_DURATION}s")


# =====================================================================
# 5) Request size limits
# =====================================================================
MAX_BODY_BYTES = 100 * 1024
MAX_QUERY_CHARS = 2048

# =====================================================================
# 6) WAF rules
# =====================================================================
WAF_RULES = {
    "SQL Injection": [
        r"(\bunion\b.{0,20}\bselect\b)",
        r"(\bselect\b.{0,50}\bfrom\b)",
        r"\(\s*select\b",
        r"\bselect\b.{0,80}\b(case|elt|null|dual|count|sleep)\b",
        r"(\bor\b|\band\b)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+",
        r"\b(or|and)\s*\(*\s*(select|case|\w+\s*\()",
        r"\b\d+\s*=\s*\d+\b",
        r"\bcase\s+when\b",
        r"\bhaving\b\s*\d",
        r"\b(rlike|regexp|make_set|elt|extractvalue|updatexml|gtid_subset|concat|group_concat|char|json|ctxsys|dbms_\w+|load_extension|randomblob|substr|substring|ascii|unhex)\s*\(",
        r"\b0x[0-9a-f]{4,}\b",
        r"\){2,}|\(\s*\(\s*\(",
        r"('|\")\s*(or|and)\s+",
        r"(--|#|/\*)",
        r";\s*(drop|delete|insert|update|alter)\b",
        r"\b(sleep|benchmark|waitfor)\s*\(",
        r"\binformation_schema\b|\bsqlite_master\b",
    ],
    "XSS": [
        r"<\s*script",
        r"\bon\w+\s*=",
        r"javascript\s*:",
        r"<\s*(img|iframe|svg|body|object|embed)\b",
        r"document\.(cookie|location|write)",
    ],
    "Path Traversal": [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e",
        r"/etc/passwd",
        r"c:\\windows",
    ],
}

COMPILED_RULES = {
    attack: [re.compile(p, re.IGNORECASE) for p in patterns]
    for attack, patterns in WAF_RULES.items()
}


def deep_decode(text: str, rounds: int = 3) -> str:
    for _ in range(rounds):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text


def waf_inspect(text: str):
    text = deep_decode(text)
    for attack, patterns in COMPILED_RULES.items():
        for p in patterns:
            if p.search(text):
                return attack, p.pattern
    return None


# =====================================================================
# Helpers
# =====================================================================
class LoginData(BaseModel):
    username: str
    password: str


def create_token(username: str, role: str) -> str:
    now = int(time.time())
    payload = {"sub": username, "role": role, "iat": now, "exp": now + TOKEN_TTL}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def deny(status: int, msg: str, headers: dict | None = None):
    return JSONResponse(status_code=status, content={"blocked": True, "reason": msg}, headers=headers)


def block(request: Request, ip, username, body_size, status, reason, headers=None):
    log_request(ip, username, request.method, request.url.path,
                request.url.query, body_size, "blocked", reason, status)
    return deny(status, reason, headers)


def banned_response(request: Request, ip, username):
    remaining = ban_remaining(ip)
    if remaining:
        return block(request, ip, username, 0, 403,
                     f"IP temporarily banned ({remaining}s left)",
                     headers={"Retry-After": str(remaining)})
    return None


# =====================================================================
# Routes
# =====================================================================
@app.post("/gateway/login")
async def gateway_login(data: LoginData, request: Request):
    ip = request.client.host

    resp = banned_response(request, ip, data.username)
    if resp:
        return resp

    if is_rate_limited(f"login:{ip}", LOGIN_LIMIT, LOGIN_WINDOW):
        return block(request, ip, data.username, 0, 429,
                     "Too many login attempts. Try again later.")
    if not verify_password(data.username, data.password):
        return block(request, ip, data.username, 0, 401, "Invalid credentials")

    log_request(ip, data.username, "POST", "/gateway/login", "", 0, "allowed", "login ok", 200)
    return {"access_token": create_token(data.username, USERS[data.username]["role"]),
            "token_type": "bearer"}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def proxy(path: str, request: Request):
    full_path = "/" + path
    ip = request.client.host
    username = "anonymous"

    # ---- 0) Banned IP? ----
    resp = banned_response(request, ip, username)
    if resp:
        return resp

    # ---- 1) Rate limiting ----
    if is_rate_limited(f"api:{ip}", RATE_LIMIT, RATE_WINDOW):
        return block(request, ip, username, 0, 429, "Rate limit exceeded")

    # ---- 2) Size limits (cheap checks before anything expensive) ----
    if len(request.url.query) > MAX_QUERY_CHARS:
        return block(request, ip, username, 0, 414, "Query string too long")
    try:
        declared = int(request.headers.get("content-length", "0"))
    except ValueError:
        declared = 0
    if declared > MAX_BODY_BYTES:
        return block(request, ip, username, declared, 413, "Request body too large")

    # ---- 3) Authentication ----
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return block(request, ip, username, 0, 401, "Missing token")
    try:
        claims = jwt.decode(auth[7:], SECRET_KEY, algorithms=[ALGORITHM])
        username = claims["sub"]
    except jwt.ExpiredSignatureError:
        return block(request, ip, username, 0, 401, "Token expired")
    except jwt.InvalidTokenError:
        return block(request, ip, username, 0, 401, "Invalid token")

    # ---- 4) Authorization (RBAC) ----
    allowed = None
    for prefix, roles in ROUTE_ROLES:
        if full_path.startswith(prefix):
            allowed = roles
            break
    if allowed is None:
        return block(request, ip, username, 0, 404, "Route not exposed by gateway")
    if claims["role"] not in allowed:
        return block(request, ip, username, 0, 403, f"Role '{claims['role']}' not allowed here")

    # ---- 5) WAF (signatures) ----
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        return block(request, ip, username, len(body), 413, "Request body too large")
    raw_query = request.url.query
    body_text = body.decode("utf-8", errors="ignore")

    for source, content in (("path", full_path), ("query", raw_query), ("body", body_text)):
        if not content:
            continue
        result = waf_inspect(content)
        if result:
            attack, pattern = result
            print(f"[WAF BLOCK] ip={ip} user={username} attack={attack} source={source}")
            add_strike(ip)
            return block(request, ip, username, len(body), 403,
                         f"WAF: {attack} detected in {source}")

    # ---- 6) ML anomaly detection ----
    is_anomaly, score = score_request(ml_model, raw_query, body_text)
    if is_anomaly:
        print(f"[ML BLOCK] ip={ip} user={username} score={score:+.3f} query={raw_query[:80]}")
        add_strike(ip)
        return block(request, ip, username, len(body), 403,
                     f"ML: anomalous request (score={score:+.3f})")

    # ---- 7) Forward to backend ----
    headers = {k: v for k, v in request.headers.items()
               if k.lower() not in HOP_BY_HOP | {"authorization"}}
    try:
        backend_resp = await client.request(
            method=request.method,
            url=full_path,
            params=request.query_params,
            content=body,
            headers=headers,
        )
    except httpx.RequestError:
        log_request(ip, username, request.method, full_path, raw_query,
                    len(body), "error", "Backend unavailable", 502)
        return deny(502, "Backend unavailable")

    log_request(ip, username, request.method, full_path, raw_query,
                len(body), "allowed", "ok", backend_resp.status_code)

    resp_headers = {k: v for k, v in backend_resp.headers.items()
                    if k.lower() not in DROP_FROM_BACKEND}
    return Response(content=backend_resp.content,
                    status_code=backend_resp.status_code,
                    headers=resp_headers)
