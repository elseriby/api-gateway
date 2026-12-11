# Intelligent API Security Gateway

Course project for **Web Security (CCY4104)**, Arab Academy for Science, Technology and Maritime Transport.

**Topic type:** defense technique.
A reverse-proxy gateway that protects a deliberately vulnerable API with authentication (JWT), role-based access control, rate limiting, a signature-based WAF, an ML anomaly detector (Isolation Forest), automatic IP banning, request size limits and security headers. Every decision is logged and shown in a dashboard.

> **Warning:** `backend/app.py` is intentionally vulnerable (SQL injection, XSS, path traversal).
> Run everything on your own machine only. Never expose the backend to a network and never attack systems you do not own.

---

## Team

| Member | ID | Role |
|---|---|---|
| Mohamed Adel | 221008745 | Gateway core, JWT, RBAC, rate limiting, size limits |
| Muslim Eslam | 231001070 | WAF, ML detector, auto-ban |
| Rowan Mohamed | 231003303 | Dashboard, security headers, testing, documentation |

Lecturer: Dr. Emad Ramadan

---

## How it works

![Architecture](docs/architecture.png)

```
Client (curl / Burp / sqlmap / Kali)
        |
        v
+--------------------------- Gateway :8080 ----------------------------+
| 0 IP ban -> 1 Rate limit -> 2 Size limits -> 3 JWT -> 4 RBAC          |
|          -> 5 WAF (regex) -> 6 ML anomaly -> 7 forward  (+ logging)   |
+-----------------------------------+-----------------------------------+
                                    |                  
                                    v                  SQLite logs --> Dashboard :8501
                        Vulnerable backend :5000
```

| Layer | What it stops | Response |
|---|---|---|
| Auto-ban | IPs that trigger 10 WAF/ML blocks in 60 s (banned 120 s) | 403 |
| Rate limit | Flooding (30 req/min per IP), brute force (5 logins/min per IP) | 429 |
| Size limits | Query over 2048 chars, body over 100 KB | 414 / 413 |
| JWT | Missing, tampered or expired tokens | 401 |
| RBAC | A `user` calling admin routes, unknown routes | 403 / 404 |
| WAF | SQL injection, XSS, path traversal (URL-decoded up to 3 times) | 403 |
| ML | Requests whose shape is unusual (Isolation Forest) | 403 |
| Headers | Adds nosniff, X-Frame-Options, CSP, HSTS, etc. to every response | - |

## Repository structure

```
api-gateway/
  backend/app.py              vulnerable shop API (port 5000)
  gateway/main.py             the gateway (port 8080)
  gateway/ml_detector.py      features, training, evaluation, scoring
  gateway/logger.py           SQLite request log
  gateway/check_allowed.py    lists the requests the gateway allowed (to review for missed attacks)
  dashboard/dashboard.py      Streamlit dashboard (port 8501)
  demo_attack.py              same 5 attacks: direct vs through the gateway
  docs/screenshots/           screenshots of every test (listed below)
  requirements.txt
```

## Requirements

- Python 3.10 or newer (developed and tested on Python 3.14, Windows 11)
- Optional for the extra tests: `sqlmap`, Burp Suite Community Edition, Kali Linux

## Setup

Windows (PowerShell):

```powershell
git clone https://github.com/elseriby/api-gateway.git
cd api-gateway
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

Linux / macOS:

```bash
git clone https://github.com/elseriby/api-gateway.git
cd api-gateway
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Run (three terminals, venv activated in each)

**Terminal 1 - vulnerable backend**

```powershell
cd backend
uvicorn app:app --port 5000
```

**Terminal 2 - gateway**

```powershell
cd gateway
uvicorn main:app --port 8080 --no-server-header
```

The anomaly model trains automatically on the first start (`gateway/anomaly_model.joblib`).
Optional: set a fixed JWT secret before starting the gateway so tokens survive a restart (otherwise a random one is generated each start):

```powershell
$env:JWT_SECRET = "my-lab-secret-key-for-the-project-2026"
```

**Terminal 3 - dashboard**

```powershell
streamlit run dashboard\dashboard.py
```

Open http://localhost:8501.

## Demo accounts (lab only)

| User | Password | Role |
|---|---|---|
| admin | Admin@123 | admin (can use `/file`) |
| ahmed | User@123 | user |

Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes inside `gateway/main.py`.

## Run the demo: before and after

From the project root:

```powershell
python demo_attack.py
```

- **Round 1** attacks the backend directly (port 5000): all 5 attacks succeed.
- **Round 2** sends the same attacks through the gateway (port 8080): all 5 are blocked (4 by the WAF, 1 by the ML layer).

Manual test with a token:

```powershell
$r = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/gateway/login -ContentType "application/json" -Body '{"username":"admin","password":"Admin@123"}'
$adminToken = $r.access_token
curl.exe -i -H "Authorization: Bearer $adminToken" "http://127.0.0.1:8080/products/search?q=phone"
```

> If you trigger 10 blocked attacks within a minute your IP is banned for 120 s.
> Wait, or restart the gateway (the ban list lives in memory).

## sqlmap (optional)

```powershell
pip install sqlmap
sqlmap -u "http://127.0.0.1:5000/products/search?q=phone" --batch --tables
sqlmap -u "http://127.0.0.1:8080/products/search?q=phone" --headers="Authorization: Bearer $adminToken" --batch --tables --technique=BEU --output-dir=sqlmap_out
```

The first command finds the injection. Through the gateway most requests are blocked. Use a fresh `--output-dir` each time so sqlmap does not reuse an old session.

## Machine learning part

```powershell
cd gateway
python ml_detector.py        # train and save the model
python ml_detector.py eval   # evaluate (detection rate and false positives)
```

- Model: `IsolationForest` (200 trees) trained on 2,000 synthetic normal requests.
- Features: query length, special-character count and ratio, suspicious-keyword count, body size, number of parameters.
- A request is blocked when its score is below `THRESHOLD = 0.08` (set in `ml_detector.py`).

## Configuration

All values are constants near the top of `gateway/main.py`:

| Setting | Default |
|---|---|
| `RATE_LIMIT` / `RATE_WINDOW` | 30 requests / 60 s |
| `LOGIN_LIMIT` / `LOGIN_WINDOW` | 5 attempts / 60 s |
| `BAN_STRIKES` / `BAN_STRIKE_WINDOW` / `BAN_DURATION` | 10 / 60 s / 120 s |
| `MAX_BODY_BYTES` / `MAX_QUERY_CHARS` | 100 KB / 2048 |
| `TOKEN_TTL` | 3600 s |

## Results (screenshots)

All screenshots are in `docs/screenshots/`.

| Test | File |
|---|---|
| Backend, gateway and dashboard running | `01_service_backend.png`, `02_service_gateway.png`, `03_service_dashboard.png` |
| Login with the right password (token) / wrong password (401) | `04_login_ok.png`, `05_login_wrong_401.png` |
| Query too long (414) / body too large (413) | `06_query_too_long_414.png`, `07_body_too_large_413.png` |
| **Before:** 5 attacks on the backend, all succeed | `08_demo_round1_backend.png` |
| **After:** the same 5 attacks through the gateway, all blocked | `09_demo_round2_gateway.png` |
| ML evaluation (7/8 attacks, 4.0 % false positives) | `10_ml_eval.png` |
| sqlmap on the backend: injection found, tables listed | `11_sqlmap_backend_found.png`, `12_sqlmap_backend_tables.png` |
| sqlmap through the gateway: not injectable | `13_sqlmap_gateway_not_injectable.png` |
| Dashboard | `14_dashboard_overview.png`, `15_dashboard_counts_timeline.png`, `16_dashboard_detected_attacks.png` |
| The 18 allowed requests contain no attack payload | `17_allowed_requests.png` |
| Burp Suite Repeater tests (valid request, SQLi, traversal, XSS, missing/tampered token, auto-ban) | `burp_01_...png` to `burp_10_...png` |

**Before and after**

![Round 1: attacks on the backend](docs/screenshots/08_demo_round1_backend.png)
![Round 2: same attacks through the gateway](docs/screenshots/09_demo_round2_gateway.png)

**Dashboard**

![Dashboard overview](docs/screenshots/14_dashboard_overview.png)

## Known limitations

- Regex rules can be bypassed and can block legitimate input (for example text containing `#` or `--`).
- The ML model is trained on synthetic data and uses only six simple features.
- Rate-limit and ban state is in memory, per IP.
- Plain HTTP only (no TLS); the HSTS header only takes effect over HTTPS.
- The gateway does not help if the backend port is reachable directly. In a real deployment the backend must accept traffic only from the gateway.

## References

See the reference list in the project report.
