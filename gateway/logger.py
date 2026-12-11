"""SQLite request log. Every request the gateway handles (allowed or blocked) is stored here
and read by the dashboard."""
import sqlite3
import threading
import time

DB_PATH = "gateway_logs.db"
_lock = threading.Lock()  # sqlite3 connections are short-lived, the lock avoids write collisions


def init_log_db():
    """Create the logs table if it does not exist."""
    with _lock:
        con = sqlite3.connect(DB_PATH)
        con.execute("""
            CREATE TABLE IF NOT EXISTS logs(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL,          -- Unix time (UTC)
                ip TEXT,
                username TEXT,
                method TEXT,
                path TEXT,
                query TEXT,
                body_size INTEGER,
                decision TEXT,    -- allowed / blocked / error
                reason TEXT,      -- why it was blocked (WAF, ML, rate limit, ...)
                status INTEGER    -- HTTP status returned to the client
            )
        """)
        con.commit()
        con.close()


def log_request(ip, username, method, path, query, body_size, decision, reason, status):
    """Store one request."""
    with _lock:
        con = sqlite3.connect(DB_PATH)
        con.execute(
            "INSERT INTO logs(ts, ip, username, method, path, query, body_size, decision, reason, status) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (time.time(), ip, username, method, path, query, body_size, decision, reason, status),
        )
        con.commit()
        con.close()
