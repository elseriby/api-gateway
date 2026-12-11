"""
Intentionally VULNERABLE shop API used as the target of the project (port 5000).

WARNING: do not deploy this anywhere. Every vulnerability below is deliberate so the
gateway has something real to protect. Run it on your own machine only.
"""
import os
import sqlite3
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

app = FastAPI(title="Vulnerable Backend")
DB = "shop.db"


def init_db():
    """Create the tables and seed them with demo data (only on the first run)."""
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
    con.execute("CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT, price REAL)")
    if not con.execute("SELECT 1 FROM users").fetchone():
        con.executemany("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                        [("admin", "admin123", "admin"), ("ahmed", "pass123", "user")])
        con.executemany("INSERT INTO products(name,price) VALUES(?,?)",
                        [("Phone", 300), ("Laptop", 900), ("Headphones", 50)])
    con.commit()
    con.close()


# A public file that the /file endpoint is supposed to serve.
os.makedirs("files", exist_ok=True)
with open("files/hello.txt", "w") as f:
    f.write("Hello from the public file")
init_db()


class Login(BaseModel):
    username: str
    password: str


# Vulnerability 1: SQL injection.
# The user input is pasted into the SQL text with an f-string.
# Fix would be a parameterized query: con.execute("... LIKE ?", (f"%{q}%",))
@app.get("/products/search")
def search(q: str = ""):
    con = sqlite3.connect(DB)
    query = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'"
    try:
        rows = con.execute(query).fetchall()
    except Exception as e:
        # Also leaks the SQL error and the query to the client (information disclosure).
        return {"error": str(e), "query": query}
    return {"results": rows}


# Vulnerability 2: SQL injection in the login (authentication bypass, e.g. ' OR '1'='1).
# Passwords are also stored in plain text here.
@app.post("/login")
def login(data: Login):
    con = sqlite3.connect(DB)
    query = f"SELECT id, username, role FROM users WHERE username='{data.username}' AND password='{data.password}'"
    try:
        row = con.execute(query).fetchone()
    except Exception as e:
        return {"error": str(e)}
    return {"success": bool(row), "user": row}


# Vulnerability 3: reflected XSS. The input is placed into HTML without encoding.
@app.get("/echo", response_class=HTMLResponse)
def echo(msg: str = ""):
    return f"<html><body><h1>You said: {msg}</h1></body></html>"


# Vulnerability 4: path traversal. "../" is not removed, so any file can be read.
@app.get("/file", response_class=PlainTextResponse)
def read_file(name: str):
    with open(os.path.join("files", name), "r") as f:
        return f.read()
