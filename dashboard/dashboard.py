import os
import sqlite3
import time

import pandas as pd
import streamlit as st

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "gateway", "gateway_logs.db")

st.set_page_config(page_title="API Security Gateway", page_icon="🛡️", layout="wide")
st.title("🛡️ Intelligent API Security Gateway - Dashboard")
st.caption("Layers: Auto-Ban → Rate Limit → Size Limits → JWT → RBAC → WAF → ML → Backend")


@st.cache_data(ttl=2)
def load_logs() -> pd.DataFrame:
    """Read all log rows from the gateway's SQLite file."""
    if not os.path.exists(DB_PATH):
        return pd.DataFrame()
    con = sqlite3.connect(DB_PATH)
    try:
        df = pd.read_sql_query("SELECT * FROM logs ORDER BY id DESC", con)
    except Exception:
        df = pd.DataFrame()
    con.close()
    if not df.empty:
        df["time"] = pd.to_datetime(df["ts"], unit="s")  # times are UTC
    return df


def classify(reason: str) -> str:
    """Map the block reason written by the gateway to an attack type."""
    r = str(reason)
    if r.startswith("WAF: SQL"):
        return "SQL Injection"
    if r.startswith("WAF: XSS"):
        return "XSS"
    if r.startswith("WAF: Path"):
        return "Path Traversal"
    if r.startswith("ML:"):
        return "ML Anomaly"
    if "temporarily banned" in r:
        return "Auto-Ban"
    if "Rate limit" in r:
        return "Rate Limit (DoS)"
    if "login attempts" in r:
        return "Brute Force"
    if "Invalid credentials" in r:
        return "Failed Login"
    if "not allowed" in r or "not exposed" in r:
        return "RBAC / Access Violation"
    if "too large" in r or "too long" in r:
        return "Oversized Request"
    if "token" in r.lower():
        return "Auth Failure"
    return "Other"


auto = st.sidebar.checkbox("Auto-refresh (3 sec)", value=True)
if st.sidebar.button("Refresh now"):
    st.cache_data.clear()

df = load_logs()

if df.empty:
    st.info("No logs yet. Send some requests to the gateway.")
else:
    blocked = df[df["decision"] == "blocked"].copy()
    blocked["attack_type"] = blocked["reason"].apply(classify)

    # Auto-Ban rows are requests rejected AFTER an IP was banned (they were not inspected).
    # They are kept apart so they do not hide which layer caught the real attacks.
    detected = blocked[blocked["attack_type"] != "Auto-Ban"]
    banned_rows = blocked[blocked["attack_type"] == "Auto-Ban"]

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Requests", len(df))
    c2.metric("Allowed", int((df["decision"] == "allowed").sum()))
    c3.metric("Blocked", len(blocked))
    c4.metric("Block Rate", f"{len(blocked) / len(df) * 100:.1f}%")
    c5.metric("Unique Attacker IPs", blocked["ip"].nunique())

    st.divider()
    left, right = st.columns(2)

    with left:
        st.subheader("Attacks by Type")
        if detected.empty:
            st.write("No attacks.")
        else:
            counts = detected["attack_type"].value_counts()
            st.bar_chart(counts)
            st.dataframe(counts.rename("count"), width="stretch")
        st.caption(f"Plus {len(banned_rows)} requests rejected while the attacker's IP was banned (Auto-Ban).")

    with right:
        st.subheader("Top Attacking IPs")
        if blocked.empty:
            st.write("No attacks.")
        else:
            st.bar_chart(blocked["ip"].value_counts().head(10))

    # Timeline: only minutes that have activity, Auto-Ban rejections excluded.
    st.subheader("Requests Over Time (per minute, UTC)")
    active = df[~df["reason"].str.contains("temporarily banned", na=False)]
    if active.empty:
        st.write("No activity.")
    else:
        timeline = (active.groupby([active["time"].dt.floor("1min"), "decision"])
                    .size().unstack(fill_value=0))
        timeline.index = timeline.index.strftime("%m-%d %H:%M")
        st.bar_chart(timeline.tail(60))
        st.caption("Shows the last 60 minutes that had activity; Auto-Ban rejections are excluded.")

    st.subheader("Latest Detected Attacks")
    show = detected[["time", "ip", "username", "method", "path", "query", "attack_type", "reason", "status"]]
    st.dataframe(show.head(50), width="stretch")

    with st.expander(f"Requests rejected by Auto-Ban ({len(banned_rows)})"):
        st.dataframe(banned_rows[["time", "ip", "path", "query", "reason", "status"]].head(50),
                     width="stretch")

    st.subheader("Latest Allowed Requests")
    ok = df[df["decision"] == "allowed"][["time", "ip", "username", "method", "path", "query", "status"]]
    st.dataframe(ok.head(20), width="stretch")

if auto:
    time.sleep(3)
    st.rerun()
