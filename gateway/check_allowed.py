import os
import sqlite3
from urllib.parse import unquote_plus

# Works from any folder: the log database sits next to this file.
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gateway_logs.db")

# Simple heuristic: characters/words that normal requests rarely contain.
SUSPICIOUS = ["'", '"', "<", ">", ";", "--", "/*", "../", " union ", " select ", " or ", " and "]


def looks_suspicious(query: str) -> bool:
    text = unquote_plus(unquote_plus(query or "")).lower()
    return any(s in text for s in SUSPICIOUS)


con = sqlite3.connect(DB_PATH)
rows = con.execute(
    "SELECT path, query, COUNT(*) FROM logs WHERE decision='allowed' "
    "GROUP BY path, query ORDER BY COUNT(*) DESC"
).fetchall()
con.close()

total = sum(n for _, _, n in rows)
print(f"{total} allowed requests, {len(rows)} unique\n")

flagged = 0
for path, query, n in rows:
    mark = "  <-- REVIEW" if looks_suspicious(query) else ""
    flagged += bool(mark)
    print(f"{n:>4}  {path}  {query}{mark}")

print(f"\nFlagged for manual review: {flagged}")
