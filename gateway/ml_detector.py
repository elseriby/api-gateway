"""
ML anomaly detector for the API Security Gateway.

Idea: the WAF only knows attack signatures it was written for. This module learns what
NORMAL requests look like (Isolation Forest, unsupervised) and flags requests that look
unusual, even if no regex rule matches them.

Usage (run from the gateway folder):
    python ml_detector.py          # train the model and save it
    python ml_detector.py eval     # print detection rate and false-positive rate
"""
import os
import random
import re
import string
import sys
from urllib.parse import unquote_plus

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

MODEL_PATH = "anomaly_model.joblib"

# A request whose anomaly score is BELOW this value is treated as an attack.
# Higher value = catches more attacks but blocks more normal traffic.
# Chosen with `python ml_detector.py eval` (see the report: 7/8 attacks, 4.0 % false positives).
THRESHOLD = 0.08

# Characters that appear often in injection payloads.
SPECIAL_CHARS = set("'\"<>;-/\\()%=#*|&`$")

# Words that appear often in SQLi / XSS / command-injection / traversal payloads.
SUSPICIOUS_WORDS = [
    "select", "union", "insert", "drop", "delete", "update", "script", "alert",
    "onerror", "onload", "passwd", "etc", "windows", "cmd", "exec", "sleep",
    "benchmark", "iframe", "cookie", "eval", "wget", "curl", "bash", "sh",
]


def extract_features(query: str, body: str) -> list:
    """Turn one request into 6 numbers the model can score."""
    # Decode twice so double-encoded payloads are measured in their real form.
    q = unquote_plus(unquote_plus(query or ""))
    b = body or ""
    text = (q + " " + b).lower()

    length = len(q)                                                   # 1. query length
    special_count = sum(1 for c in q + b if c in SPECIAL_CHARS)       # 2. number of special characters
    special_ratio = special_count / max(len(q + b), 1)                # 3. share of special characters
    keywords = sum(1 for w in SUSPICIOUS_WORDS                        # 4. suspicious keywords found
                   if re.search(r"\b" + w + r"\b", text))
    body_size = len(b)                                                # 5. body size
    params = q.count("&") + 1 if q else 0                             # 6. number of parameters

    return [length, special_count, special_ratio, keywords, body_size, params]


def _random_word():
    """A product-like word (70 %) or a random lowercase string (30 %)."""
    words = ["phone", "laptop", "headphones", "mouse", "keyboard", "monitor",
             "camera", "tablet", "speaker", "charger", "cable", "watch"]
    if random.random() < 0.7:
        return random.choice(words)
    return "".join(random.choices(string.ascii_lowercase, k=random.randint(3, 10)))


def generate_normal_data(n: int = 2000, seed: int = 42):
    """Synthetic NORMAL traffic: searches, messages, paginated searches and login bodies.

    The model is trained on normal requests only. (Future work: use real gateway logs.)
    """
    random.seed(seed)
    rows = []
    for _ in range(n):
        kind = random.random()
        if kind < 0.6:                       # simple search
            query, body = f"q={_random_word()}", ""
        elif kind < 0.8:                     # message
            query, body = f"msg=hello {_random_word()} thanks", ""
        elif kind < 0.9:                     # search with page number
            query, body = f"q={_random_word()}&page={random.randint(1, 20)}", ""
        else:                                # login body
            query, body = "", f'{{"username":"{_random_word()}","password":"Pass{random.randint(100, 999)}"}}'
        rows.append(extract_features(query, body))
    return np.array(rows)


def train_and_save():
    """Train the Isolation Forest on normal data and save it to disk."""
    X = generate_normal_data()
    model = IsolationForest(n_estimators=200, contamination=0.01, random_state=42)
    model.fit(X)
    joblib.dump(model, MODEL_PATH)
    print(f"Model trained on {len(X)} samples and saved to {MODEL_PATH}")
    return model


def load_model():
    """Load the saved model, or train a new one on first run."""
    if os.path.exists(MODEL_PATH):
        return joblib.load(MODEL_PATH)
    return train_and_save()


def score_request(model, query: str, body: str):
    """Return (is_anomaly, score). A LOWER score means a MORE unusual request."""
    features = np.array([extract_features(query, body)])
    score = float(model.decision_function(features)[0])
    return score < THRESHOLD, score


def evaluate():
    """Print the scores of sample attacks and the false-positive rate on new normal data.

    Use it to tune THRESHOLD: raise it if attacks are missed, lower it if too many
    normal requests are flagged.
    """
    model = load_model()

    attacks = [
        "q=x%27%20AND%201%3D1%20OR%20%27a%27%3D%27a",
        "name=%3Cimg%20src%3Dx%20onerror%3Dfetch(%27//evil%27)%3E",
        "cmd=%7C%20cat%20/etc/passwd%20%26%26%20wget%20evil",
        "q=%27%3B%20DROP%20TABLE%20users%3B--",
        "q=%3Csvg%20onload%3Dalert(1)%3E",
        "id=1%20OR%20SLEEP(5)",
        "file=....//....//etc/passwd",
        "q=%27%20OR%20%271%27%3D%271",
    ]
    print(f"THRESHOLD = {THRESHOLD}\n")
    print("--- Attacks (all should be flagged) ---")
    caught = 0
    for a in attacks:
        flag, s = score_request(model, a, "")
        caught += flag
        print(f"{'ANOMALY' if flag else 'normal ':8} {s:+.3f}  {a}")
    print(f"Detected {caught}/{len(attacks)}\n")

    X = generate_normal_data(1000, seed=7)  # new normal data the model has not seen
    scores = model.decision_function(X)
    fp = int((scores < THRESHOLD).sum())
    print("--- Normal requests (1000 new samples) ---")
    print(f"min={scores.min():+.3f}  5th-percentile={np.percentile(scores, 5):+.3f}  median={np.median(scores):+.3f}")
    print(f"False Positives: {fp}/1000 ({fp / 10:.1f}%)")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "eval":
        evaluate()
    else:
        train_and_save()
