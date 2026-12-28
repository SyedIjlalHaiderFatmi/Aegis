"""
Leakage-free phishing URL ML training pipeline (Random Forest, XGBoost, Logistic Regression).
Expects a CSV with columns: url,label (1=phishing, 0=benign).
Splits using GroupShuffleSplit by registrable domain to prevent campaign leakage.
"""
import argparse
import json
import math
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except ImportError:
    HAS_XGB = False


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_features(raw_url: str) -> dict:
    u = raw_url.strip()
    parsed = urlparse(u if u.startswith(("http://", "https://")) else f"http://{u}")
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    labels = [p for p in host.split(".") if p]
    return {
        "url_len": len(u),
        "host_len": len(host),
        "subdomain_count": max(0, len(labels) - 2),
        "dot_count": u.count("."),
        "hyphen_count": host.count("-"),
        "digit_ratio": sum(ch.isdigit() for ch in u) / max(1, len(u)),
        "has_https": 1 if parsed.scheme == "https" else 0,
        "has_at": 1 if "@" in u else 0,
        "has_punycode": 1 if "xn--" in host else 0,
        "host_entropy": shannon_entropy(host),
        "path_entropy": shannon_entropy(path),
        "path_depth": len([s for s in path.split("/") if s]),
    }


def registrable_domain(raw_url: str) -> str:
    parsed = urlparse(raw_url if raw_url.startswith(("http://", "https://")) else f"http://{raw_url}")
    parts = [p for p in (parsed.hostname or "unknown").lower().split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else (parts[0] if parts else "unknown")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True, help="Path to deduplicated CSV (url,label)")
    parser.add_argument("--out", default="ai_models/phishing", help="Output directory for model + eval_report.json")
    args = parser.parse_args()

    df = pd.read_csv(args.data).dropna(subset=["url", "label"]).drop_duplicates(subset=["url"])
    X = pd.DataFrame([extract_features(u) for u in df["url"].astype(str)])
    y = df["label"].astype(int).to_numpy()
    groups = df["url"].astype(str).map(registrable_domain).to_numpy()

    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(gss.split(X, y, groups))
    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    models = {
        "logistic_regression": Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression(max_iter=1000))]),
        "random_forest": RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1),
    }
    if HAS_XGB:
        models["xgboost"] = XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.08, eval_metric="logloss", random_state=42)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = {"rows": int(len(df)), "train_rows": int(len(train_idx)), "test_rows": int(len(test_idx)), "models": {}}

    best_name, best_f1, best_model = None, -1.0, None
    for name, model in models.items():
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        probs = model.predict_proba(X_test)[:, 1]
        metrics = {
            "accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "precision": round(float(precision_score(y_test, preds)), 4),
            "recall": round(float(recall_score(y_test, preds)), 4),
            "f1": round(float(f1_score(y_test, preds)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
            "confusion_matrix": confusion_matrix(y_test, preds).tolist(),
        }
        report["models"][name] = metrics
        if metrics["f1"] > best_f1:
            best_name, best_f1, best_model = name, metrics["f1"], model

    joblib.dump(best_model, out_dir / "best_model.joblib")
    report["best_model"] = best_name
    (out_dir / "eval_report.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
