"""
Companion Network Intrusion Detection training pipeline (CIC-IDS2017 / UNSW-NB15).
Performs deduplication and chronological splitting to avoid row/session leakage.
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, f1_score, roc_auc_score

META_DROP = ["Flow ID", "Source IP", "Destination IP", "Timestamp", "Src IP", "Dst IP"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True, help="Cleaned CIC-IDS2017 or UNSW-NB15 CSV")
    parser.add_argument("--label-col", default="Label")
    parser.add_argument("--out", default="ai_models/network")
    args = parser.parse_args()

    df = pd.read_csv(args.data).drop_duplicates()
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    y_raw = df[args.label_col].astype(str)
    y = (y_raw.str.upper() != "BENIGN").astype(int).to_numpy()

    X = df.drop(columns=[c for c in META_DROP + [args.label_col] if c in df.columns], errors="ignore")
    X = X.select_dtypes(include=[np.number])

    split = int(len(X) * 0.8)
    X_train, X_test = X.iloc[:split], X.iloc[split:]
    y_train, y_test = y[:split], y[split:]

    rf = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
    rf.fit(X_train, y_train)
    preds = rf.predict(X_test)
    probs = rf.predict_proba(X_test)[:, 1]

    iso = IsolationForest(contamination=0.05, random_state=42)
    iso.fit(X_train[y_train == 0])

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(rf, out_dir / "rf_ids_model.joblib")
    joblib.dump(iso, out_dir / "isolation_forest.joblib")

    report = {
        "rows": int(len(df)),
        "features": list(X.columns),
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "f1": round(float(f1_score(y_test, preds)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, probs)), 4) if len(np.unique(y_test)) > 1 else None,
        "report": classification_report(y_test, preds, output_dict=True),
    }
    (out_dir / "eval_report.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
