"""
Train and save the alert classifier.
Run: python models/train_model.py
Saves: models/alert_classifier.pkl
"""

import os
import sys
import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report, roc_auc_score

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_PATH = os.path.join(BASE_DIR, "data", "raw_alerts.csv")
MODEL_PATH = os.path.join(BASE_DIR, "models", "alert_classifier.pkl")

SEVERITY_MAP = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
PROTOCOL_COLS = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "SMB", "UNKNOWN"]


def load_features(df: pd.DataFrame):
    df = df.copy()
    df["severity_num"] = df["severity"].map(SEVERITY_MAP).fillna(1)

    # One-hot encode protocol
    for p in PROTOCOL_COLS:
        df[f"proto_{p}"] = (df["protocol"] == p).astype(int)

    # Port buckets
    df["port_well_known"] = (df["port"] < 1024).astype(int)
    df["port_registered"] = ((df["port"] >= 1024) & (df["port"] < 49152)).astype(int)

    feature_cols = (
        ["severity_num", "alert_frequency", "source_reputation", "port_well_known", "port_registered"]
        + [f"proto_{p}" for p in PROTOCOL_COLS]
    )

    X = df[feature_cols].fillna(0)
    y = (df["outcome"] == "True Positive").astype(int)
    return X, y, feature_cols


def main():
    if not os.path.exists(DATA_PATH):
        print(f"Dataset not found at {DATA_PATH}. Run: python data/generate_dataset.py")
        sys.exit(1)

    df = pd.read_csv(DATA_PATH)
    X, y, feature_cols = load_features(df)

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

    model = RandomForestClassifier(n_estimators=200, max_depth=10, random_state=42, n_jobs=-1)
    model.fit(X_train, y_train)

    cv_scores = cross_val_score(model, X_train, y_train, cv=5, scoring="roc_auc")
    print(f"CV AUC: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]
    print("\nTest Set Report:")
    print(classification_report(y_test, y_pred, target_names=["False Positive", "True Positive"]))
    print(f"Test AUC: {roc_auc_score(y_test, y_prob):.4f}")

    artifact = {"model": model, "feature_cols": feature_cols}
    joblib.dump(artifact, MODEL_PATH)
    print(f"\nModel saved to: {MODEL_PATH}")


if __name__ == "__main__":
    main()
