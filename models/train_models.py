"""
Model training and evaluation (T6: Model Development, T7: Performance
Evaluation).

Trains and compares three candidate models from Chapter 3
(Anomaly Detection Framework):

  * Isolation Forest (unsupervised, trained on normal-condition data only)
  * One-Class SVM (unsupervised, trained on normal-condition data only)
  * Random Forest (supervised baseline, trained on all labelled data)

Reports both detection metrics (accuracy, precision, recall, F1,
false-positive rate) and resource metrics (training time, mean inference
latency per window, peak memory) as required by Chapter 4's
Constrained-Environment Evaluation Design and the "resource consumption
as a first-class evaluation criterion" position taken in the Literature
Review.

Usage:
    python models/train_models.py --features-dir data/features \
        --out-dir results

Expects one CSV per condition in --features-dir, produced by
features/extract_features.py, named like:
    normal_features.csv, replay_features.csv, fdi_features.csv, combined_features.csv
"""
import argparse
import glob
import os
import time
import tracemalloc

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score, confusion_matrix,
)
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

FEATURE_COLUMNS = [
    "n_messages", "iat_mean", "iat_var", "iat_min", "iat_max", "iat_p95",
    "pid_repeat_count", "pid_monotonic_violations",
    "payload_mean", "payload_std", "payload_min", "payload_max",
]


def load_dataset(features_dir: str, attacked_topic: str) -> pd.DataFrame:
    csvs = sorted(glob.glob(os.path.join(features_dir, "*_features.csv")))
    if not csvs:
        raise FileNotFoundError(
            f"No *_features.csv files found in {features_dir}. "
            f"Run features/extract_features.py for each condition first."
        )
    frames = [pd.read_csv(f) for f in csvs]
    df = pd.concat(frames, ignore_index=True)
    df["is_attack"] = (
        (df["label"] != "normal") & (df["topic"] == attacked_topic)
    ).astype(int)
    print(f"[models] loaded {len(df)} rows from {len(csvs)} files: "
          f"{df['label'].value_counts().to_dict()}")
    print(f"[models] row-level attack labelling on topic={attacked_topic!r}: "
          f"{df['is_attack'].value_counts().to_dict()}")
    return df


def _resource_profile(fn, *args, **kwargs):
    tracemalloc.start()
    t0 = time.perf_counter()
    result = fn(*args, **kwargs)
    elapsed = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, elapsed, peak / (1024 * 1024)


def evaluate_predictions(y_true, y_pred) -> dict:
    tn, fp, fn_, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "false_positive_rate": fpr,
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn_),
        "true_positives": int(tp),
    }


def run_isolation_forest(X_train_normal, X_test, y_test, scaler):
    model, train_time, train_mem = _resource_profile(
        lambda: IsolationForest(contamination=0.1, random_state=42).fit(X_train_normal)
    )
    (raw_pred, _), infer_time, infer_mem = _resource_profile(
        lambda: (model.predict(X_test), None)
    )
    y_pred = np.where(raw_pred == -1, 1, 0)
    metrics = evaluate_predictions(y_test, y_pred)
    metrics.update(_resource_row("Isolation Forest", train_time, train_mem,
                                  infer_time, len(X_test)))
    return metrics, y_pred


def run_one_class_svm(X_train_normal, X_test, y_test, scaler):
    model, train_time, train_mem = _resource_profile(
        lambda: OneClassSVM(kernel="rbf", nu=0.1, gamma="scale").fit(X_train_normal)
    )
    (raw_pred, _), infer_time, infer_mem = _resource_profile(
        lambda: (model.predict(X_test), None)
    )
    y_pred = np.where(raw_pred == -1, 1, 0)
    metrics = evaluate_predictions(y_test, y_pred)
    metrics.update(_resource_row("One-Class SVM", train_time, train_mem,
                                  infer_time, len(X_test)))
    return metrics, y_pred


def run_random_forest(X_train, y_train, X_test, y_test):
    model, train_time, train_mem = _resource_profile(
        lambda: RandomForestClassifier(n_estimators=100, random_state=42).fit(X_train, y_train)
    )
    (y_pred, _), infer_time, infer_mem = _resource_profile(
        lambda: (model.predict(X_test), None)
    )
    metrics = evaluate_predictions(y_test, y_pred)
    metrics.update(_resource_row("Random Forest", train_time, train_mem,
                                  infer_time, len(X_test)))
    return metrics, y_pred


def per_condition_breakdown(test_labels, y_test, y_pred, model_name):
    rows = []
    test_labels = np.asarray(test_labels)
    for condition in sorted(set(test_labels)):
        mask = test_labels == condition
        attack_mask = mask & (y_test == 1)
        normal_mask = mask & (y_test == 0)
        n_attack = int(attack_mask.sum())
        n_normal = int(normal_mask.sum())
        n_detected = int((y_pred[attack_mask] == 1).sum()) if n_attack > 0 else 0
        n_false_alarms = int((y_pred[normal_mask] == 1).sum()) if n_normal > 0 else 0
        rows.append({
            "model": model_name,
            "condition": condition,
            "attack_windows_detected": n_detected,
            "attack_windows_total": n_attack,
            "recall_pct": round(100 * n_detected / n_attack, 1) if n_attack > 0 else None,
            "false_alarms": n_false_alarms,
            "normal_windows_total": n_normal,
            "fpr_pct": round(100 * n_false_alarms / n_normal, 1) if n_normal > 0 else None,
        })
    return rows


def _resource_row(name, train_time, train_mem_mb, infer_time, n_test):
    return {
        "model": name,
        "train_time_s": round(train_time, 4),
        "train_peak_mem_mb": round(train_mem_mb, 3),
        "inference_time_s_total": round(infer_time, 5),
        "inference_time_ms_per_window": round((infer_time / n_test) * 1000, 4) if n_test else 0.0,
    }


def run(features_dir: str, out_dir: str, test_size: float, seed: int, attacked_topic: str):
    os.makedirs(out_dir, exist_ok=True)
    df = load_dataset(features_dir, attacked_topic)

    X = df[FEATURE_COLUMNS].fillna(0.0).values
    y = df["is_attack"].values
    row_idx = np.arange(len(df))

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    X_train, X_test, y_train, y_test, idx_train, idx_test = train_test_split(
        X_scaled, y, row_idx, test_size=test_size, random_state=seed, stratify=y
    )
    test_labels = df["label"].values[idx_test]
    X_train_normal = X_train[y_train == 0]
    if len(X_train_normal) < 5:
        raise ValueError(
            "Too few normal-condition rows in the training split to fit "
            "the one-class models. Check that normal_features.csv has "
            "enough windows relative to the attack conditions."
        )

    print(f"[models] train={len(X_train)} (normal-only for IF/OCSVM: "
          f"{len(X_train_normal)}), test={len(X_test)}")

    results = []
    breakdown_rows = []
    print("[models] training Isolation Forest...")
    m, pred = run_isolation_forest(X_train_normal, X_test, y_test, scaler)
    results.append(m)
    breakdown_rows += per_condition_breakdown(test_labels, y_test, pred, "Isolation Forest")
    print("[models] training One-Class SVM...")
    m, pred = run_one_class_svm(X_train_normal, X_test, y_test, scaler)
    results.append(m)
    breakdown_rows += per_condition_breakdown(test_labels, y_test, pred, "One-Class SVM")
    print("[models] training Random Forest (supervised baseline)...")
    m, pred = run_random_forest(X_train, y_train, X_test, y_test)
    results.append(m)
    breakdown_rows += per_condition_breakdown(test_labels, y_test, pred, "Random Forest")

    results_df = pd.DataFrame(results)
    cols = ["model", "accuracy", "precision", "recall", "f1", "false_positive_rate",
            "true_negatives", "false_positives", "false_negatives", "true_positives",
            "train_time_s", "train_peak_mem_mb", "inference_time_s_total",
            "inference_time_ms_per_window"]
    results_df = results_df[cols]

    out_path = os.path.join(out_dir, "model_evaluation_results.csv")
    results_df.to_csv(out_path, index=False)
    print(f"\n[models] results written to {out_path}\n")
    print(results_df.to_string(index=False))

    demo_view = results_df[["model", "accuracy", "recall", "false_positive_rate"]].copy()
    demo_view["accuracy"] = (demo_view["accuracy"] * 100).round(1).astype(str) + "%"
    demo_view["recall"] = (demo_view["recall"] * 100).round(1).astype(str) + "%"
    demo_view["false_positive_rate"] = (demo_view["false_positive_rate"] * 100).round(1).astype(str) + "%"
    print("\n" + "=" * 50)
    print("DEMO SUMMARY")
    print("=" * 50)
    print(demo_view.to_string(index=False))
    print("=" * 50 + "\n")

    breakdown_df = pd.DataFrame(breakdown_rows)
    breakdown_path = os.path.join(out_dir, "per_condition_results.csv")
    breakdown_df.to_csv(breakdown_path, index=False)
    print(f"\n[models] per-condition breakdown written to {breakdown_path}\n")
    print(breakdown_df.to_string(index=False))

    return results_df


def parse_args():
    parser = argparse.ArgumentParser(description="Train and evaluate IDS models")
    parser.add_argument("--features-dir", default="data/features")
    parser.add_argument("--out-dir", default="results")
    parser.add_argument("--test-size", type=float, default=0.3)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--attacked-topic", default="sensors/reactor1/temperature")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run(args.features_dir, args.out_dir, args.test_size, args.seed, args.attacked_topic)
