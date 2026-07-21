"""
evaluate_saved_models.py
========================
Loads the 4 saved models and evaluates them on the test set.
Run this INSTEAD of rerunning run_pipeline.py — no retraining needed.

Usage:
    python evaluate_saved_models.py

Author: Fathima — ML & Integration Lead
"""

import os
import sys
import warnings
import numpy as np
import joblib

warnings.filterwarnings("ignore")

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from src.data_preprocessing.pipeline import run_full_pipeline
from src.evaluation.metrics import (
    evaluate_model, compare_models, plot_confusion_matrix
)

def main():
    # ── Step 1: Re-run preprocessing only (fast — no training) ──
    print("Re-running preprocessing to get test set...")
    data_dir   = os.path.join(ROOT, "data", "raw")
    output_dir = os.path.join(ROOT, "data", "processed")

    out = run_full_pipeline(data_dir=data_dir, output_dir=output_dir)

    class_names = out["class_names"]
    X_test      = out["X_test"]
    X_test_s    = out["X_test_scaled"]
    y_test      = out["y_test"]

    print(f"\nTest set: {len(y_test):,} rows  |  classes: {class_names}")

    # ── Step 2: Load saved models ──
    models_dir = os.path.join(ROOT, "models_saved")
    model_files = {
        "RandomForest": "random_forest.joblib",
        "XGBoost":      "xgboost.joblib",
        "LightGBM":     "lightgbm.joblib",
        "MLP":          "mlp.joblib",
    }

    print("\nLoading saved models...")
    models = {}
    for name, fname in model_files.items():
        path = os.path.join(models_dir, fname)
        if os.path.exists(path):
            models[name] = joblib.load(path)
            print(f"  ✓ {name} loaded from {path}")
        else:
            print(f"  !! {name} not found at {path} — skipping")

    # ── Step 3: Evaluate each model ──
    results_dir = os.path.join(ROOT, "results")
    os.makedirs(results_dir, exist_ok=True)

    print("\n" + "="*55)
    print("EVALUATION ON HELD-OUT TEST SET")
    print("="*55)

    eval_results = []

    for name, model in models.items():
        print(f"\nEvaluating {name} on {len(y_test):,} test rows...")

        # MLP uses scaled data, tree models use unscaled
        X = X_test_s if name == "MLP" else X_test

        preds = model.predict(X)

        r = evaluate_model(
            name, y_test, preds, class_names,
            train_time=None
        )
        eval_results.append(r)

        cm_path = os.path.join(results_dir, f"cm_{name.lower()}.png")
        plot_confusion_matrix(
            y_test, preds, class_names, name,
            save_path=cm_path
        )

    # ── Step 4: Comparison table ──
    compare_models(
        eval_results,
        save_path=os.path.join(results_dir, "model_comparison.csv"),
    )

    print(f"\n✓ Results saved → {results_dir}/")


if __name__ == "__main__":
    main()