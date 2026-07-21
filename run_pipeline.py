"""
run_pipeline.py
===============
Master script — runs full pipeline end to end.

Usage:
  python run_pipeline.py --mode test    ← Days 1-3 (dummy data)
  python run_pipeline.py --mode full    ← Day 8+ (real teammate data)

Author: Fathima — ML & Integration Lead
"""

import os
import sys
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.data_preprocessing.pipeline import run_full_pipeline
from src.modeling.train_models import train_all_models
from src.evaluation.metrics import (
    evaluate_model, compare_models, plot_confusion_matrix
)


def main(mode):
    root = os.path.dirname(os.path.abspath(__file__))

    if mode == "test":
        data_dir = os.path.join(root, "data", "external")
        print("\n" + "★"*55)
        print("  TEST MODE — using dummy data from data/external/")
        print("  Validates pipeline before real data arrives.")
        print("★"*55)
    else:
        data_dir = os.path.join(root, "data", "raw")
        print("\n" + "★"*55)
        print("  FULL MODE — using real teammate data from data/raw/")
        print("★"*55)

    output_dir  = os.path.join(root, "data", "processed")
    models_dir  = os.path.join(root, "models_saved")
    results_dir = os.path.join(root, "results")
    os.makedirs(results_dir, exist_ok=True)

    # ── 1. Preprocess ────────────────────────────────────────
    out = run_full_pipeline(
        data_dir=data_dir,
        output_dir=output_dir,
    )

    class_names = out["class_names"]
    X_test      = out["X_test"]
    X_test_s    = out["X_test_scaled"]
    y_test      = out["y_test"]

    # ── 2. Train all models ───────────────────────────────────
    print("\n\n" + "="*55)
    print("TRAINING ALL MODELS")
    print("="*55)
    train_res = train_all_models(out, models_dir)

    # ── 3. Evaluate on test set ───────────────────────────────
    print("\n\n" + "="*55)
    print("EVALUATION ON HELD-OUT TEST SET")
    print("="*55)
    eval_results = []

    # Tree models — use unscaled test data
    for name in ["RandomForest", "XGBoost", "LightGBM"]:
        tr    = train_res[name]
        preds = tr["model"].predict(X_test)
        r     = evaluate_model(name, y_test, preds, class_names,
                               train_time=tr["train_time_seconds"])
        eval_results.append(r)

        cm_path = os.path.join(results_dir, f"cm_{name.lower()}.png")
        plot_confusion_matrix(y_test, preds, class_names, name,
                              save_path=cm_path)

    # MLP — must use scaled test data
    tr_mlp    = train_res["MLP"]
    preds_mlp = tr_mlp["model"].predict(X_test_s)
    r_mlp     = evaluate_model("MLP", y_test, preds_mlp, class_names,
                               train_time=tr_mlp["train_time_seconds"])
    eval_results.append(r_mlp)
    plot_confusion_matrix(y_test, preds_mlp, class_names, "MLP",
                          save_path=os.path.join(results_dir, "cm_mlp.png"))

    # ── 4. Final comparison ───────────────────────────────────
    compare_models(
        eval_results,
        save_path=os.path.join(results_dir, "model_comparison.csv"),
    )

    print(f"\n✓ Results saved → {results_dir}")
    print(f"✓ Models saved  → {models_dir}")
    print(f"✓ Merged CSV    → {output_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["test", "full"], default="test")
    args = parser.parse_args()
    main(args.mode)