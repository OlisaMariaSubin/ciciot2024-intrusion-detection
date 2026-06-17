"""
train_models.py
===============
Trains RF, XGBoost, LightGBM, MLP.
Tree models use unscaled data.
MLP must use scaled data.

Author: Fathima — ML & Integration Lead
"""

import os
import time
import joblib
import numpy as np
import warnings
warnings.filterwarnings("ignore")

from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier


def train_random_forest(X_train, y_train, X_val, y_val,
                        n_estimators=200, save_path=None):
    print("\n" + "-"*50)
    print("TRAINING: Random Forest")
    print(f"  Trees: {n_estimators}  |  class_weight: balanced")
    t = time.time()

    model = RandomForestClassifier(
        n_estimators=n_estimators,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    model.fit(X_train, y_train)
    elapsed = time.time() - t

    val_acc = (model.predict(X_val) == y_val).mean()
    print(f"  Time: {elapsed:.1f}s  |  Val accuracy: {val_acc:.4f}")

    if save_path:
        joblib.dump(model, save_path)
        print(f"  Saved → {save_path}")

    return {"model": model, "val_accuracy": val_acc,
            "train_time_seconds": elapsed,
            "feature_importances": model.feature_importances_,
            "model_name": "RandomForest"}


def train_xgboost(X_train, y_train, X_val, y_val,
                  n_estimators=300, save_path=None):
    print("\n" + "-"*50)
    print("TRAINING: XGBoost")
    n_cls = len(np.unique(y_train))
    t = time.time()

    # NOTE: use_label_encoder removed in XGBoost 1.6+
    # early_stopping_rounds goes in constructor (XGBoost 2.0+)
    model = XGBClassifier(
        n_estimators=n_estimators,
        learning_rate=0.1,
        max_depth=6,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob" if n_cls > 2 else "binary:logistic",
        num_class=n_cls if n_cls > 2 else None,
        eval_metric="mlogloss" if n_cls > 2 else "logloss",
        early_stopping_rounds=20,
        random_state=42,
        n_jobs=-1,
        verbosity=0,
    )
    model.fit(
        X_train, y_train,
        eval_set=[(X_val, y_val)],
        verbose=False,
    )
    elapsed = time.time() - t

    val_acc = (model.predict(X_val) == y_val).mean()
    print(f"  Time: {elapsed:.1f}s  |  Best iter: {model.best_iteration}"
          f"  |  Val accuracy: {val_acc:.4f}")

    if save_path:
        joblib.dump(model, save_path)
        print(f"  Saved → {save_path}")

    return {"model": model, "val_accuracy": val_acc,
            "train_time_seconds": elapsed,
            "feature_importances": model.feature_importances_,
            "model_name": "XGBoost"}


def train_lightgbm(X_train, y_train, X_val, y_val,
                   n_estimators=300, save_path=None):
    print("\n" + "-"*50)
    print("TRAINING: LightGBM")
    t = time.time()

    model = LGBMClassifier(
        n_estimators=n_estimators,
        learning_rate=0.05,
        num_leaves=63,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
        verbose=-1,
    )
    model.fit(
        X_train, y_train,
        eval_set=[(X_val, y_val)],
    )
    elapsed = time.time() - t

    val_acc = (model.predict(X_val) == y_val).mean()
    print(f"  Time: {elapsed:.1f}s  |  Val accuracy: {val_acc:.4f}")

    if save_path:
        joblib.dump(model, save_path)
        print(f"  Saved → {save_path}")

    return {"model": model, "val_accuracy": val_acc,
            "train_time_seconds": elapsed,
            "feature_importances": model.feature_importances_,
            "model_name": "LightGBM"}


def train_mlp(X_train_scaled, y_train, X_val_scaled, y_val,
              save_path=None):
    print("\n" + "-"*50)
    print("TRAINING: MLP Neural Network")
    print("  Architecture: 85 → 256 → 128 → 64 → N_classes")
    print("  NOTE: Using SCALED data (required for neural networks)")
    t = time.time()

    model = MLPClassifier(
        hidden_layer_sizes=(256, 128, 64),
        activation="relu",
        solver="adam",
        alpha=0.0001,
        learning_rate_init=0.001,
        max_iter=100,
        early_stopping=True,
        validation_fraction=0.1,
        n_iter_no_change=10,
        random_state=42,
        verbose=False,
    )
    model.fit(X_train_scaled, y_train)
    elapsed = time.time() - t

    val_acc = (model.predict(X_val_scaled) == y_val).mean()
    print(f"  Time: {elapsed:.1f}s  |  Epochs: {model.n_iter_}"
          f"  |  Val accuracy: {val_acc:.4f}")

    if save_path:
        joblib.dump(model, save_path)
        print(f"  Saved → {save_path}")

    return {"model": model, "val_accuracy": val_acc,
            "train_time_seconds": elapsed,
            "model_name": "MLP"}


def train_all_models(pipeline_output, models_dir):
    os.makedirs(models_dir, exist_ok=True)

    Xtr  = pipeline_output["X_train"]
    Xv   = pipeline_output["X_val"]
    Xtrs = pipeline_output["X_train_scaled"]
    Xvs  = pipeline_output["X_val_scaled"]
    ytr  = pipeline_output["y_train"]
    yv   = pipeline_output["y_val"]

    results = {}
    results["RandomForest"] = train_random_forest(
        Xtr, ytr, Xv, yv,
        save_path=os.path.join(models_dir, "random_forest.joblib"))
    results["XGBoost"] = train_xgboost(
        Xtr, ytr, Xv, yv,
        save_path=os.path.join(models_dir, "xgboost.joblib"))
    results["LightGBM"] = train_lightgbm(
        Xtr, ytr, Xv, yv,
        save_path=os.path.join(models_dir, "lightgbm.joblib"))
    results["MLP"] = train_mlp(
        Xtrs, ytr, Xvs, yv,
        save_path=os.path.join(models_dir, "mlp.joblib"))

    return results