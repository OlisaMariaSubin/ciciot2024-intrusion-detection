"""
metrics.py
==========
Evaluation functions: accuracy, F1, confusion matrix, comparison table.
Author: Fathima — ML & Integration Lead
"""

import os
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, classification_report, confusion_matrix,
)


def evaluate_model(model_name, y_true, y_pred,
                   class_names, train_time=None):
    acc      = accuracy_score(y_true, y_pred)
    p_mac    = precision_score(y_true, y_pred, average="macro",    zero_division=0)
    r_mac    = recall_score   (y_true, y_pred, average="macro",    zero_division=0)
    f1_mac   = f1_score       (y_true, y_pred, average="macro",    zero_division=0)
    f1_wt    = f1_score       (y_true, y_pred, average="weighted", zero_division=0)

    print(f"\n{'─'*55}")
    print(f"RESULTS — {model_name}")
    print(f"{'─'*55}")
    print(f"  Accuracy          : {acc:.4f}  ({acc*100:.2f}%)")
    print(f"  Precision (macro) : {p_mac:.4f}")
    print(f"  Recall    (macro) : {r_mac:.4f}")
    print(f"  F1        (macro) : {f1_mac:.4f}  ← PRIMARY METRIC")
    print(f"  F1     (weighted) : {f1_wt:.4f}")
    if train_time:
        print(f"  Train time        : {train_time:.1f}s")
    print()
    print(classification_report(
        y_true, y_pred,
        target_names=class_names,
        zero_division=0, digits=4))

    return {
        "model": model_name,
        "accuracy": acc,
        "precision_macro": p_mac,
        "recall_macro": r_mac,
        "f1_macro": f1_mac,
        "f1_weighted": f1_wt,
        "train_time": train_time,
        "y_true": y_true,
        "y_pred": y_pred,
    }


def plot_confusion_matrix(y_true, y_pred, class_names,
                          model_name, save_path=None):
    cm      = confusion_matrix(y_true, y_pred)
    cm_norm = cm.astype(float) / (cm.sum(axis=1, keepdims=True) + 1e-10)

    fig, axes = plt.subplots(1, 2, figsize=(16, 7))
    for ax, data, fmt, title in zip(
        axes,
        [cm,      cm_norm],
        ["d",     ".2f"],
        [f"{model_name} — Raw Counts",
         f"{model_name} — Normalised (per-class recall)"],
    ):
        sns.heatmap(data, annot=True, fmt=fmt,
                    xticklabels=class_names,
                    yticklabels=class_names,
                    cmap="Blues", ax=ax)
        ax.set_title(title)
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")
        ax.tick_params(axis="x", rotation=45)

    plt.tight_layout()
    if save_path:
        plt.savefig(save_path, dpi=150, bbox_inches="tight")
        print(f"  Saved → {save_path}")
    plt.show()


def compare_models(results, save_path=None):
    rows = [{
        "Model":             r["model"],
        "Accuracy":          f"{r['accuracy']:.4f}",
        "Precision (Macro)": f"{r['precision_macro']:.4f}",
        "Recall (Macro)":    f"{r['recall_macro']:.4f}",
        "F1 (Macro)":        f"{r['f1_macro']:.4f}",
        "F1 (Weighted)":     f"{r['f1_weighted']:.4f}",
        "Train Time (s)":    (f"{r['train_time']:.1f}"
                              if r.get("train_time") else "—"),
    } for r in results]

    df = pd.DataFrame(rows)
    print("\n" + "="*75)
    print("MODEL COMPARISON TABLE")
    print("="*75)
    print(df.to_string(index=False))
    print("="*75)

    if save_path:
        df.to_csv(save_path, index=False)
        print(f"  Saved → {save_path}")
    return df