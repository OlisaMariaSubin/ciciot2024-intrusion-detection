"""
create_dummy_data.py
====================
Generates fake CSVs to test the pipeline before real data arrives.
Saved in data/external/ — not committed to git (data/ is in .gitignore).

Run with:
    python data/external/create_dummy_data.py

Author: Fathima — ML & Integration Lead
Days 1-3 task: pipeline skeleton testing
"""

import numpy as np
import pandas as pd
import os

# ── 85 feature names — update this list once Olisa pushes feature_dictionary.csv ──
FEATURES_85 = [
    "Flow Duration", "Flow IAT Mean", "Flow IAT Std",
    "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std",
    "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std",
    "Bwd IAT Max", "Bwd IAT Min",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min",
    "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min",
    "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "Min Packet Length", "Max Packet Length",
    "Flow Bytes/s", "Flow Packets/s",
    "Fwd Packets/s", "Bwd Packets/s",
    "Fwd Header Length", "Bwd Header Length",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "CWE Flag Count", "ECE Flag Count",
    "Fwd PSH Flags", "Bwd PSH Flags",
    "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets", "Subflow Fwd Bytes",
    "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Init Fwd Win Bytes", "Init Bwd Win Bytes",
    "Fwd Act Data Pkts", "Fwd Seg Size Min",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
    "Stream Packet Count 1s", "Stream Packet Count 5s",
    "Stream Packet Count 30s", "Stream Packet Count 60s",
    "Channel Packet Count 1s", "Channel Packet Count 5s",
    "Channel Packet Count 30s", "Channel Packet Count 60s",
    "Jitter Mean 1s", "Jitter Mean 5s",
    "Jitter Mean 30s", "Jitter Mean 60s",
    "Protocol Type",
]

assert len(FEATURES_85) == 85, f"Expected 85, got {len(FEATURES_85)}"

# ── Dataset configs: name, labels, rows, how many features will be missing ──
DATASETS = {
    "dummy_ciciot2024": {
        "labels": ["BENIGN", "DDOS", "DOS", "MIRAI",
                   "RECON", "BRUTEFORCE", "SPOOFING", "WEB_ATTACK"],
        "n": 8000, "missing": 0.0,
    },
    "dummy_iot23": {
        "labels": ["BENIGN", "MIRAI", "BOTNET", "RECON", "DDOS"],
        "n": 5000, "missing": 0.15,
    },
    "dummy_nbaiot": {
        "labels": ["BENIGN", "MIRAI", "BOTNET"],
        "n": 4000, "missing": 0.20,
    },
    "dummy_toniot": {
        "labels": ["BENIGN", "RANSOMWARE", "BACKDOOR",
                   "DOS", "DDOS", "WEB_ATTACK", "SPOOFING", "RECON"],
        "n": 5000, "missing": 0.10,
    },
    "dummy_botiot": {
        "labels": ["BENIGN", "DDOS", "DOS", "RECON", "BOTNET"],
        "n": 5000, "missing": 0.12,
    },
}


def make_dummy_df(name, labels, n, missing_ratio, seed=42):
    np.random.seed(seed)
    data = {}

    for feat in FEATURES_85:
        if "Flag" in feat:
            v = np.random.randint(0, 2, n).astype(float)
        elif "Packets" in feat and "Length" not in feat:
            v = np.abs(np.random.exponential(20, n))
        elif "Bytes" in feat or "Length" in feat:
            v = np.abs(np.random.exponential(500, n))
        elif "Duration" in feat or "IAT" in feat:
            v = np.abs(np.random.exponential(1e6, n))
        elif "Rate" in feat or "/s" in feat:
            v = np.abs(np.random.exponential(1000, n))
        elif "Active" in feat or "Idle" in feat:
            v = np.abs(np.random.exponential(5e5, n))
        elif "Stream" in feat or "Channel" in feat:
            v = np.abs(np.random.exponential(100, n))
        elif "Jitter" in feat:
            v = np.abs(np.random.exponential(300, n))
        elif "Protocol" in feat:
            v = np.random.choice([1, 6, 17], n).astype(float)
        else:
            v = np.abs(np.random.normal(10, 5, n))

        # Simulate missing features (some datasets won't have all 85)
        if missing_ratio > 0 and np.random.random() < missing_ratio:
            mask = np.random.random(n) < 0.3
            v = v.astype(float)
            v[mask] = np.nan

        data[feat] = v

    df = pd.DataFrame(data)

    # Realistic label imbalance
    weights = []
    for lbl in labels:
        if lbl == "BENIGN":
            weights.append(10)
        elif lbl in ["DDOS", "DOS"]:
            weights.append(8)
        elif lbl == "MIRAI":
            weights.append(5)
        else:
            weights.append(2)

    probs = [w / sum(weights) for w in weights]
    df["Label"] = np.random.choice(labels, n, p=probs)
    df["source_dataset"] = name
    return df


def main():
    out_dir = os.path.dirname(os.path.abspath(__file__))
    print(f"\nGenerating dummy datasets → {out_dir}")
    print(f"Feature count: {len(FEATURES_85)}\n")

    for name, cfg in DATASETS.items():
        df = make_dummy_df(name, cfg["labels"], cfg["n"], cfg["missing"])
        path = os.path.join(out_dir, f"{name}.csv")
        df.to_csv(path, index=False)
        nans = df[FEATURES_85].isnull().sum().sum()
        print(f"  {name}")
        print(f"    Rows    : {len(df):,}")
        print(f"    Classes : {sorted(df['Label'].unique())}")
        print(f"    NaNs    : {nans:,}")
        print(f"    Saved   : {path}")
        print()

    print("Done. Now run:")
    print("  python run_pipeline.py --mode test")


if __name__ == "__main__":
    main()