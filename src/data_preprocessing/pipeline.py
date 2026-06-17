"""
pipeline.py
===========
Core preprocessing pipeline for unified IoT attack detection.

Steps:
  1. Load all CSVs from a folder
  2. Validate schema (check all 85 features present)
  3. Harmonise labels (map all dataset labels to unified taxonomy)
  4. Clean (handle NaN, inf, duplicates, outliers)
  5. Merge all datasets into one
  6. Encode labels (string → integer)
  7. Split (stratified train/val/test)
  8. Scale features (StandardScaler for MLP)

Author: Fathima — ML & Integration Lead
"""

import os
import warnings
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.impute import SimpleImputer

warnings.filterwarnings("ignore")


# ══════════════════════════════════════════════════════════════
# THE 85 FEATURES — single source of truth
# UPDATE THIS LIST once Olisa finalises docs/feature_dictionary.csv
# ══════════════════════════════════════════════════════════════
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

assert len(FEATURES_85) == 85, f"Expected 85 features, got {len(FEATURES_85)}"


# ══════════════════════════════════════════════════════════════
# LABEL TAXONOMY
# Maps every known dataset label → unified label
# Add new entries here when teammates' labels don't match
# ══════════════════════════════════════════════════════════════
LABEL_TAXONOMY = {
    # Benign
    "Benign": "BENIGN", "benign": "BENIGN", "normal": "BENIGN",
    "Normal": "BENIGN", "BenignTraffic": "BENIGN", "BENIGN": "BENIGN",
    # DDoS
    "DDoS-ICMP_Flood": "DDOS", "DDoS-UDP_Flood": "DDOS",
    "DDoS-TCP_Flood": "DDOS", "DDoS-SYN_Flood": "DDOS",
    "DDoS-HTTP_Flood": "DDOS", "DDoS-PSHACK_Flood": "DDOS",
    "DDoS-RSTFINFlood": "DDOS", "DDoS-SynonymousIP_Flood": "DDOS",
    "DDoS-ACK_Fragmentation": "DDOS", "DDoS-UDP_Fragmentation": "DDOS",
    "DDoS-ICMP_Fragmentation": "DDOS", "DDoS-SlowLoris": "DDOS",
    "ddos": "DDOS", "DDoS": "DDOS", "DDOS": "DDOS",
    "DDoS Attack": "DDOS",
    # DoS
    "DoS-TCP_Flood": "DOS", "DoS-UDP_Flood": "DOS",
    "DoS-SYN_Flood": "DOS", "DoS-HTTP_Flood": "DOS",
    "dos": "DOS", "DoS": "DOS", "DOS": "DOS",
    "DoS Attack": "DOS",
    # Mirai
    "Mirai-udpplain": "MIRAI", "Mirai-greip_flood": "MIRAI",
    "Mirai-greeth_flood": "MIRAI", "Mirai": "MIRAI",
    "mirai_ack": "MIRAI", "mirai_scan": "MIRAI",
    "mirai_udp": "MIRAI", "mirai_syn": "MIRAI",
    "mirai_udpplain": "MIRAI", "Torii": "MIRAI", "MIRAI": "MIRAI",
    # Botnet / BASHLITE
    "bashlite_scan": "BOTNET", "bashlite_udp": "BOTNET",
    "bashlite_tcp": "BOTNET", "bashlite_ack": "BOTNET",
    "bashlite_junk": "BOTNET", "Muhstik": "BOTNET",
    "Okiru": "BOTNET", "Trojan": "BOTNET",
    "C&C": "BOTNET", "BOTNET": "BOTNET",
    # Reconnaissance
    "Recon-PortScan": "RECON", "Recon-OSScan": "RECON",
    "Recon-HostDiscovery": "RECON", "Recon-PingSweep": "RECON",
    "Recon-VulnerabilityScan": "RECON", "scanning": "RECON",
    "PartOfAHorizontalPortScan": "RECON", "RECON": "RECON",
    "Reconnaissance": "RECON",
    # Brute Force
    "BruteForce-Dictionary": "BRUTEFORCE",
    "DictionaryBruteForce": "BRUTEFORCE",
    "password": "BRUTEFORCE", "BRUTEFORCE": "BRUTEFORCE",
    "Brute Force": "BRUTEFORCE",
    # Spoofing
    "Spoofing-ARP": "SPOOFING", "Spoofing-DNS": "SPOOFING",
    "MITM-ArpSpoofing": "SPOOFING", "DNS_Spoofing": "SPOOFING",
    "mitm": "SPOOFING", "SPOOFING": "SPOOFING",
    # Web Attacks
    "Web-XSS": "WEB_ATTACK", "Web-SQLi": "WEB_ATTACK",
    "Web-BrowserHijacking": "WEB_ATTACK",
    "Web-CommandInjection": "WEB_ATTACK",
    "Web-BackdoorMalware": "WEB_ATTACK",
    "Web-UploadingAttack": "WEB_ATTACK",
    "xss": "WEB_ATTACK", "injection": "WEB_ATTACK",
    "XSS": "WEB_ATTACK", "SqlInjection": "WEB_ATTACK",
    "CommandInjection": "WEB_ATTACK",
    "BrowserHijacking": "WEB_ATTACK",
    "Backdoor_Malware": "WEB_ATTACK",
    "Uploading_Attack": "WEB_ATTACK", "WEB_ATTACK": "WEB_ATTACK",
    # Ransomware (ToN-IoT)
    "ransomware": "RANSOMWARE", "RANSOMWARE": "RANSOMWARE",
    # Backdoor (ToN-IoT)
    "backdoor": "BACKDOOR", "BACKDOOR": "BACKDOOR",
    # BoT-IoT specific
    "Data Exfiltration": "BOTNET",
    "Keylogging": "BOTNET",
    "Service Detection": "RECON",
    "OS Fingerprinting": "RECON",
}


# ══════════════════════════════════════════════════════════════
# STEP 1: LOAD
# ══════════════════════════════════════════════════════════════
def load_dataset(filepath):
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: {filepath}")
    print(f"  Loading: {os.path.basename(filepath)}")
    df = pd.read_csv(filepath, encoding="utf-8-sig", low_memory=False)
    df.columns = df.columns.str.strip()
    print(f"    {len(df):,} rows × {len(df.columns)} columns")
    return df


def load_all_datasets(data_dir):
    csv_files = [f for f in os.listdir(data_dir) if f.endswith(".csv")]
    if not csv_files:
        print(f"  No CSV files found in {data_dir}")
        return {}
    print(f"\nLoading {len(csv_files)} file(s) from {data_dir}:")
    datasets = {}
    for fname in sorted(csv_files):
        name = fname.replace(".csv", "")
        datasets[name] = load_dataset(os.path.join(data_dir, fname))
    return datasets


# ══════════════════════════════════════════════════════════════
# STEP 2: VALIDATE SCHEMA
# ══════════════════════════════════════════════════════════════
def validate_schema(df, name):
    existing  = set(df.columns)
    expected  = set(FEATURES_85)
    missing   = sorted(expected - existing)
    extra     = sorted(existing - expected
                       - {"Label", "source_dataset", "original_label"})
    is_valid  = len(missing) == 0

    status = "OK" if is_valid else f"MISSING {len(missing)} FEATURES"
    print(f"\n  [{status}] {name} — {len(df):,} rows")

    if missing:
        print(f"    Missing (will become NaN):")
        for c in missing[:8]:
            print(f"      - {c}")
        if len(missing) > 8:
            print(f"      ... and {len(missing)-8} more")

    if extra:
        print(f"    Extra columns (dropped): {extra[:5]}")

    return {"dataset": name, "rows": len(df),
            "missing": missing, "extra": extra, "is_valid": is_valid}


# ══════════════════════════════════════════════════════════════
# STEP 3: HARMONISE LABELS
# ══════════════════════════════════════════════════════════════
def harmonise_labels(df, name):
    if "Label" not in df.columns:
        raise ValueError(f"'{name}' has no Label column!")

    df = df.copy()
    df["original_label"] = df["Label"].astype(str)

    unique   = df["Label"].unique()
    unmapped = [str(l) for l in unique if str(l) not in LABEL_TAXONOMY]

    if unmapped:
        print(f"\n  !! UNMAPPED LABELS in {name} — add these to LABEL_TAXONOMY !!")
        for u in unmapped:
            print(f"     '{u}'  →  currently maps to UNKNOWN_ATTACK")

    df["Label"] = (df["Label"].astype(str)
                               .map(LABEL_TAXONOMY)
                               .fillna("UNKNOWN_ATTACK"))

    print(f"\n  {name} label distribution after harmonisation:")
    for lbl, cnt in df["Label"].value_counts().items():
        pct = 100 * cnt / len(df)
        print(f"    {lbl:<20} {cnt:>6,}  ({pct:.1f}%)")

    return df


# ══════════════════════════════════════════════════════════════
# STEP 4: CLEAN
# ══════════════════════════════════════════════════════════════
def clean_dataset(df, name):
    df = df.copy()
    n0 = len(df)
    print(f"\n  Cleaning {name}...")

    # Add missing feature columns as NaN
    for col in FEATURES_85:
        if col not in df.columns:
            df[col] = np.nan

    # Keep only what we need
    keep_extra = [c for c in ["Label", "source_dataset", "original_label"]
                  if c in df.columns]
    df = df[FEATURES_85 + keep_extra]

    # Replace inf
    num_cols = df[FEATURES_85].select_dtypes(include=[np.number]).columns.tolist()
    inf_n = np.isinf(df[num_cols].values).sum()
    if inf_n > 0:
        print(f"    Replacing {inf_n:,} infinite values with NaN")
        df[FEATURES_85] = df[FEATURES_85].replace([np.inf, -np.inf], np.nan)

    # Impute NaN
    nan_n = df[FEATURES_85].isnull().sum().sum()
    if nan_n > 0:
        print(f"    Imputing {nan_n:,} NaN values with column median")
        imp = SimpleImputer(strategy="median")
        df[FEATURES_85] = imp.fit_transform(df[FEATURES_85])

    # Remove duplicates
    df.drop_duplicates(subset=FEATURES_85, inplace=True)
    removed = n0 - len(df)
    if removed > 0:
        print(f"    Removed {removed:,} duplicate rows")

    # Clip outliers at 0.1% and 99.9%
    for col in FEATURES_85:
        lo = df[col].quantile(0.001)
        hi = df[col].quantile(0.999)
        df[col] = df[col].clip(lo, hi)

    print(f"    Final: {len(df):,} rows")
    return df


# ══════════════════════════════════════════════════════════════
# STEP 5: MERGE
# ══════════════════════════════════════════════════════════════
def merge_datasets(datasets):
    print(f"\nMerging {len(datasets)} dataset(s)...")
    dfs = []
    for name, df in datasets.items():
        if "source_dataset" not in df.columns:
            df = df.copy()
            df["source_dataset"] = name
        dfs.append(df)
        print(f"  {name:<30} {len(df):>7,} rows  "
              f"{df['Label'].nunique()} classes")

    merged = pd.concat(dfs, axis=0, ignore_index=True)

    print(f"\n  Total: {len(merged):,} rows")
    print(f"  Classes: {merged['Label'].nunique()}")
    print("\n  Full class distribution:")
    for cls, cnt in merged["Label"].value_counts().items():
        pct = 100 * cnt / len(merged)
        bar = "█" * max(1, int(pct / 2))
        print(f"    {cls:<20} {cnt:>7,}  ({pct:5.1f}%)  {bar}")

    return merged


# ══════════════════════════════════════════════════════════════
# STEP 6: ENCODE LABELS
# ══════════════════════════════════════════════════════════════
def encode_labels(df):
    le = LabelEncoder()
    df = df.copy()
    df["Label"] = le.fit_transform(df["Label"].astype(str))
    class_names = list(le.classes_)
    print("\n  Encoded labels:")
    for i, n in enumerate(class_names):
        cnt = (df["Label"] == i).sum()
        print(f"    {i:2d}  {n:<20}  {cnt:,} samples")
    return df, le, class_names


# ══════════════════════════════════════════════════════════════
# STEP 7: SPLIT
# ══════════════════════════════════════════════════════════════
def split_data(df, test_size=0.20, val_size=0.10, random_state=42):
    X = df[FEATURES_85].values
    y = df["Label"].values

    X_tmp, X_test, y_tmp, y_test = train_test_split(
        X, y, test_size=test_size,
        random_state=random_state, stratify=y)

    val_frac = val_size / (1.0 - test_size)
    X_train, X_val, y_train, y_val = train_test_split(
        X_tmp, y_tmp, test_size=val_frac,
        random_state=random_state, stratify=y_tmp)

    print(f"\n  Stratified split:")
    print(f"    Train      : {len(X_train):>8,} rows  (70%)")
    print(f"    Validation : {len(X_val):>8,} rows  (10%)")
    print(f"    Test       : {len(X_test):>8,} rows  (20%)")
    return X_train, X_val, X_test, y_train, y_val, y_test


# ══════════════════════════════════════════════════════════════
# STEP 8: SCALE
# ══════════════════════════════════════════════════════════════
def scale_features(X_train, X_val, X_test):
    scaler      = StandardScaler()
    X_train_s   = scaler.fit_transform(X_train)  # fit ONLY on train
    X_val_s     = scaler.transform(X_val)         # transform val
    X_test_s    = scaler.transform(X_test)        # transform test
    print(f"\n  StandardScaler: fit on {len(X_train):,} training samples")
    print(f"  (val and test transformed using training statistics only)")
    return X_train_s, X_val_s, X_test_s, scaler


# ══════════════════════════════════════════════════════════════
# FULL PIPELINE ORCHESTRATOR
# ══════════════════════════════════════════════════════════════
def run_full_pipeline(data_dir, output_dir,
                      test_size=0.20, val_size=0.10, scale=True):
    os.makedirs(output_dir, exist_ok=True)

    sep = "=" * 60
    print(f"\n{sep}")
    print("UNIFIED IoT ATTACK DETECTION — PREPROCESSING PIPELINE")
    print(sep)

    raw        = load_all_datasets(data_dir)
    if not raw:
        raise RuntimeError(f"No CSV files in {data_dir}")

    print("\n[STEP 2: SCHEMA VALIDATION]")
    reports    = {n: validate_schema(df, n) for n, df in raw.items()}

    print("\n[STEP 3: LABEL HARMONISATION]")
    harmonised = {n: harmonise_labels(df, n) for n, df in raw.items()}

    print("\n[STEP 4: CLEANING]")
    cleaned    = {n: clean_dataset(df, n) for n, df in harmonised.items()}

    print("\n[STEP 5: MERGING]")
    merged     = merge_datasets(cleaned)

    merged_path = os.path.join(output_dir, "merged_dataset.csv")
    merged.to_csv(merged_path, index=False)
    print(f"\n  Saved merged CSV → {merged_path}")

    print("\n[STEP 6: LABEL ENCODING]")
    encoded, le, class_names = encode_labels(merged)

    print("\n[STEP 7: TRAIN/VAL/TEST SPLIT]")
    X_train, X_val, X_test, y_train, y_val, y_test = split_data(
        encoded, test_size, val_size)

    X_train_s = X_val_s = X_test_s = scaler = None
    if scale:
        print("\n[STEP 8: FEATURE SCALING]")
        X_train_s, X_val_s, X_test_s, scaler = scale_features(
            X_train, X_val, X_test)

    print(f"\n{sep}")
    print("PIPELINE COMPLETE")
    print(f"  Rows      : {len(merged):,}")
    print(f"  Features  : {len(FEATURES_85)}")
    print(f"  Classes   : {len(class_names)}")
    print(f"  Train/Val/Test : "
          f"{len(X_train):,} / {len(X_val):,} / {len(X_test):,}")
    print(sep)

    return {
        "X_train": X_train, "X_val": X_val, "X_test": X_test,
        "X_train_scaled": X_train_s if scale else X_train,
        "X_val_scaled":   X_val_s   if scale else X_val,
        "X_test_scaled":  X_test_s  if scale else X_test,
        "y_train": y_train, "y_val": y_val, "y_test": y_test,
        "label_encoder": le, "class_names": class_names,
        "scaler": scaler, "feature_names": FEATURES_85,
        "merged_df": merged, "validation_reports": reports,
    }