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
# THE 85 FEATURES — loaded directly from Olisa's feature dictionary
# This is the single source of truth. If Olisa updates the CSV,
# this list updates automatically next time the pipeline runs —
# no manual syncing, no risk of silent drift between her file and
# this code (this is exactly the kind of mismatch that caused real
# bugs earlier: the placeholder-list mismatch and the stream_jitter
# naming swap both happened because the list lived in two places).
# ══════════════════════════════════════════════════════════════

def load_feature_list(
    dictionary_path: str = "docs/feature_dictionary_85.csv",
) -> list:
    """
    Reads the official 85-feature list from Olisa's feature
    dictionary CSV. Expects a CSV with a 'Feature' column
    (the actual confirmed format — verified Day 1-3).

    Raises a clear error if the file is missing or doesn't
    contain exactly 85 features, rather than silently proceeding
    with a wrong list.
    """
    if not os.path.exists(dictionary_path):
        raise FileNotFoundError(
            f"Feature dictionary not found at '{dictionary_path}'. "
            f"This file is required — the pipeline no longer uses a "
            f"hardcoded feature list. Make sure docs/feature_dictionary_85.csv "
            f"exists in your project (pull it from Olisa's branch if missing)."
        )

    dict_df = pd.read_csv(dictionary_path, encoding="utf-8-sig")
    dict_df.columns = dict_df.columns.str.strip()

    if "Feature" not in dict_df.columns:
        raise ValueError(
            f"'{dictionary_path}' does not have a 'Feature' column. "
            f"Found columns: {list(dict_df.columns)}. "
            f"Check if Olisa changed the dictionary's format."
        )

    features = dict_df["Feature"].str.strip().tolist()

    if len(features) != 85:
        raise ValueError(
            f"Expected exactly 85 features in '{dictionary_path}', "
            f"found {len(features)}. Olisa's dictionary may have changed — "
            f"verify before proceeding."
        )

    return features


FEATURES_85 = load_feature_list()


# ══════════════════════════════════════════════════════════════
# ══════════════════════════════════════════════════════════════
# ══════════════════════════════════════════════════════════════
# LABEL TAXONOMY
# ⚠️ STATUS: DRAFT — verified against team docs as of Day 1-3 check.
#
# Confirmed sources checked (Day 1-3):
#   - docs/botiot_notes.md (Sankhana's branch) -> category names only
#   - docs/toniot_notes.md (Sankhana's branch) -> category names only
#   - src/converters/botiot_converter.py (Donita's branch) -> NO label
#     handling implemented yet, only renames Source_IP/Dest_IP/Port/Protocol
#   - src/converters/toniot_converter.py (Donita's branch) -> same, NO
#     label handling implemented yet
#
# CONCLUSION: No exact Label-column string values exist anywhere in the
# repo yet for ANY dataset (IoT-23, N-BaIoT, ToN-IoT, BoT-IoT). Sankhana
# and Donita are still in the mapping/planning phase (Days 1-3 of the
# 12-day plan = "map feature spaces", not yet "convert"). Category-level
# names below come from prose notes files, NOT verified CSV columns.
#
# DO NOT treat this dictionary as final. Re-verify once:
#   1. Sankhana/Donita push actual converter scripts with label logic
#   2. Any real converted CSV exists with a populated Label column
#
# Until then: any label string not in this dict becomes "UNKNOWN_ATTACK"
# and PRINTS A WARNING in harmonise_labels(). Watch console output
# carefully once real teammate data arrives in data/raw/.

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
    "C&C": "BOTNET", "BOTNET": "BOTNET","Malware": "BOTNET",

    # Reconnaissance
    "Recon-PortScan": "RECON", "Recon-OSScan": "RECON",
    "Recon-HostDiscovery": "RECON", "Recon-PingSweep": "RECON",
    "Recon-VulnerabilityScan": "RECON", "scanning": "RECON",
    "PartOfAHorizontalPortScan": "RECON", "RECON": "RECON",
    "Reconnaissance": "RECON","Scan": "RECON","Intrusion": "RECON",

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
    "Injection": "WEB_ATTACK",

    # Ransomware (ToN-IoT)
    "ransomware": "RANSOMWARE", "RANSOMWARE": "RANSOMWARE",
    # Backdoor (ToN-IoT, BoT-IoT, and CICIoT2024 PCAP filename style)
    "backdoor": "BACKDOOR", "BACKDOOR": "BACKDOOR",
    "backdoor_malware": "BACKDOOR", "Backdoor_Malware": "BACKDOOR",
    # BoT-IoT specific
    "Data Exfiltration": "BOTNET",
    "Keylogging": "BOTNET",
    "Theft": "BOTNET",
    "Service Detection": "RECON",
    "OS Fingerprinting": "RECON",

    # Sankhana's IoT-23 fallback catch-all
    "Other": "UNKNOWN_ATTACK",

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

def load_haneen_cicio2024_csv(filepath):
    """
    Loader for Haneen's CICIoT2024 extraction output.

    UPDATE (post Haneen fix, confirmed working):
    Her CSV now correctly includes:
      - stream_jitter_{10,30,60}_{sum,mean,var} naming matching
        Olisa's dictionary exactly (verified by direct inspection)
      - A real Label column derived from source PCAP filename
        (e.g. "DictionaryBruteForce", "backdoor_malware")

    This function now only needs to drop the identifier columns
    (stream, src_ip, dst_ip, src_mac, dst_mac) that aren't part
    of the official 85 features.
    """
    df = load_dataset(filepath)

    id_cols = ["stream", "src_ip", "dst_ip", "src_mac", "dst_mac"]
    cols_to_drop = [c for c in id_cols if c in df.columns]
    if cols_to_drop:
        df = df.drop(columns=cols_to_drop)
        print(f"    Dropped identifier columns: {cols_to_drop}")

    return df

def load_sankhana_iot23_csv(filepath):
    """
    Loader for Sankhana's IoT-23 unified CSV.

    Known issues (documented Day 7 verification):
    - Label column is named 'attack_type' not 'Label' — renamed here
    - 'iot23_label' and 'detailed_label' are kept as reference but
      dropped before pipeline processing
    - Negative inter_arrival_time values exist (timestamp ordering
      issue in source extraction) — handled by outlier clipping in
      clean_dataset()
    - src_ip_mac_*, ttl, tcp_window_size, payload_entropy, tls_server,
      dns_len_* are structurally empty (IoT-23 is Zeek conn.log format,
      no raw packet header access)
    """
    df = load_dataset(filepath)

    # Rename the actual label column to the pipeline's expected name
    if "attack_type" in df.columns:
        df = df.rename(columns={"attack_type": "Label"})
        print(f"    Renamed 'attack_type' -> 'Label'")

    # Drop the extra IoT-23-specific label columns
    cols_to_drop = [c for c in ["iot23_label", "detailed_label"]
                    if c in df.columns]
    if cols_to_drop:
        df = df.drop(columns=cols_to_drop)
        print(f"    Dropped extra label columns: {cols_to_drop}")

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
    """
    Cleans one dataset. Categorical columns are identified and
    imputed (most-frequent strategy) but LEFT AS STRINGS here.
    They are NOT label-encoded in this function, because encoding
    per-dataset independently would assign different integers to
    the same category across different source datasets once merged
    (e.g. "GET" -> 0 in dataset A, "GET" -> 2 in dataset B).
    Encoding happens ONCE, consistently, after all datasets are merged
    — see encode_categorical_features() and run_full_pipeline().
    """
    df = df.copy()
    n0 = len(df)
    print(f"\n  Cleaning {name}...")

    # Add missing feature columns as NaN
    for col in FEATURES_85:
        if col not in df.columns:
            df[col] = np.nan

    keep_extra = [c for c in ["Label", "source_dataset", "original_label"]
                  if c in df.columns]
    df = df[FEATURES_85 + keep_extra]

    # ── Known categorical features (from Olisa's feature dictionary) ──
    # These are checked FIRST, before ratio-based detection, because
    # ratio-based detection cannot distinguish numeric-vs-categorical
    # for all-NaN columns (there's no data to compute a ratio from, so
    # it previously defaulted everything to "numeric" — silently wrong
    # for genuinely categorical fields like http_request_method when
    # they happen to be empty in a particular dataset/PCAP).
    KNOWN_CATEGORICAL_FEATURES = {
        "http_request_method", "dns_query_type",
        "highest_layer", "tls_server",
    }

    # ── Detect numeric vs categorical columns ──
    numeric_cols = []
    categorical_cols = []
    print(f"    Column type detection:")
    for col in FEATURES_85:
        # Known categorical columns are trusted directly, regardless
        # of how much real data exists to infer from.
        if col in KNOWN_CATEGORICAL_FEATURES:
            categorical_cols.append(col)
            non_null = df[col].notna().sum()
            print(f"      {col:<40} known-categorical "
                  f"({non_null}/{len(df)} non-null)  -> CATEGORICAL")
            continue

        converted = pd.to_numeric(df[col], errors="coerce")
        non_null_original = df[col].notna().sum()
        non_null_converted = converted.notna().sum()

        if non_null_original == 0:
            ratio = 1.0  # all-NaN column with no known type -> default numeric
        else:
            ratio = non_null_converted / non_null_original

        if ratio < 0.5:
            categorical_cols.append(col)
            print(f"      {col:<40} ratio={ratio:.2f}  -> CATEGORICAL")
        else:
            df[col] = converted
            numeric_cols.append(col)
            if ratio < 0.99:
                print(f"      {col:<40} ratio={ratio:.2f}  -> NUMERIC (partial conversion, check this)")


    if categorical_cols:
        print(f"\n    Categorical columns found ({len(categorical_cols)}): {categorical_cols}")

    # ── Replace infinite values (numeric columns only) ──
    # ── Replace infinite values (numeric columns only) ──
    if numeric_cols:
        inf_n = np.isinf(df[numeric_cols].values).sum()
        if inf_n > 0:
            print(f"    Replacing {inf_n:,} infinite values with NaN")
            df[numeric_cols] = df[numeric_cols].replace([np.inf, -np.inf], np.nan)

    # ── Features where 0 is a semantically safe fill for "entirely absent" ──
    ZERO_SAFE_FEATURES = {
        "dns_len_qry", "dns_len_ans", "dns_interval",
        "http_content_len", "icmp_data_size",
        "stream_10_count", "stream_30_count", "stream_60_count",
        "src_ip_10_count", "src_ip_30_count", "src_ip_60_count",
        "src_ip_mac_10_count", "src_ip_mac_30_count", "src_ip_mac_60_count",
        "channel_10_count", "channel_30_count", "channel_60_count",
        "l3_ip_dst_count",
    }

    # ── Handle all-NaN numeric columns FIRST ──
    all_nan_cols = [c for c in numeric_cols if df[c].isnull().all()]
    if all_nan_cols:
        zero_fill_cols = [c for c in all_nan_cols if c in ZERO_SAFE_FEATURES]
        risky_cols = [c for c in all_nan_cols if c not in ZERO_SAFE_FEATURES]

        if zero_fill_cols:
            print(f"    Filling {len(zero_fill_cols)} fully-empty numeric "
                  f"column(s) with 0 (count/length feature, traffic absent — "
                  f"dataset: {name}): {zero_fill_cols}")
            df[zero_fill_cols] = 0.0

        if risky_cols:
            print(f"    WARNING: {len(risky_cols)} fully-empty column(s) "
                  f"NOT in the known-safe zero-fill list — zero-filling "
                  f"anyway but this needs manual review "
                  f"(dataset: {name}): {risky_cols}")
            df[risky_cols] = 0.0

    # ── Impute remaining numeric NaN with median ──
    partial_nan_cols = [c for c in numeric_cols
                        if c not in all_nan_cols and df[c].isnull().any()]
    if partial_nan_cols:
        nan_n_numeric = df[partial_nan_cols].isnull().sum().sum()
        print(f"    Imputing {nan_n_numeric:,} NaN values "
              f"(numeric, median strategy, {len(partial_nan_cols)} column(s))")
        imp = SimpleImputer(strategy="median")
        df[partial_nan_cols] = imp.fit_transform(df[partial_nan_cols])

    # ── Impute categorical NaN with most-frequent. DO NOT encode here. ──

    all_nan_cat_cols = []
    if categorical_cols:
        all_nan_cat_cols = [c for c in categorical_cols if df[c].isnull().all()]
        if all_nan_cat_cols:
            print(f"    Filling {len(all_nan_cat_cols)} fully-empty categorical "
                  f"column(s) with 'NOT_OBSERVED' (dataset: {name}): {all_nan_cat_cols}")
            df[all_nan_cat_cols] = "NOT_OBSERVED"

        partial_nan_cat_cols = [c for c in categorical_cols
                                if c not in all_nan_cat_cols and df[c].isnull().any()]
        if partial_nan_cat_cols:
            nan_n_cat = df[partial_nan_cat_cols].isnull().sum().sum()
            print(f"    Imputing {nan_n_cat:,} NaN values "
                  f"(categorical, most-frequent strategy, "
                  f"{len(partial_nan_cat_cols)} column(s))")
            imp_cat = SimpleImputer(strategy="most_frequent")
            df[partial_nan_cat_cols] = imp_cat.fit_transform(df[partial_nan_cat_cols])

        # Keep as strings — encoding happens later, after merge.
        for col in categorical_cols:
            df[col] = df[col].astype(str)

    # Remove duplicates
    df.drop_duplicates(subset=FEATURES_85, inplace=True)
    removed = n0 - len(df)
    if removed > 0:
        print(f"    Removed {removed:,} duplicate rows")

    # Clip outliers — numeric columns only
    for col in numeric_cols:
        lo = df[col].quantile(0.001)
        hi = df[col].quantile(0.999)
        df[col] = df[col].clip(lo, hi)

    print(f"    Final: {len(df):,} rows  "
          f"({len(numeric_cols)} numeric, {len(categorical_cols)} categorical)")

    forced_fill_info = {
        "dataset": name,
        "force_filled_numeric": all_nan_cols,
        "force_filled_categorical": all_nan_cat_cols,
    }

    return df, categorical_cols, forced_fill_info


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




def encode_categorical_features(df, categorical_cols):
    """
    Encodes categorical feature columns to integers ONCE,
    on the full merged dataset. This guarantees the same category
    string maps to the same integer everywhere, regardless of which
    source dataset it originally came from.

    Parameters
    ----------
    df               : the MERGED DataFrame (all datasets combined)
    categorical_cols : list of column names that are categorical
                       (collected from all datasets during cleaning)

    Returns
    -------
    df       : DataFrame with categorical columns now integer-encoded
    encoders : dict {column_name: fitted LabelEncoder}
               Save these — you'll need them later if you ever want
               to decode a prediction back to "GET"/"POST" etc.
    """
    if not categorical_cols:
        return df, {}

    df = df.copy()
    encoders = {}

    print(f"\n  Encoding {len(categorical_cols)} categorical feature(s) "
          f"consistently across the merged dataset:")

    for col in categorical_cols:
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col].astype(str))
        encoders[col] = le
        print(f"    {col:<40} -> {len(le.classes_)} unique categories: "
              f"{list(le.classes_)[:5]}{'...' if len(le.classes_) > 5 else ''}")

    return df, encoders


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

    raw = load_all_datasets(data_dir)
    if not raw:
        raise RuntimeError(f"No CSV files in {data_dir}")

    print("\n[STEP 2: SCHEMA VALIDATION]")
    reports = {n: validate_schema(df, n) for n, df in raw.items()}

    print("\n[STEP 3: LABEL HARMONISATION]")
    harmonised = {n: harmonise_labels(df, n) for n, df in raw.items()}

    print("\n[STEP 4: CLEANING]")
    cleaned = {}
    all_categorical_cols = set()
    all_forced_fill_reports = []
    for n, df in harmonised.items():
        cleaned_df, cat_cols, fill_info = clean_dataset(df, n)
        cleaned[n] = cleaned_df
        all_categorical_cols.update(cat_cols)
        all_forced_fill_reports.append(fill_info)
    all_categorical_cols = sorted(all_categorical_cols)

    feature_fill_map = {}
    for report in all_forced_fill_reports:
        for feat in report["force_filled_numeric"] + report["force_filled_categorical"]:
            feature_fill_map.setdefault(feat, []).append(report["dataset"])

    if feature_fill_map:
        print(f"\n  CROSS-DATASET VISIBILITY CHECK:")
        print(f"  These features were force-filled (all-NaN) in some datasets.")
        print(f"  If other datasets have REAL values for these, the merged")
        print(f"  column mixes forced and genuine values indistinguishably:")
        for feat, datasets_list in feature_fill_map.items():
            print(f"    {feat:<30} force-filled in: {datasets_list}")

    print("\n[STEP 5: MERGING]")
    merged = merge_datasets(cleaned)

    print("\n[STEP 5b: CATEGORICAL ENCODING (post-merge, consistent)]")
    merged, categorical_encoders = encode_categorical_features(
        merged, all_categorical_cols
    )

    merged_path = os.path.join(output_dir, "merged_dataset.csv")
    merged.to_csv(merged_path, index=False)
    print(f"\n  Saved merged CSV -> {merged_path}")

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
    print(f"  Rows                : {len(merged):,}")
    print(f"  Features            : {len(FEATURES_85)}")
    print(f"  Categorical features: {len(all_categorical_cols)} {all_categorical_cols}")
    print(f"  Classes             : {len(class_names)}")
    print(f"  Train/Val/Test      : "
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
        "categorical_encoders": categorical_encoders,
        "categorical_columns": all_categorical_cols,
    }