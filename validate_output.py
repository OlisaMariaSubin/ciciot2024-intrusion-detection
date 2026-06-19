"""
Day 8 validation script — sanity-checks olisa_85_features_complete.csv
before handing off to Fathima for the team merge.
Run this from inside your repo root.
"""

import pandas as pd

CSV_PATH = "data/csv_outputs/olisa_85_features_complete.csv"

df = pd.read_csv(CSV_PATH)

print("=" * 60)
print("BASIC SHAPE CHECK")
print("=" * 60)
print(f"Rows: {len(df)}")
print(f"Columns: {len(df.columns)} (target: 85 feature columns + identifiers)")
print()

print("=" * 60)
print("FULLY-EMPTY / CONSTANT COLUMNS (expected for some protocols)")
print("=" * 60)
for col in df.columns:
    if df[col].dtype != object:
        if df[col].nunique(dropna=True) <= 1:
            print(f"  {col:30s} -> constant value: {df[col].unique()[:1]}")
    else:
        if df[col].isnull().all():
            print(f"  {col:30s} -> entirely null")
print()
print("These are NOT bugs by default — they usually mean this PCAP")
print("had no traffic of that protocol (e.g. no ICMP, no TLS handshake).")
print("Document each one in your extraction report with one line.")
print()

print("=" * 60)
print("RANGE SANITY CHECKS")
print("=" * 60)
checks = {
    "ttl": (0, 255),
    "payload_entropy": (0, 8),
    "tcp_window_size": (0, 65535),
}
for col, (lo, hi) in checks.items():
    if col in df.columns:
        bad = df[(df[col] < lo) | (df[col] > hi)]
        status = "OK" if len(bad) == 0 else f"FOUND {len(bad)} OUT-OF-RANGE ROWS"
        print(f"  {col:20s} expected [{lo}, {hi}]  -> {status}")
print()

print("=" * 60)
print("MUTUAL EXCLUSIVITY CHECK (l4_tcp vs l4_udp)")
print("=" * 60)
if "l4_tcp" in df.columns and "l4_udp" in df.columns:
    both = df[(df["l4_tcp"] == 1) & (df["l4_udp"] == 1)]
    neither = df[(df["l4_tcp"] == 0) & (df["l4_udp"] == 0)]
    print(f"  Rows marked BOTH tcp and udp: {len(both)} (should be 0)")
    print(f"  Rows marked NEITHER: {len(neither)} (check if these are other protocols)")
print()

print("=" * 60)
print("DUPLICATE / IDENTIFIER CHECK")
print("=" * 60)
if "stream" in df.columns:
    dupes = df["stream"].duplicated().sum()
    print(f"  Duplicate 'stream' values: {dupes}")
    print("  (Some duplicates may be valid if 'stream' isn't a unique row key —")
    print("   confirm with Olisa what 'stream' is meant to uniquely identify.)")

print()
print("Validation complete. Review flagged items above before pushing.")