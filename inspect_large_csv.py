"""
inspect_large_csv.py
=====================
Safely inspect a large CSV without loading the entire file into memory.
Use this for Donita's BoT-IoT file (1.5 GB) instead of PowerShell
Get-Content, which tries to load everything at once and can hang.

Author: Fathima — ML & Integration Lead
"""

import pandas as pd
import sys

FILEPATH = "data/raw/toniot_85_features.csv"

print(f"Inspecting: {FILEPATH}\n")

# ── Step 1: Read ONLY the header row (instant, no matter how big the file is) ──
header_df = pd.read_csv(FILEPATH, nrows=0)
print(f"Number of columns: {len(header_df.columns)}")
print(f"Column names:")
for i, col in enumerate(header_df.columns, 1):
    print(f"  {i:2}. {col}")

# ── Step 2: Read first 5 rows only (fast, safe) ──
print(f"\n{'='*60}")
print("FIRST 5 ROWS:")
print(f"{'='*60}")
sample_df = pd.read_csv(FILEPATH, nrows=5)
print(sample_df)

# ── Step 3: Count total rows WITHOUT loading the whole file ──
# This streams through the file in chunks rather than loading
# everything into memory at once.
print(f"\n{'='*60}")
print("COUNTING TOTAL ROWS (streaming, may take a moment for 1.5GB)...")
print(f"{'='*60}")
row_count = 0
chunk_size = 100_000
for chunk in pd.read_csv(FILEPATH, chunksize=chunk_size):
    row_count += len(chunk)
    print(f"  ...counted {row_count:,} rows so far", end="\r")

print(f"\n\nTOTAL ROWS: {row_count:,}")

# ── Step 4: Check for a Label column and show unique values ──
label_col = None
for candidate in ["Label", "label", "attack_cat", "category", "Category", "class", "Class"]:
    if candidate in header_df.columns:
        label_col = candidate
        break

if label_col:
    print(f"\n{'='*60}")
    print(f"FOUND LABEL-LIKE COLUMN: '{label_col}'")
    print(f"{'='*60}")
    print("Reading unique values (streaming through file)...")
    unique_labels = set()
    for chunk in pd.read_csv(FILEPATH, usecols=[label_col], chunksize=100_000):
        unique_labels.update(chunk[label_col].unique())
    print(f"\nUnique label values found ({len(unique_labels)}):")
    for lbl in sorted(str(l) for l in unique_labels):
        print(f"  - {lbl}")
else:
    print(f"\nNo obvious Label column found among: "
          f"{['Label','label','attack_cat','category','Category','class','Class']}")
    print(f"Actual columns are: {list(header_df.columns)}")
    print("You may need to manually identify which column holds the attack label.")

print(f"\nDone inspecting {FILEPATH}")