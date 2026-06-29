"""
inspect_donita_deeper.py
=========================
Deeper inspection of Donita's BoT-IoT 85-feature file:
1. Confirm there is genuinely no label column anywhere
2. Check if suspicious all-zero/all-NaN patterns from the first
   5 rows hold true across a larger, randomly-distributed sample
   (not just the first 5 rows, which could be unrepresentative)

Author: Fathima — ML & Integration Lead
"""

import pandas as pd

FILEPATH = "data/raw/toniot_85_features.csv"

# ── Check 1: list ALL column names explicitly, search harder for a label ──
header_df = pd.read_csv(FILEPATH, nrows=0)
print("ALL COLUMN NAMES:")
for col in header_df.columns:
    print(f"  {col}")
print(f"\nTotal columns: {len(header_df.columns)}")
print("\nSearching for ANYTHING that might be a label "
      "(case-insensitive, partial match)...")
possible_label_keywords = ["label", "attack", "class", "category", "type", "target", "y"]
suspects = [c for c in header_df.columns
            if any(kw in c.lower() for kw in possible_label_keywords)]
print(f"Columns matching label-like keywords: {suspects if suspects else 'NONE FOUND'}")

# ── Check 2: sample rows from THROUGHOUT the file, not just the start ──
# Read in chunks and grab a few rows from different points in the file
print(f"\n{'='*60}")
print("SAMPLING ROWS FROM DIFFERENT POINTS IN THE FILE")
print(f"{'='*60}")

chunk_size = 500_000
sample_rows = []
chunk_num = 0
for chunk in pd.read_csv(FILEPATH, chunksize=chunk_size, low_memory=False):
    sample_rows.append(chunk.iloc[[0]])  # first row of each chunk
    chunk_num += 1
    if chunk_num >= 10:  # sample from first 10 chunks = first 5 million rows
        break

samples_df = pd.concat(sample_rows, ignore_index=True)
print(f"\nSample rows from {chunk_num} different points in the file:")
print(samples_df[["src_port", "dst_port", "inter_arrival_time",
                  "time_since_previously_displayed_frame",
                  "med_p", "var_p", "q3_p"]])

# ── Check 3: what % of each suspicious column is NaN, across a larger sample ──
print(f"\n{'='*60}")
print("NULL PERCENTAGE CHECK (first 1,000,000 rows)")
print(f"{'='*60}")
big_sample = pd.read_csv(FILEPATH, nrows=1_000_000, low_memory=False)
null_pct = (big_sample.isnull().sum() / len(big_sample) * 100).sort_values(ascending=False)
print(null_pct.head(20))

# ── Check 4: is inter_arrival_time REALLY always 0? ──
print(f"\n{'='*60}")
print("inter_arrival_time UNIQUE VALUES (first 1,000,000 rows)")
print(f"{'='*60}")
print(f"Number of unique values: {big_sample['inter_arrival_time'].nunique()}")
print(f"Value counts (top 10):")
print(big_sample['inter_arrival_time'].value_counts().head(10))