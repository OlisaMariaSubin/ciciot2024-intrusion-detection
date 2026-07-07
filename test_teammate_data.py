"""
test_teammate_data.py
=====================
Test any teammate's CSV through the full pipeline.
Change FILEPATH and LOADER to test different datasets.
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pandas as pd
from src.data_preprocessing.pipeline import (
    validate_schema, harmonise_labels, clean_dataset,
    load_haneen_cicio2024_csv, load_sankhana_iot23_csv, load_dataset
)

# ── Change these two lines to test different datasets ──
FILEPATH = "data/raw/sankhana_unified.csv"
LOADER   = load_sankhana_iot23_csv     # or load_haneen_cicio2024_csv or load_dataset

print(f"Testing: {FILEPATH}\n")

df = LOADER(FILEPATH)
print(f"Shape after loading: {df.shape}")

report = validate_schema(df, "sankhana_iot23")
print(f"\nIs valid: {report['is_valid']}")
print(f"Still missing: {report['missing']}")

if "Label" in df.columns:
    print(f"\nLabel column found!")
    print(f"Unique values: {df['Label'].unique()}")
    print(f"\nValue counts:\n{df['Label'].value_counts()}")

    df = harmonise_labels(df, "sankhana_iot23")
    cleaned_df, cat_cols, fill_info = clean_dataset(df, "sankhana_iot23")

    print(f"\n{'='*60}")
    print("CLEANING RESULT")
    print(f"{'='*60}")
    print(f"Shape after cleaning   : {cleaned_df.shape}")
    print(f"Categorical columns    : {cat_cols}")
    print(f"Force-filled numeric   : {fill_info['force_filled_numeric']}")
    print(f"Force-filled categorical: {fill_info['force_filled_categorical']}")
    print(f"Any NaN remaining      : {cleaned_df.isnull().sum().sum()}")
    print(f"Final label distribution:\n{cleaned_df['Label'].value_counts()}")
else:
    print("\n!! No 'Label' column found after loading !!")