import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from src.data_preprocessing.pipeline import (
    load_haneen_cicio2024_csv, validate_schema, harmonise_labels, clean_dataset
)

df = load_haneen_cicio2024_csv("data/raw/ciciot2024_real.csv")
report = validate_schema(df, "haneen_real_ciciot2024")
print(f"\nIs valid: {report['is_valid']}")
print(f"Missing: {report['missing']}")
print(f"Shape before cleaning: {df.shape}")

# Run the label harmonisation step too, since real data needs this
df = harmonise_labels(df, "haneen_real_ciciot2024")

# Now actually clean it — this is the real test
cleaned_df, categorical_cols, fill_info = clean_dataset(df, "haneen_real_ciciot2024")

print(f"\n{'='*60}")
print("FINAL RESULT AFTER CLEANING")
print(f"{'='*60}")
print(f"Shape after cleaning: {cleaned_df.shape}")
print(f"Categorical columns found: {categorical_cols}")
print(f"Any NaN remaining: {cleaned_df.isnull().sum().sum()}")
print(f"Force-filled numeric (all-NaN): {fill_info['force_filled_numeric']}")
print(f"Force-filled categorical (all-NaN): {fill_info['force_filled_categorical']}")
print(f"Label distribution:\n{cleaned_df['Label'].value_counts()}")
