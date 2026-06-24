import pandas as pd
import numpy as np

feature_df = pd.read_csv(
    "docs/feature_dictionary_85.csv"
)

TARGET_FEATURES = feature_df["Feature"].tolist()


def convert_botiot(input_file, output_file):

    print("Loading Bot-IoT dataset...")

    df = pd.read_csv(
        input_file,
        low_memory=False
    )

    out = pd.DataFrame()

    # Direct mappings

    out["src_port"] = df["sport"]

    out["dst_port"] = df["dport"]

    out["payload_length"] = pd.to_numeric(
        df["bytes"],
        errors="coerce"
    ).fillna(0)

    out["inter_arrival_time"] = pd.to_numeric(
        df["dur"],
        errors="coerce"
    ).fillna(0)

    out["l4_tcp"] = (
        df["proto"]
        .astype(str)
        .str.lower()
        .eq("tcp")
        .astype(int)
    )

    out["l4_udp"] = (
        df["proto"]
        .astype(str)
        .str.lower()
        .eq("udp")
        .astype(int)
    )

    out["average_p"] = pd.to_numeric(
        df["mean"],
        errors="coerce"
    ).fillna(0)

    out["sum_p"] = pd.to_numeric(
        df["sum"],
        errors="coerce"
    ).fillna(0)

    out["min_p"] = pd.to_numeric(
        df["min"],
        errors="coerce"
    ).fillna(0)

    out["max_p"] = pd.to_numeric(
        df["max"],
        errors="coerce"
    ).fillna(0)

    # Labels

    if "attack" in df.columns:
        out["label"] = df["attack"]

    if "category" in df.columns:
        out["attack_type"] = df["category"]

    # Add remaining schema features

    for feature in TARGET_FEATURES:
        if feature not in out.columns:
            out[feature] = np.nan

    out = out[TARGET_FEATURES]

    print("Rows:", len(out))
    print("Columns:", len(out.columns))

    out.to_csv(
        output_file,
        index=False
    )

    print(f"Saved to {output_file}")


if __name__ == "__main__":

    convert_botiot(
        "data/raw/botiot/botiot_5pct.csv",
        "data/processed/botiot_85_features.csv"
    )
