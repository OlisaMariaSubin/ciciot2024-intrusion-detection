import glob
import pandas as pd
import numpy as np

# Load official 85-feature schema
feature_df = pd.read_csv(
    "docs/feature_dictionary_85.csv"
)

TARGET_FEATURES = feature_df["Feature"].tolist()


def convert_toniot(input_file, output_file):

    print("Loading dataset...")

    df = pd.read_csv(
        input_file,
        low_memory=False
    )

    out = pd.DataFrame()

    # -------------------------
    # Direct mappings
    # -------------------------

    out["src_port"] = df["src_port"]

    out["dst_port"] = df["dst_port"]

    out["dns_query_type"] = df["dns_qtype"]

    out["http_request_method"] = df["http_method"]

    out["http_response_code"] = df["http_status_code"]

    out["tls_server"] = df["ssl_subject"]

    # -------------------------
    # Derived mappings
    # -------------------------

    out["payload_length"] = (
        pd.to_numeric(
            df["src_bytes"],
            errors="coerce"
        ).fillna(0)
        +
        pd.to_numeric(
            df["dst_bytes"],
            errors="coerce"
        ).fillna(0)
    )

    out["http_content_len"] = (
        pd.to_numeric(
            df["http_request_body_len"],
            errors="coerce"
        ).fillna(0)
        +
        pd.to_numeric(
            df["http_response_body_len"],
            errors="coerce"
        ).fillna(0)
    )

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

    out["inter_arrival_time"] = df["ts"]

    out["highest_layer"] = df["service"]

    # Optional useful derived features

    out["dns_len_qry"] = (
        df["dns_query"]
        .astype(str)
        .str.len()
    )

    out["sum_p"] = (
        pd.to_numeric(
            df["src_ip_bytes"],
            errors="coerce"
        ).fillna(0)
        +
        pd.to_numeric(
            df["dst_ip_bytes"],
            errors="coerce"
        ).fillna(0)
    )

    total_pkts = (
        pd.to_numeric(
            df["src_pkts"],
            errors="coerce"
        ).fillna(0)
        +
        pd.to_numeric(
            df["dst_pkts"],
            errors="coerce"
        ).fillna(0)
    )

    out["average_p"] = np.where(
        total_pkts > 0,
        out["sum_p"] / total_pkts,
        0
    )

    out["min_p"] = np.minimum(
        pd.to_numeric(
            df["src_ip_bytes"],
            errors="coerce"
        ).fillna(0),
        pd.to_numeric(
            df["dst_ip_bytes"],
            errors="coerce"
        ).fillna(0)
    )

    out["max_p"] = np.maximum(
        pd.to_numeric(
            df["src_ip_bytes"],
            errors="coerce"
        ).fillna(0),
        pd.to_numeric(
            df["dst_ip_bytes"],
            errors="coerce"
        ).fillna(0)
    )

    # -------------------------
    # Add missing features
    # -------------------------

    for feature in TARGET_FEATURES:
        if feature not in out.columns:
            out[feature] = np.nan

    # Ensure exact 85-column order
    out = out[TARGET_FEATURES]
    # Add Label column
    if "type" in df.columns:
        out["Label"] = df["type"]
    elif "label" in df.columns:
         out["Label"] = df["label"]
    print("Rows:", len(out))
    print("Columns:", len(out.columns))

    out.to_csv(
        output_file,
        index=False
    )

    print(f"Saved to {output_file}")

if __name__ == "__main__":

    input_files = sorted(
        glob.glob(
            "/Users/donitalemek/Downloads/TON_IOT/*.csv"
        )
    )

    all_data = []

    for file in input_files:
        print(f"Processing {file}")

        temp_output = "data/processed/temp.csv"

        convert_toniot(file, temp_output)

        df = pd.read_csv(temp_output)

        all_data.append(df)

    final_df = pd.concat(
        all_data,
        ignore_index=True
    )

    final_df.to_csv(
        "data/processed/toniot_85_features.csv",
        index=False
    )

    print("Done!")
    print("Total rows:", len(final_df))
    print("Columns:", len(final_df.columns))
