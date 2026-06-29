import glob
import pandas as pd
import numpy as np

# 35-column Bot-IoT schema (official full split dataset files)
BOTIOT_COLUMNS_35 = [
    "pkseqid", "stime", "flgs", "flgs_number",
    "proto", "proto_number", "saddr", "sport",
    "daddr", "dport", "pkts", "bytes",
    "state", "state_number", "ltime", "seq",
    "dur", "mean", "stddev", "sum",
    "min", "max", "spkts", "dpkts",
    "sbytes", "dbytes", "rate", "srate",
    "drate", "tnbpsrcip", "tnbpdstip",
    "tnp_psrcip", "tnp_pdstip", "attack", "category"
]

# 46-column Bot-IoT schema (e.g. botiot_5pct.csv)
BOTIOT_COLUMNS_46 = [
    "pkseqid", "stime", "flgs", "flgs_number",
    "proto", "proto_number", "saddr", "sport",
    "daddr", "dport", "pkts", "bytes",
    "state", "state_number", "ltime", "seq",
    "dur", "mean", "stddev", "sum",
    "min", "max", "spkts", "dpkts",
    "sbytes", "dbytes", "rate", "srate",
    "drate", "tnbpsrcip", "tnbpdstip",
    "tnp_psrcip", "tnp_pdstip", "tnp_perproto",
    "tnp_per_dport", "ar_p_proto_p_srcip",
    "ar_p_proto_p_dstip", "n_in_conn_p_dstip",
    "n_in_conn_p_srcip", "ar_p_proto_p_sport",
    "ar_p_proto_p_dport",
    "pkts_p_state_p_protocol_p_destip",
    "pkts_p_state_p_protocol_p_srcip",
    "attack", "category", "subcategory"
]

# Load official 85-feature schema
feature_df = pd.read_csv("docs/feature_dictionary_85.csv")
TARGET_FEATURES = feature_df["Feature"].tolist()


def convert_botiot(input_file, output_file=None):
    print(f"Loading Bot-IoT dataset from {input_file}...")

    # Peak first line to detect schema shape and header
    first_line_df = pd.read_csv(input_file, nrows=1, header=None)
    num_cols = len(first_line_df.columns)
    
    first_val = str(first_line_df.iloc[0, 0])
    # Detect header (non-numeric first value)
    has_header = any(c.isalpha() for c in first_val) and not first_val.lower().startswith("0x")
    
    print(f"Detected {num_cols} columns. Has header: {has_header}")

    if num_cols == 35:
        if has_header:
            df = pd.read_csv(input_file, low_memory=False)
            df.columns = [c.lower() for c in df.columns]
        else:
            df = pd.read_csv(input_file, header=None, names=BOTIOT_COLUMNS_35, low_memory=False)
    elif num_cols == 46:
        if has_header:
            df = pd.read_csv(input_file, low_memory=False)
            df.columns = [c.lower() for c in df.columns]
        else:
            df = pd.read_csv(input_file, header=None, names=BOTIOT_COLUMNS_46, low_memory=False)
    else:
        df = pd.read_csv(input_file, low_memory=False)
        df.columns = [c.lower() for c in df.columns]

    out = pd.DataFrame()

    # -------------------------
    # Direct mappings
    # -------------------------
    out["src_port"] = df["sport"]
    out["dst_port"] = df["dport"]

    # -------------------------
    # Derived mappings
    # -------------------------
    
    # 1. payload_length (represented by total bytes of flow)
    out["payload_length"] = pd.to_numeric(
        df["bytes"],
        errors="coerce"
    ).fillna(0)

    # 2. inter_arrival_time (estimated average packet IAT)
    pkts_numeric = pd.to_numeric(df["pkts"], errors="coerce").fillna(0)
    dur_numeric = pd.to_numeric(df["dur"], errors="coerce").fillna(0)
    out["inter_arrival_time"] = np.where(
        pkts_numeric > 1,
        dur_numeric / (pkts_numeric - 1),
        0
    )

    # 3. l4_tcp
    out["l4_tcp"] = (
        df["proto"]
        .astype(str)
        .str.lower()
        .eq("tcp")
        .astype(int)
    )

    # 4. l4_udp
    out["l4_udp"] = (
        df["proto"]
        .astype(str)
        .str.lower()
        .eq("udp")
        .astype(int)
    )

    # 5. port_class_dst
    dport_numeric = pd.to_numeric(df["dport"], errors="coerce").fillna(-1)
    out["port_class_dst"] = np.select(
        [
            (dport_numeric >= 0) & (dport_numeric <= 1023),
            (dport_numeric >= 1024) & (dport_numeric <= 49151),
            (dport_numeric >= 49152) & (dport_numeric <= 65535)
        ],
        [1, 2, 3],
        default=0
    )

    # 6. highest_layer
    out["highest_layer"] = df["proto"].astype(str).str.lower()

    # 7. sum_p
    out["sum_p"] = pd.to_numeric(
        df["bytes"],
        errors="coerce"
    ).fillna(0)

    # 8. average_p
    out["average_p"] = np.where(
        pkts_numeric > 0,
        out["sum_p"] / pkts_numeric,
        0
    )

    # -------------------------
    # Add missing schema features as NaN (impossible to derive)
    # -------------------------
    for feature in TARGET_FEATURES:
        if feature not in out.columns:
            out[feature] = np.nan

    # Keep official 85 features order
    out = out[TARGET_FEATURES]

    # -------------------------
    # Add Label column for supervised learning
    # -------------------------
    # In 35-column schema, multi-class attack categories are in column index 33 (labeled 'attack' by us).
    # In 46-column schema, multi-class attack categories are in column 'category' (column 'attack' contains binary 0/1).
    if num_cols == 35:
        out["Label"] = df["attack"]
    else:
        out["Label"] = df["category"]

    print("Rows:", len(out))
    print("Columns:", len(out.columns))

    if output_file is not None:
        out.to_csv(
            output_file,
            index=False
        )
        print(f"Saved to {output_file}")
        
    return out


if __name__ == "__main__":
    input_files = sorted(
        glob.glob(
            "/Users/donitalemek/Downloads/BOT_IOT/*.csv"
        )
    )

    # If no files found in Downloads, fallback to processing the local 5% sample for test/local run
    if len(input_files) == 0:
        print("No files found in Downloads/BOT_IOT/. Fallback to local 5% file.")
        input_files = ["data/raw/botiot/botiot_5pct.csv"]

    all_data = []

    for file in input_files:
        print(f"Processing {file}")
        df_processed = convert_botiot(file, output_file=None)
        all_data.append(df_processed)

    print("Concatenating all processed datasets...")
    final_df = pd.concat(
        all_data,
        ignore_index=True
    )

    output_path = "data/processed/botiot_85_features.csv"
    print(f"Saving final concatenated dataset to {output_path}...")
    final_df.to_csv(
        output_path,
        index=False
    )

    print("Done!")
    print("Total rows:", len(final_df))
    print("Columns:", len(final_df.columns))