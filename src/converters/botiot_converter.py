import glob
import pandas as pd
import numpy as np

BOTIOT_COLUMNS = [
    "pkSeqID", "Stime", "Flgs", "flgs_number",
    "Proto", "proto_number", "Saddr", "Sport",
    "Daddr", "Dport", "Pkts", "Bytes",
    "State", "state_number", "Ltime", "Seq",
    "Dur", "Mean", "Stddev", "Sum",
    "Min", "Max", "Spkts", "Dpkts",
    "Sbytes", "Dbytes", "Rate", "Srate",
    "Drate", "TnBPSrcIP", "TnBPDstIP",
    "TnP_PSrcIP", "TnP_PDstIP", "TnP_PerProto",
    "TnP_Per_Dport", "AR_P_Proto_P_SrcIP",
    "AR_P_Proto_P_DstIP", "N_IN_Conn_P_DstIP",
    "N_IN_Conn_P_SrcIP", "AR_P_Proto_P_Sport",
    "AR_P_Proto_P_Dport",
    "Pkts_P_State_P_Protocol_P_DestIP",
    "Pkts_P_State_P_Protocol_P_SrcIP",
    "Attack", "Category", "Subcategory"]

feature_df = pd.read_csv(
    "docs/feature_dictionary_85.csv"
)

TARGET_FEATURES = feature_df["Feature"].tolist()


def convert_botiot(input_file, output_file):

    print("Loading Bot-IoT dataset...")
    df = pd.read_csv(
    input_file,
    header=None,
    names=BOTIOT_COLUMNS,
    low_memory=False
    )
 
    out = pd.DataFrame()

    # Direct mappings

    out["src_port"] = df["Sport"]

    out["dst_port"] = df["Dport"]

    out["payload_length"] = pd.to_numeric(
        df["Bytes"],
        errors="coerce"
    ).fillna(0)

    out["inter_arrival_time"] = pd.to_numeric(
        df["Dur"],
        errors="coerce"
    ).fillna(0)

    out["l4_tcp"] = (
        df["Proto"]
        .astype(str)
        .str.lower()
        .eq("tcp")
        .astype(int)
    )

    out["l4_udp"] = (
        df["Proto"]
        .astype(str)
        .str.lower()
        .eq("udp")
        .astype(int)
    )

    out["average_p"] = pd.to_numeric(
        df["Mean"],
        errors="coerce"
    ).fillna(0)

    out["sum_p"] = pd.to_numeric(
        df["Sum"],
        errors="coerce"
    ).fillna(0)

    out["min_p"] = pd.to_numeric(
        df["Min"],
        errors="coerce"
    ).fillna(0)

    out["max_p"] = pd.to_numeric(
        df["Max"],
        errors="coerce"
    ).fillna(0)

    # Labels

    if "attack" in df.columns:
        out["label"] = df["Attack"]

    if "category" in df.columns:
        out["attack_type"] = df["Category"]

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

    input_files = sorted(
        glob.glob(
            "/Users/donitalemek/Downloads/BOT_IOT/*.csv"
        )
    )

    all_data = []

    for file in input_files:
        print(f"Processing {file}")

        temp_output = "data/processed/temp.csv"

        convert_botiot(file, temp_output)

        df = pd.read_csv(temp_output)

        all_data.append(df)

    final_df = pd.concat(
        all_data,
        ignore_index=True
    )

    final_df.to_csv(
        "data/processed/botiot_85_features.csv",
        index=False
    )

    print("Done!")
    print("Total rows:", len(final_df))
    print("Columns:", len(final_df.columns))
