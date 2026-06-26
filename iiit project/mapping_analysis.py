import pandas as pd
import numpy as np
import glob
import os

# ============================================
# SETTINGS
# ============================================

SAMPLE_MALICIOUS = 10000
SAMPLE_BENIGN = 2000

OUTPUT_FILE = "outputs/IoT23_Unified_CICIoT2024.csv"

# ============================================
# ATTACK MAPPING
# ============================================

def map_attack(x):

    x = str(x)

    if x == "-":
        return "Benign"

    elif "DDoS" in x:
        return "DDoS"

    elif "PortScan" in x:
        return "Scan"

    elif any(k in x for k in [
        "Okiru",
        "Mirai",
        "Torii",
        "C&C",
        "FileDownload",
        "HeartBeat"
    ]):
        return "Malware"

    elif "Attack" in x:
        return "Intrusion"

    return "Other"


# ============================================
# FIND DATASETS
# ============================================

files = glob.glob(
    "datasets/**/conn.log.labeled",
    recursive=True
)

print(f"\nFound {len(files)} scenario files\n")

all_data = []

# ============================================
# PROCESS EACH FILE
# ============================================

for file_path in files:

    print("Reading:", file_path)

    try:

        # read header

        with open(file_path, "r", encoding="utf-8") as f:

            for line in f:

                if line.startswith("#fields"):

                    cols = line.strip().split("\t")[1:]

                    break

        df = pd.read_csv(
            file_path,
            sep="\t",
            comment="#",
            names=cols,
            low_memory=False
        )

        # fix broken label column

        last_col = df.columns[-1]

        split_cols = (
            df[last_col]
            .astype(str)
            .str.rsplit(None, n=2, expand=True)
        )

        df["tunnel_parents"] = split_cols[0]
        df["iot23_label"] = split_cols[1]
        df["detailed_label"] = split_cols[2]

        # sample

        malicious = df[df["iot23_label"] != "Benign"]

        benign = df[df["iot23_label"] == "Benign"]

        malicious = malicious.sample(
            min(SAMPLE_MALICIOUS, len(malicious)),
            random_state=42
        )

        benign = benign.sample(
            min(SAMPLE_BENIGN, len(benign)),
            random_state=42
        )

        df = pd.concat([malicious, benign])

        # numeric cleanup

        numeric_cols = [
            "ts",
            "duration",
            "orig_bytes",
            "resp_bytes",
            "orig_pkts",
            "resp_pkts",
            "orig_ip_bytes",
            "resp_ip_bytes",
            "id.orig_p",
            "id.resp_p"
        ]

        for c in numeric_cols:

            if c in df.columns:

                df[c] = pd.to_numeric(
                    df[c],
                    errors="coerce"
                )

        # ====================================
        # DIRECT FEATURES
        # ====================================

        out = pd.DataFrame()

        out["src_port"] = df["id.orig_p"]
        out["dst_port"] = df["id.resp_p"]

        # ====================================
        # DERIVED FEATURES
        # ====================================

        out["inter_arrival_time"] = (
            df["ts"].diff().fillna(0)
        )

        out["time_since_previously_displayed_frame"] = (
            df["ts"].diff().fillna(0)
        )

        out["port_class_dst"] = np.where(
            df["id.resp_p"] < 1024,
            0,
            1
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

        out["payload_length"] = (
            df["orig_bytes"].fillna(0)
            +
            df["resp_bytes"].fillna(0)
        )

        out["jitter"] = (
            df["ts"].diff().abs().fillna(0)
        )

        out["sum_p"] = (
            df["orig_pkts"].fillna(0)
            +
            df["resp_pkts"].fillna(0)
        )

        out["min_p"] = np.minimum(
            df["orig_pkts"].fillna(0),
            df["resp_pkts"].fillna(0)
        )

        out["max_p"] = np.maximum(
            df["orig_pkts"].fillna(0),
            df["resp_pkts"].fillna(0)
        )

        out["average_p"] = (
            out["sum_p"] / 2
        )

        out["med_p"] = (
            out["average_p"]
        )

        out["var_p"] = (
            ((df["orig_pkts"] - out["average_p"])**2 +
             (df["resp_pkts"] - out["average_p"])**2)/2
        )

        out["q1_p"] = out["min_p"]
        out["q3_p"] = out["max_p"]
        out["iqr_p"] = out["q3_p"] - out["q1_p"]

        # ====================================
        # APPROXIMATE FEATURES
        # ====================================

        out["eth_size"] = (
            df["orig_ip_bytes"].fillna(0)
            +
            df["resp_ip_bytes"].fillna(0)
        )

        out["http_request_method"] = df["service"]
        out["dns_query_type"] = df["service"]

        out["dns_interval"] = (
            df["ts"].diff().fillna(0)
        )

        out["highest_layer"] = df["service"]

        out["http_content_len"] = (
            df["resp_bytes"]
        )

        out["icmp_type"] = df["proto"]

        out["icmp_data_size"] = (
            out["payload_length"]
        )

        out["most_freq_spot"] = (
            df["service"]
        )

        out["min_et"] = df["duration"]
        out["q1"] = df["duration"]

        out["min_e"] = out["payload_length"]
        out["var_e"] = 0
        out["q1_e"] = out["payload_length"]

        # ====================================
        # COMPUTABLE FEATURES
        # SIMPLE VERSION
        # ====================================

        windows = [10,30,60]

        for w in windows:

            out[f"stream_{w}_count"] = (
                pd.Series(1,index=df.index)
                .rolling(w,min_periods=1)
                .sum()
            )

            out[f"stream_{w}_mean"] = (
                out["payload_length"]
                .rolling(w,min_periods=1)
                .mean()
            )

            out[f"stream_{w}_var"] = (
                out["payload_length"]
                .rolling(w,min_periods=1)
                .var()
                .fillna(0)
            )

            out[f"src_ip_{w}_count"] = (
                df.groupby("id.orig_h")
                .cumcount()+1
            )

            out[f"src_ip_{w}_mean"] = (
                out["payload_length"]
                .rolling(w,min_periods=1)
                .mean()
            )

            out[f"src_ip_{w}_var"] = (
                out["payload_length"]
                .rolling(w,min_periods=1)
                .var()
                .fillna(0)
            )

            out[f"channel_{w}_count"] = (
                df.groupby(
                    ["id.orig_p","id.resp_p"]
                ).cumcount()+1
            )

            out[f"channel_{w}_mean"] = (
                out["payload_length"]
                .rolling(w,min_periods=1)
                .mean()
            )

            out[f"channel_{w}_var"] = (
                out["payload_length"]
                .rolling(w,min_periods=1)
                .var()
                .fillna(0)
            )

            out[f"stream_jitter_{w}_sum"] = (
                out["jitter"]
                .rolling(w,min_periods=1)
                .sum()
            )

            out[f"stream_jitter_{w}_mean"] = (
                out["jitter"]
                .rolling(w,min_periods=1)
                .mean()
            )

            out[f"stream_jitter_{w}_var"] = (
                out["jitter"]
                .rolling(w,min_periods=1)
                .var()
                .fillna(0)
            )

        out["l3_ip_dst_count"] = (
            df.groupby("id.resp_h")
            .cumcount()+1
        )

        # ====================================
        # MISSING FEATURES
        # ====================================

        missing_cols = [
            "ttl",
            "tcp_window_size",
            "payload_entropy",
            "tls_server",
            "http_response_code",
            "dns_len_qry",
            "dns_len_ans",
            "src_ip_mac_10_count",
            "src_ip_mac_10_mean",
            "src_ip_mac_10_var",
            "src_ip_mac_30_count",
            "src_ip_mac_30_mean",
            "src_ip_mac_30_var",
            "src_ip_mac_60_count",
            "src_ip_mac_60_mean",
            "src_ip_mac_60_var"
        ]

        for c in missing_cols:
            out[c] = np.nan

        # labels

        out["iot23_label"] = df["iot23_label"]
        out["detailed_label"] = df["detailed_label"]

        out["attack_type"] = (
            df["detailed_label"]
            .apply(map_attack)
        )

        all_data.append(out)

    except Exception as e:

        print("ERROR:", file_path)
        print(e)

# ============================================
# SAVE
# ============================================

final_df = pd.concat(
    all_data,
    ignore_index=True
)

os.makedirs(
    "outputs",
    exist_ok=True
)

final_df.to_csv(
    OUTPUT_FILE,
    index=False
)

print("\nDONE")
print(final_df.shape)
print(final_df["attack_type"].value_counts())

print("\nSaved:")
print(OUTPUT_FILE)