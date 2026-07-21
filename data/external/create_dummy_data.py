"""
create_dummy_data.py
====================
Generates fake CSVs to test the pipeline before real data arrives.
Saved in data/external/ — not committed to git (data/ is in .gitignore).

Run with:
    python data/external/create_dummy_data.py

Author: Fathima — ML & Integration Lead
Days 1-3 task: pipeline skeleton testing
"""

import numpy as np
import pandas as pd
import os

# ── 85 feature names — update this list once Olisa pushes feature_dictionary.csv ──
FEATURES_85 = [
    "src_port", "dst_port", "inter_arrival_time",
    "time_since_previously_displayed_frame", "port_class_dst",
    "l4_tcp", "l4_udp", "ttl", "eth_size", "tcp_window_size",
    "payload_entropy", "tls_server", "http_request_method",
    "http_response_code", "dns_query_type", "dns_len_qry",
    "dns_interval", "dns_len_ans", "payload_length", "highest_layer",
    "http_content_len", "icmp_type", "icmp_data_size", "jitter",
    "stream_10_count", "stream_10_mean", "stream_10_var",
    "src_ip_10_count", "src_ip_10_mean", "src_ip_10_var",
    "src_ip_mac_10_count", "src_ip_mac_10_mean", "src_ip_mac_10_var",
    "channel_10_count", "channel_10_mean", "channel_10_var",
    "stream_jitter_10_sum", "stream_jitter_10_mean", "stream_jitter_10_var",
    "stream_30_count", "stream_30_mean", "stream_30_var",
    "src_ip_30_count", "src_ip_30_mean", "src_ip_30_var",
    "src_ip_mac_30_count", "src_ip_mac_30_mean", "src_ip_mac_30_var",
    "channel_30_count", "channel_30_mean", "channel_30_var",
    "stream_jitter_30_sum", "stream_jitter_30_mean", "stream_jitter_30_var",
    "stream_60_count", "stream_60_mean", "stream_60_var",
    "src_ip_60_count", "src_ip_60_mean", "src_ip_60_var",
    "src_ip_mac_60_count", "src_ip_mac_60_mean", "src_ip_mac_60_var",
    "channel_60_count", "channel_60_mean", "channel_60_var",
    "stream_jitter_60_sum", "stream_jitter_60_mean", "stream_jitter_60_var",
    "most_freq_spot", "min_et", "q1", "min_e", "var_e", "q1_e",
    "sum_p", "min_p", "max_p", "med_p", "average_p", "var_p",
    "q3_p", "q1_p", "iqr_p", "l3_ip_dst_count",
]

assert len(FEATURES_85) == 85, f"Expected 85 features, got {len(FEATURES_85)}"

# ── Dataset configs: name, labels, rows, how many features will be missing ──
DATASETS = {
    "dummy_ciciot2024": {
        "labels": ["BENIGN", "DDOS", "DOS", "MIRAI",
                   "RECON", "BRUTEFORCE", "SPOOFING", "WEB_ATTACK"],
        "n": 8000, "missing": 0.0,
    },
    "dummy_iot23": {
        "labels": ["BENIGN", "MIRAI", "BOTNET", "RECON", "DDOS"],
        "n": 5000, "missing": 0.15,
    },
    "dummy_nbaiot": {
        "labels": ["BENIGN", "MIRAI", "BOTNET"],
        "n": 4000, "missing": 0.20,
    },
    "dummy_toniot": {
        "labels": ["BENIGN", "RANSOMWARE", "BACKDOOR",
                   "DOS", "DDOS", "WEB_ATTACK", "SPOOFING", "RECON"],
        "n": 5000, "missing": 0.10,
    },
    "dummy_botiot": {
        "labels": ["BENIGN", "DDOS", "DOS", "RECON", "BOTNET"],
        "n": 5000, "missing": 0.12,
    },
}


def make_dummy_df(name, labels, n, missing_ratio, seed=42):
    np.random.seed(seed)
    data = {}

    for feat in FEATURES_85:
        if feat in ["src_port", "dst_port"]:
            v = np.random.randint(1, 65535, n).astype(float)

        elif feat in ["l4_tcp", "l4_udp"]:
            v = np.random.randint(0, 2, n).astype(float)

        elif feat == "ttl":
            v = np.random.randint(1, 255, n).astype(float)

        elif feat == "tcp_window_size":
            v = np.random.choice([8192, 16384, 65535, 29200], n).astype(float)

        elif feat == "payload_entropy":
            v = np.random.uniform(0, 8, n)  # Shannon entropy range 0-8 bits

        elif feat == "tls_server":
            v = np.random.randint(0, 2, n).astype(float)

        elif feat == "http_request_method":
            v = np.random.choice(["GET", "POST", "PUT", "NONE"], n)

        elif feat == "http_response_code":
            v = np.random.choice([200, 301, 404, 500, 0], n).astype(float)

        elif feat == "dns_query_type":
            v = np.random.choice(["A", "AAAA", "MX", "NONE"], n)

        elif feat == "highest_layer":
            v = np.random.choice(["TCP", "UDP", "HTTP", "DNS", "TLS", "ICMP"], n)

        elif feat == "port_class_dst":
            v = np.random.choice([0, 1, 2], n).astype(float)  # well-known/registered/dynamic

        elif feat == "icmp_type":
            v = np.abs(np.random.exponential(8, n))

        elif feat == "icmp_data_size":
            v = np.abs(np.random.exponential(56, n))

        elif "interval" in feat or "inter_arrival" in feat or "time_since" in feat:
            v = np.abs(np.random.exponential(0.5, n))  # seconds

        elif "size" in feat or "length" in feat or "len" in feat:
            v = np.abs(np.random.exponential(500, n))

        elif "count" in feat:
            v = np.abs(np.random.exponential(20, n))

        elif "jitter" in feat and "stream_jitter" not in feat:
            v = np.abs(np.random.exponential(10, n))

        elif "stream_jitter" in feat and "sum" in feat:
            v = np.abs(np.random.exponential(150, n))
        elif "stream_jitter" in feat and "mean" in feat:
            v = np.abs(np.random.exponential(10, n))
        elif "stream_jitter" in feat and "var" in feat:
            v = np.abs(np.random.exponential(50, n))

        elif feat.endswith("_mean") or feat == "average_p" or feat == "med_p":
            v = np.abs(np.random.normal(100, 30, n))

        elif feat.endswith("_var"):
            v = np.abs(np.random.exponential(50, n))

        elif feat.endswith("_count"):
            v = np.abs(np.random.exponential(20, n))

        elif feat in ["q1", "q1_e", "q1_p", "q3_p", "iqr_p",
                      "min_et", "min_e", "min_p", "max_p"]:
            v = np.abs(np.random.normal(50, 20, n))

        elif feat == "most_freq_spot":
            v = np.abs(np.random.exponential(100, n))

        elif feat == "l3_ip_dst_count":
            v = np.abs(np.random.exponential(15, n))

        else:
            v = np.abs(np.random.normal(10, 5, n))

        # ── Simulate missing features (some datasets won't have all 85) ──
        if missing_ratio > 0 and np.random.random() < missing_ratio:
            mask = np.random.random(n) < 0.3
            if v.dtype == object or isinstance(v[0], str):
                v = v.astype(object)
                v[mask] = np.nan
            else:
                v = v.astype(float)
                v[mask] = np.nan

        data[feat] = v

    df = pd.DataFrame(data)

    # Realistic label imbalance
    weights = []
    for lbl in labels:
        if lbl == "BENIGN":
            weights.append(10)
        elif lbl in ["DDOS", "DOS"]:
            weights.append(8)
        elif lbl == "MIRAI":
            weights.append(5)
        else:
            weights.append(2)

    probs = [w / sum(weights) for w in weights]
    df["Label"] = np.random.choice(labels, n, p=probs)
    df["source_dataset"] = name
    return df


def main():
    out_dir = os.path.dirname(os.path.abspath(__file__))
    print(f"\nGenerating dummy datasets → {out_dir}")
    print(f"Feature count: {len(FEATURES_85)}\n")

    for name, cfg in DATASETS.items():
        df = make_dummy_df(name, cfg["labels"], cfg["n"], cfg["missing"])
        path = os.path.join(out_dir, f"{name}.csv")
        df.to_csv(path, index=False)
        nans = df[FEATURES_85].isnull().sum().sum()
        print(f"  {name}")
        print(f"    Rows    : {len(df):,}")
        print(f"    Classes : {sorted(df['Label'].unique())}")
        print(f"    NaNs    : {nans:,}")
        print(f"    Saved   : {path}")
        print()

    print("Done. Now run:")
    print("  python run_pipeline.py --mode test")


if __name__ == "__main__":
    main()