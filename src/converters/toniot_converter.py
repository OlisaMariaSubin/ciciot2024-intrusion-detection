import pandas as pd
import numpy as np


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

    # -------------------------
    # Metadata
    # -------------------------

    out["label"] = df["label"]

    out["attack_type"] = df["type"]

    print("Rows:", len(out))
    print("Columns:", len(out.columns))

    out.to_csv(
        output_file,
        index=False
    )

    print(f"Saved to {output_file}")


if __name__ == "__main__":

    convert_toniot(
        "data/raw/toniot/toniot_network.csv",
        "data/processed/toniot_converted.csv"
    )
