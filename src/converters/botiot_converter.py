import pandas as pd

FEATURE_MAPPING = {
    "src_ip": "Source_IP",
    "dst_ip": "Destination_IP",
    "sport": "Source_Port",
    "dport": "Destination_Port",
    "proto": "Protocol"
}

def convert_botiot(input_file, output_file):
    df = pd.read_csv(input_file)

    available_mapping = {
        k: v for k, v in FEATURE_MAPPING.items()
        if k in df.columns
    }

    df = df.rename(columns=available_mapping)
    df.to_csv(output_file, index=False)

if __name__ == "__main__":
    print("Bot-IoT converter initialized")