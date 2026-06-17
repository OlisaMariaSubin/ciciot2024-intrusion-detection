import pandas as pd

FEATURE_MAPPING = {
    "src_ip": "Source_IP",
    "dst_ip": "Destination_IP",
    "src_port": "Source_Port",
    "dst_port": "Destination_Port",
    "proto": "Protocol",
    "duration": "Flow_Duration"
}

def convert_toniot(input_file, output_file):
    df = pd.read_csv(input_file)

    available_mapping = {
        k: v for k, v in FEATURE_MAPPING.items()
        if k in df.columns
    }

    df = df.rename(columns=available_mapping)
    df.to_csv(output_file, index=False)

if __name__ == "__main__":
    print("ToN-IoT converter initialized")

