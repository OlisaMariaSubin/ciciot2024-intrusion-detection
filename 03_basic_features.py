"""
STEP 3: Extract basic features and save to CSV
"""

from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
import pandas as pd
import numpy as np

PCAP_PATH = r"D:\ciciot2024-intrusion-detection\data\raw_pcaps\DictionaryBruteForce.pcap"

def get_flow_key(packet):
    """Create unique ID for each flow"""
    if IP not in packet:
        return None
    
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    
    if TCP in packet:
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif UDP in packet:
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    else:
        return None
    
    return f"{src_ip}:{src_port}→{dst_ip}:{dst_port}_{protocol}"

def extract_features(flow_packets):
    """Extract statistical features from a flow"""
    if not flow_packets:
        return {}
    
    # Sort by time
    flow_packets.sort(key=lambda x: x.time)
    
    # Time features
    start_time = flow_packets[0].time
    end_time = flow_packets[-1].time
    duration = end_time - start_time
    
    # Packet statistics
    total_packets = len(flow_packets)
    packet_lengths = [len(pkt) for pkt in flow_packets]
    total_bytes = sum(packet_lengths)
    
    # Determine protocol from first packet
    first_pkt = flow_packets[0]
    if TCP in first_pkt:
        protocol = "TCP"
        src_port = first_pkt[TCP].sport
        dst_port = first_pkt[TCP].dport
    elif UDP in first_pkt:
        protocol = "UDP"
        src_port = first_pkt[UDP].sport
        dst_port = first_pkt[UDP].dport
    else:
        protocol = "OTHER"
        src_port = 0
        dst_port = 0
    
    # Source and destination IPs
    if IP in first_pkt:
        src_ip = first_pkt[IP].src
        dst_ip = first_pkt[IP].dst
    else:
        src_ip = "Unknown"
        dst_ip = "Unknown"
    
    features = {
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'src_port': src_port,
        'dst_port': dst_port,
        'protocol': protocol,
        'start_time': start_time,
        'end_time': end_time,
        'duration_seconds': duration,
        'total_packets': total_packets,
        'total_bytes': total_bytes,
        'min_packet_len': min(packet_lengths),
        'max_packet_len': max(packet_lengths),
        'mean_packet_len': np.mean(packet_lengths),
        'std_packet_len': np.std(packet_lengths) if len(packet_lengths) > 1 else 0,
        'bytes_per_second': total_bytes / duration if duration > 0 else 0,
        'packets_per_second': total_packets / duration if duration > 0 else 0,
    }
    
    return features

print("=" * 60)
print("EXTRACTING FEATURES FROM FLOWS")
print("=" * 60)

# Read PCAP
packets = rdpcap(PCAP_PATH)
print(f"Loaded {len(packets)} packets")

# Group into flows
flows = defaultdict(list)
for packet in packets:
    flow_key = get_flow_key(packet)
    if flow_key:
        flows[flow_key].append(packet)

print(f"Found {len(flows)} flows")

# Extract features for each flow
all_features = []
for flow_id, flow_packets in flows.items():
    features = extract_features(flow_packets)
    features['flow_id'] = flow_id
    all_features.append(features)

# Convert to DataFrame
df = pd.DataFrame(all_features)

# Save to CSV
output_path = r"D:\ciciot2024-intrusion-detection\data\csv_outputs\extracted_features.csv"
df.to_csv(output_path, index=False)

print(f"\n Saved {len(df)} flows × {len(df.columns)} features")
print(f"  {output_path}")

print("\n" + "=" * 60)
print("FIRST 5 FLOWS - PREVIEW")
print("=" * 60)
print(df.head(5).to_string())

print("\n" + "=" * 60)
print("FEATURE SUMMARY")
print("=" * 60)
for col in df.columns:
    print(f"  - {col}")

print("\n Your first CSV file with flow features is ready!")