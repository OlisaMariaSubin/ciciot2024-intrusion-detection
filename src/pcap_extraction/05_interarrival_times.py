"""
STEP 5: Add Inter-Arrival Times (IAT) Features
Fixed: No Decimal/NumPy conflict
"""

from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
import pandas as pd
import numpy as np

PCAP_PATH = r"D:\ciciot2024-intrusion-detection\data\raw_pcaps\DictionaryBruteForce.pcap"

def get_flow_key(packet):
    """Create unique flow identifier with direction handling"""
    if IP not in packet:
        return None, None
    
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
        return None, None
    
    # Sort to make flow ID consistent
    if (src_ip, src_port) < (dst_ip, dst_port):
        flow_key = f"{src_ip}:{src_port}→{dst_ip}:{dst_port}_{protocol}"
        initiator_ip = src_ip
    else:
        flow_key = f"{dst_ip}:{dst_port}→{src_ip}:{src_port}_{protocol}"
        initiator_ip = dst_ip
    
    return flow_key, initiator_ip

def calculate_iat_stats(timestamps):
    """Calculate inter-arrival time statistics - FIXED VERSION"""
    if len(timestamps) < 2:
        return {
            'iat_min': 0.0,
            'iat_max': 0.0,
            'iat_mean': 0.0,
            'iat_std': 0.0,
            'iat_variance': 0.0,
        }
    
    # Convert to regular float to avoid Decimal/NumPy issues
    gaps = []
    for i in range(len(timestamps) - 1):
        gap = float(timestamps[i+1] - timestamps[i])  # Convert to float
        gaps.append(gap)
    
    if not gaps:
        return {
            'iat_min': 0.0,
            'iat_max': 0.0,
            'iat_mean': 0.0,
            'iat_std': 0.0,
            'iat_variance': 0.0,
        }
    
    return {
        'iat_min': float(min(gaps)),
        'iat_max': float(max(gaps)),
        'iat_mean': float(np.mean(gaps)),
        'iat_std': float(np.std(gaps)),
        'iat_variance': float(np.var(gaps)),
    }

print("=" * 60)
print("STEP 5: Adding Inter-Arrival Time Features")
print("=" * 60)

# Read packets
packets = rdpcap(PCAP_PATH)
print(f"Loaded {len(packets)} packets")

# Group flows
flows = defaultdict(list)
flow_initiator = {}

for packet in packets:
    flow_key, initiator_ip = get_flow_key(packet)
    if flow_key:
        flows[flow_key].append(packet)
        if flow_key not in flow_initiator:
            flow_initiator[flow_key] = initiator_ip

print(f"Found {len(flows)} flows")

# Extract features with IAT
all_features = []

for flow_id, flow_packets in flows.items():
    # Sort by time
    flow_packets.sort(key=lambda x: float(x.time))  # Convert to float
    
    # Basic timing
    start_time = float(flow_packets[0].time)
    end_time = float(flow_packets[-1].time)
    duration = end_time - start_time
    
    # Get all timestamps as floats
    all_timestamps = [float(pkt.time) for pkt in flow_packets]
    
    # Calculate IAT for ALL packets
    iat_all = calculate_iat_stats(all_timestamps)
    
    # Separate forward/backward
    initiator_ip = flow_initiator[flow_id]
    fwd_timestamps = []
    bwd_timestamps = []
    fwd_bytes = 0
    bwd_bytes = 0
    
    for pkt in flow_packets:
        if IP in pkt:
            if pkt[IP].src == initiator_ip:
                fwd_timestamps.append(float(pkt.time))
                fwd_bytes += len(pkt)
            else:
                bwd_timestamps.append(float(pkt.time))
                bwd_bytes += len(pkt)
    
    # Calculate IAT for forward and backward
    iat_fwd = calculate_iat_stats(fwd_timestamps)
    iat_bwd = calculate_iat_stats(bwd_timestamps)
    
    # Basic packet stats
    total_packets = len(flow_packets)
    packet_lengths = [float(len(pkt)) for pkt in flow_packets]  # Convert to float
    total_bytes = sum(packet_lengths)
    
    # Protocol info
    first_pkt = flow_packets[0]
    if TCP in first_pkt:
        protocol = "TCP"
    elif UDP in first_pkt:
        protocol = "UDP"
    else:
        protocol = "OTHER"
    
    if IP in first_pkt:
        src_ip = first_pkt[IP].src
        dst_ip = first_pkt[IP].dst
    else:
        src_ip = "Unknown"
        dst_ip = "Unknown"
    
    # Calculate packet length stats safely
    if packet_lengths:
        mean_pkt_len = float(np.mean(packet_lengths))
        std_pkt_len = float(np.std(packet_lengths)) if len(packet_lengths) > 1 else 0.0
    else:
        mean_pkt_len = 0.0
        std_pkt_len = 0.0
    
    # Build features dictionary
    features = {
        'flow_id': flow_id,
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'protocol': protocol,
        'duration_seconds': duration,
        'total_packets': total_packets,
        'total_bytes': total_bytes,
        'mean_packet_len': mean_pkt_len,
        'std_packet_len': std_pkt_len,
        
        # Inter-arrival times - ALL packets
        'iat_min': iat_all['iat_min'],
        'iat_max': iat_all['iat_max'],
        'iat_mean': iat_all['iat_mean'],
        'iat_std': iat_all['iat_std'],
        'iat_variance': iat_all['iat_variance'],
        
        # Inter-arrival times - FORWARD packets
        'fwd_iat_min': iat_fwd['iat_min'],
        'fwd_iat_max': iat_fwd['iat_max'],
        'fwd_iat_mean': iat_fwd['iat_mean'],
        'fwd_iat_std': iat_fwd['iat_std'],
        
        # Inter-arrival times - BACKWARD packets
        'bwd_iat_min': iat_bwd['iat_min'],
        'bwd_iat_max': iat_bwd['iat_max'],
        'bwd_iat_mean': iat_bwd['iat_mean'],
        'bwd_iat_std': iat_bwd['iat_std'],
        
        # Forward/Backward counts and bytes
        'fwd_packets': len(fwd_timestamps),
        'bwd_packets': len(bwd_timestamps),
        'fwd_bytes': fwd_bytes,
        'bwd_bytes': bwd_bytes,
    }
    
    all_features.append(features)

# Save to CSV
df = pd.DataFrame(all_features)
output_path = r"D:\ciciot2024-intrusion-detection\data\csv_outputs\iat_features.csv"
df.to_csv(output_path, index=False)

print(f"\n Saved {len(df)} flows with Inter-Arrival Time features")
print(f" {output_path}")

print("\n" + "=" * 60)
print("IAT FEATURES ADDED:")
print("=" * 60)
iat_features = ['iat_min', 'iat_max', 'iat_mean', 'iat_std', 'iat_variance',
                'fwd_iat_min', 'fwd_iat_max', 'fwd_iat_mean', 'fwd_iat_std',
                'bwd_iat_min', 'bwd_iat_max', 'bwd_iat_mean', 'bwd_iat_std']
for f in iat_features:
    print(f"  ✓ {f}")

print("\n" + "=" * 60)
print("TOTAL FEATURES NOW:")
print("=" * 60)
print(f"Columns in CSV: {len(df.columns)}")
print(f"\nColumn names: {df.columns.tolist()}")

print("\n Inter-Arrival Time features added successfully!")
print("These are CRITICAL for detecting DDoS and timing-based attacks.")