"""
STEP 4: Separate forward and backward packets
Forward = packets from initiator (who started the conversation)
Backward = packets from responder (replies)
"""

from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
import pandas as pd
import numpy as np

PCAP_PATH = r"D:\ciciot2024-intrusion-detection\data\raw_pcaps\DictionaryBruteForce.pcap"

def get_flow_key(packet):
    """Create unique flow identifier"""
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
    
    # Sort to make flow ID consistent regardless of direction
    # This helps identify who is the "initiator"
    if (src_ip, src_port) < (dst_ip, dst_port):
        flow_key = f"{src_ip}:{src_port}→{dst_ip}:{dst_port}_{protocol}"
        initiator_ip = src_ip
    else:
        flow_key = f"{dst_ip}:{dst_port}→{src_ip}:{src_port}_{protocol}"
        initiator_ip = dst_ip
    
    return flow_key, initiator_ip

print("=" * 60)
print("STEP 4: Separating Forward and Backward Packets")
print("=" * 60)

# Read packets
packets = rdpcap(PCAP_PATH)
print(f"Loaded {len(packets)} packets")

# Group flows with initiator info
flows = defaultdict(list)
flow_initiator = {}

for packet in packets:
    result = get_flow_key(packet)
    if result:
        flow_key, initiator_ip = result
        flows[flow_key].append(packet)
        if flow_key not in flow_initiator:
            flow_initiator[flow_key] = initiator_ip

print(f"Found {len(flows)} flows")

# Extract features with direction separation
all_features = []

for flow_id, flow_packets in flows.items():
    # Sort by time
    flow_packets.sort(key=lambda x: x.time)
    
    # Basic timing
    start_time = flow_packets[0].time
    end_time = flow_packets[-1].time
    duration = end_time - start_time
    
    initiator_ip = flow_initiator[flow_id]
    
    # Separate forward and backward
    fwd_packets = []
    bwd_packets = []
    
    for pkt in flow_packets:
        if IP in pkt:
            if pkt[IP].src == initiator_ip:
                fwd_packets.append(pkt)
            else:
                bwd_packets.append(pkt)
    
    # Forward statistics
    fwd_count = len(fwd_packets)
    fwd_bytes = sum(len(p) for p in fwd_packets)
    fwd_lengths = [len(p) for p in fwd_packets]
    
    # Backward statistics
    bwd_count = len(bwd_packets)
    bwd_bytes = sum(len(p) for p in bwd_packets)
    bwd_lengths = [len(p) for p in bwd_packets]
    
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
    
    features = {
        'flow_id': flow_id,
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'initiator_ip': initiator_ip,
        'protocol': protocol,
        'duration_seconds': duration,
        'total_packets': len(flow_packets),
        'total_bytes': sum(len(p) for p in flow_packets),
        
        # Forward features
        'fwd_packets': fwd_count,
        'fwd_bytes': fwd_bytes,
        'fwd_pkt_len_min': min(fwd_lengths) if fwd_lengths else 0,
        'fwd_pkt_len_max': max(fwd_lengths) if fwd_lengths else 0,
        'fwd_pkt_len_mean': np.mean(fwd_lengths) if fwd_lengths else 0,
        'fwd_pkt_len_std': np.std(fwd_lengths) if len(fwd_lengths) > 1 else 0,
        'fwd_packets_per_sec': fwd_count / duration if duration > 0 else 0,
        'fwd_bytes_per_sec': fwd_bytes / duration if duration > 0 else 0,
        
        # Backward features
        'bwd_packets': bwd_count,
        'bwd_bytes': bwd_bytes,
        'bwd_pkt_len_min': min(bwd_lengths) if bwd_lengths else 0,
        'bwd_pkt_len_max': max(bwd_lengths) if bwd_lengths else 0,
        'bwd_pkt_len_mean': np.mean(bwd_lengths) if bwd_lengths else 0,
        'bwd_pkt_len_std': np.std(bwd_lengths) if len(bwd_lengths) > 1 else 0,
        'bwd_packets_per_sec': bwd_count / duration if duration > 0 else 0,
        'bwd_bytes_per_sec': bwd_bytes / duration if duration > 0 else 0,
        
        # Ratios
        'fwd_bwd_ratio': fwd_count / bwd_count if bwd_count > 0 else fwd_count,
        'bytes_ratio': fwd_bytes / bwd_bytes if bwd_bytes > 0 else fwd_bytes,
    }
    
    all_features.append(features)

# Save to CSV
df = pd.DataFrame(all_features)
output_path = r"D:\ciciot2024-intrusion-detection\data\csv_outputs\forward_backward_features.csv"
df.to_csv(output_path, index=False)

print(f"\n Saved {len(df)} flows with forward/backward features")
print(f" {output_path}")

print("\n" + "=" * 60)
print("NEW FEATURES ADDED (compared to step 3):")
print("=" * 60)
new_features = ['fwd_packets', 'fwd_bytes', 'bwd_packets', 'bwd_bytes',
                'fwd_pkt_len_min', 'fwd_pkt_len_max', 'fwd_pkt_len_mean', 'fwd_pkt_len_std',
                'bwd_pkt_len_min', 'bwd_pkt_len_max', 'bwd_pkt_len_mean', 'bwd_pkt_len_std',
                'fwd_packets_per_sec', 'bwd_packets_per_sec', 'fwd_bytes_per_sec', 'bwd_bytes_per_sec',
                'fwd_bwd_ratio', 'bytes_ratio']
for f in new_features:
    print(f"  ✓ {f}")

print("\n Forward/Backward separation complete!")