"""
STEP 7: Add Rate & Ratio Features
Packets per second, bytes per second, and various ratios
"""

from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
import pandas as pd
import numpy as np

PCAP_PATH = r"D:\ciciot2024-intrusion-detection\data\raw_pcaps\DictionaryBruteForce.pcap"

def get_flow_key(packet):
    """Create unique flow identifier"""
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
    
    if (src_ip, src_port) < (dst_ip, dst_port):
        flow_key = f"{src_ip}:{src_port}→{dst_ip}:{dst_port}_{protocol}"
        initiator_ip = src_ip
    else:
        flow_key = f"{dst_ip}:{dst_port}→{src_ip}:{src_port}_{protocol}"
        initiator_ip = dst_ip
    
    return flow_key, initiator_ip

print("=" * 60)
print("STEP 7: Adding Rate & Ratio Features")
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

# Extract rate features
all_features = []

for flow_id, flow_packets in flows.items():
    # Sort by time
    flow_packets.sort(key=lambda x: float(x.time))
    
    # Basic timing
    start_time = float(flow_packets[0].time)
    end_time = float(flow_packets[-1].time)
    duration = end_time - start_time
    
    if duration <= 0:
        duration = 0.001  # Avoid division by zero
    
    # Get initiator
    initiator_ip = flow_initiator[flow_id]
    
    # Separate forward/backward
    fwd_packets = []
    bwd_packets = []
    fwd_bytes = 0
    bwd_bytes = 0
    fwd_tcp_flags = []
    bwd_tcp_flags = []
    
    for pkt in flow_packets:
        if IP not in pkt:
            continue
        
        if pkt[IP].src == initiator_ip:
            fwd_packets.append(pkt)
            fwd_bytes += len(pkt)
            if TCP in pkt:
                fwd_tcp_flags.append(pkt[TCP].flags)
        else:
            bwd_packets.append(pkt)
            bwd_bytes += len(pkt)
            if TCP in pkt:
                bwd_tcp_flags.append(pkt[TCP].flags)
    
    total_packets = len(flow_packets)
    total_bytes = fwd_bytes + bwd_bytes
    
    # Rates
    packets_per_sec = total_packets / duration
    bytes_per_sec = total_bytes / duration
    fwd_packets_per_sec = len(fwd_packets) / duration
    bwd_packets_per_sec = len(bwd_packets) / duration
    fwd_bytes_per_sec = fwd_bytes / duration
    bwd_bytes_per_sec = bwd_bytes / duration
    
    # Ratios
    fwd_pkt_ratio = len(fwd_packets) / total_packets if total_packets > 0 else 0
    bwd_pkt_ratio = len(bwd_packets) / total_packets if total_packets > 0 else 0
    fwd_byte_ratio = fwd_bytes / total_bytes if total_bytes > 0 else 0
    bwd_byte_ratio = bwd_bytes / total_bytes if total_bytes > 0 else 0
    
    # Forward/Backward ratio (down/up)
    down_up_ratio = bwd_bytes / fwd_bytes if fwd_bytes > 0 else 0
    
    # Average packet sizes
    avg_fwd_pkt_size = fwd_bytes / len(fwd_packets) if len(fwd_packets) > 0 else 0
    avg_bwd_pkt_size = bwd_bytes / len(bwd_packets) if len(bwd_packets) > 0 else 0
    avg_pkt_size = total_bytes / total_packets if total_packets > 0 else 0
    
    # Bulk rate (if large transfer)
    bulk_rate_fwd = fwd_bytes / duration if fwd_bytes > 10000 else 0
    bulk_rate_bwd = bwd_bytes / duration if bwd_bytes > 10000 else 0
    
    # Protocol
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
    
    # Build features
    features = {
        'flow_id': flow_id,
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'protocol': protocol,
        'duration_seconds': duration,
        'total_packets': total_packets,
        'total_bytes': total_bytes,
        
        # Rate features
        'packets_per_sec': packets_per_sec,
        'bytes_per_sec': bytes_per_sec,
        'fwd_packets_per_sec': fwd_packets_per_sec,
        'bwd_packets_per_sec': bwd_packets_per_sec,
        'fwd_bytes_per_sec': fwd_bytes_per_sec,
        'bwd_bytes_per_sec': bwd_bytes_per_sec,
        
        # Ratio features
        'fwd_pkt_ratio': fwd_pkt_ratio,
        'bwd_pkt_ratio': bwd_pkt_ratio,
        'fwd_byte_ratio': fwd_byte_ratio,
        'bwd_byte_ratio': bwd_byte_ratio,
        'down_up_ratio': down_up_ratio,
        
        # Packet size features
        'avg_fwd_pkt_size': avg_fwd_pkt_size,
        'avg_bwd_pkt_size': avg_bwd_pkt_size,
        'avg_pkt_size': avg_pkt_size,
        
        # Bulk rates
        'bulk_rate_fwd': bulk_rate_fwd,
        'bulk_rate_bwd': bulk_rate_bwd,
        
        # Counts (for reference)
        'fwd_packets': len(fwd_packets),
        'bwd_packets': len(bwd_packets),
        'fwd_bytes': fwd_bytes,
        'bwd_bytes': bwd_bytes,
    }
    
    all_features.append(features)

# Save to CSV
df = pd.DataFrame(all_features)
output_path = r"D:\ciciot2024-intrusion-detection\data\csv_outputs\rate_features.csv"
df.to_csv(output_path, index=False)

print(f"\n Saved {len(df)} flows with rate/ratio features")
print(f" {output_path}")

print("\n" + "=" * 60)
print("RATE & RATIO FEATURES ADDED:")
print("=" * 60)
rate_features = ['packets_per_sec', 'bytes_per_sec', 'fwd_packets_per_sec', 'bwd_packets_per_sec',
                 'fwd_bytes_per_sec', 'bwd_bytes_per_sec', 'fwd_pkt_ratio', 'bwd_pkt_ratio',
                 'fwd_byte_ratio', 'bwd_byte_ratio', 'down_up_ratio', 'avg_fwd_pkt_size',
                 'avg_bwd_pkt_size', 'avg_pkt_size', 'bulk_rate_fwd', 'bulk_rate_bwd']
for f in rate_features:
    print(f"  ✓ {f}")

print("\n" + "=" * 60)
print("TOTAL FEATURES NOW:")
print("=" * 60)
print(f"Columns in CSV: {len(df.columns)}")

print("\n Rate & Ratio features added successfully!")