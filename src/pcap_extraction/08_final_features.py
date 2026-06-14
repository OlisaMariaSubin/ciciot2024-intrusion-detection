"""
STEP 8: COMPLETE 85-FEATURE EXTRACTOR
Consolidates all features: Basic, Direction, IAT, TCP Flags, Rate/Ratio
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

def calculate_iat_stats(timestamps):
    """Calculate inter-arrival time statistics - FIXED key names"""
    if len(timestamps) < 2:
        return {
            'min': 0.0,
            'max': 0.0,
            'mean': 0.0,
            'std': 0.0,
            'variance': 0.0,
        }
    
    gaps = []
    for i in range(len(timestamps) - 1):
        gap = float(timestamps[i+1] - timestamps[i])
        gaps.append(gap)
    
    return {
        'min': float(min(gaps)),
        'max': float(max(gaps)),
        'mean': float(np.mean(gaps)),
        'std': float(np.std(gaps)),
        'variance': float(np.var(gaps)),
    }

print("=" * 70)
print("COMPLETE 85-FEATURE EXTRACTOR - CICIoT2024")
print("=" * 70)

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

# Extract ALL features
all_features = []

for idx, (flow_id, flow_packets) in enumerate(flows.items()):
    if idx % 1000 == 0:
        print(f"Processing flow {idx}/{len(flows)}...")
    
    # Sort by time
    flow_packets.sort(key=lambda x: float(x.time))
    
    # === BASIC TIME FEATURES ===
    start_time = float(flow_packets[0].time)
    end_time = float(flow_packets[-1].time)
    duration = max(end_time - start_time, 0.001)
    
    # === PACKET STATISTICS ===
    total_packets = len(flow_packets)
    packet_lengths = [float(len(pkt)) for pkt in flow_packets]
    total_bytes = sum(packet_lengths)
    
    # === DIRECTION SEPARATION ===
    initiator_ip = flow_initiator[flow_id]
    fwd_packets = []
    bwd_packets = []
    fwd_bytes = 0
    bwd_bytes = 0
    fwd_timestamps = []
    bwd_timestamps = []
    
    # TCP Flag counters
    fwd_syn = fwd_ack = fwd_fin = fwd_rst = fwd_psh = 0
    bwd_syn = bwd_ack = bwd_fin = bwd_rst = bwd_psh = 0
    total_syn = total_ack = total_fin = total_rst = total_psh = 0
    
    for pkt in flow_packets:
        if IP not in pkt:
            continue
        
        pkt_time = float(pkt.time)
        pkt_len = float(len(pkt))
        
        if pkt[IP].src == initiator_ip:
            fwd_packets.append(pkt)
            fwd_bytes += pkt_len
            fwd_timestamps.append(pkt_time)
            direction = "fwd"
        else:
            bwd_packets.append(pkt)
            bwd_bytes += pkt_len
            bwd_timestamps.append(pkt_time)
            direction = "bwd"
        
        # Count TCP flags
        if TCP in pkt:
            flags = pkt[TCP].flags
            if flags & 0x02:
                total_syn += 1
                if direction == "fwd":
                    fwd_syn += 1
                else:
                    bwd_syn += 1
            if flags & 0x10:
                total_ack += 1
                if direction == "fwd":
                    fwd_ack += 1
                else:
                    bwd_ack += 1
            if flags & 0x01:
                total_fin += 1
                if direction == "fwd":
                    fwd_fin += 1
                else:
                    bwd_fin += 1
            if flags & 0x04:
                total_rst += 1
                if direction == "fwd":
                    fwd_rst += 1
                else:
                    bwd_rst += 1
            if flags & 0x08:
                total_psh += 1
                if direction == "fwd":
                    fwd_psh += 1
                else:
                    bwd_psh += 1
    
    fwd_count = len(fwd_packets)
    bwd_count = len(bwd_packets)
    
    # === PACKET LENGTH STATISTICS ===
    fwd_lengths = [float(len(p)) for p in fwd_packets]
    bwd_lengths = [float(len(p)) for p in bwd_packets]
    
    # === IAT STATISTICS (FIXED - using correct key names) ===
    iat_all = calculate_iat_stats([float(p.time) for p in flow_packets])
    iat_fwd = calculate_iat_stats(fwd_timestamps)
    iat_bwd = calculate_iat_stats(bwd_timestamps)
    
    # === RATE FEATURES ===
    packets_per_sec = total_packets / duration
    bytes_per_sec = total_bytes / duration
    fwd_packets_per_sec = fwd_count / duration
    bwd_packets_per_sec = bwd_count / duration
    fwd_bytes_per_sec = fwd_bytes / duration
    bwd_bytes_per_sec = bwd_bytes / duration
    
    # === RATIO FEATURES ===
    fwd_pkt_ratio = fwd_count / total_packets if total_packets > 0 else 0
    bwd_pkt_ratio = bwd_count / total_packets if total_packets > 0 else 0
    down_up_ratio = bwd_bytes / fwd_bytes if fwd_bytes > 0 else 0
    
    # === AVERAGE PACKET SIZES ===
    avg_fwd_pkt_size = fwd_bytes / fwd_count if fwd_count > 0 else 0
    avg_bwd_pkt_size = bwd_bytes / bwd_count if bwd_count > 0 else 0
    avg_pkt_size = total_bytes / total_packets if total_packets > 0 else 0
    
    # === PROTOCOL ===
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
    
    # === COMPLETE FEATURE DICTIONARY (FIXED - using correct key names) ===
    features = {
        # Identifiers
        'flow_id': flow_id,
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'protocol': protocol,
        
        # Basic time
        'duration_seconds': duration,
        
        # Packet counts
        'total_packets': total_packets,
        'total_bytes': total_bytes,
        'fwd_packets': fwd_count,
        'bwd_packets': bwd_count,
        'fwd_bytes': fwd_bytes,
        'bwd_bytes': bwd_bytes,
        
        # Packet length stats
        'min_pkt_len': min(packet_lengths) if packet_lengths else 0,
        'max_pkt_len': max(packet_lengths) if packet_lengths else 0,
        'mean_pkt_len': np.mean(packet_lengths) if packet_lengths else 0,
        'std_pkt_len': np.std(packet_lengths) if len(packet_lengths) > 1 else 0,
        
        # IAT features - All (FIXED key names)
        'iat_min': iat_all['min'],
        'iat_max': iat_all['max'],
        'iat_mean': iat_all['mean'],
        'iat_std': iat_all['std'],
        'iat_variance': iat_all['variance'],
        
        # IAT features - Forward (FIXED key names)
        'fwd_iat_min': iat_fwd['min'],
        'fwd_iat_max': iat_fwd['max'],
        'fwd_iat_mean': iat_fwd['mean'],
        'fwd_iat_std': iat_fwd['std'],
        
        # IAT features - Backward (FIXED key names)
        'bwd_iat_min': iat_bwd['min'],
        'bwd_iat_max': iat_bwd['max'],
        'bwd_iat_mean': iat_bwd['mean'],
        'bwd_iat_std': iat_bwd['std'],
        
        # TCP Flags - Total
        'syn_count': total_syn,
        'ack_count': total_ack,
        'fin_count': total_fin,
        'rst_count': total_rst,
        'psh_count': total_psh,
        
        # TCP Flags - Forward
        'fwd_syn_count': fwd_syn,
        'fwd_ack_count': fwd_ack,
        'fwd_fin_count': fwd_fin,
        'fwd_rst_count': fwd_rst,
        'fwd_psh_count': fwd_psh,
        
        # TCP Flags - Backward
        'bwd_syn_count': bwd_syn,
        'bwd_ack_count': bwd_ack,
        'bwd_fin_count': bwd_fin,
        'bwd_rst_count': bwd_rst,
        'bwd_psh_count': bwd_psh,
        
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
        'down_up_ratio': down_up_ratio,
        
        # Size features
        'avg_fwd_pkt_size': avg_fwd_pkt_size,
        'avg_bwd_pkt_size': avg_bwd_pkt_size,
        'avg_pkt_size': avg_pkt_size,
    }
    
    all_features.append(features)

# Create DataFrame and save
df = pd.DataFrame(all_features)
output_path = r"D:\ciciot2024-intrusion-detection\data\csv_outputs\complete_85_features.csv"
df.to_csv(output_path, index=False)

print("\n" + "=" * 70)
print(" COMPLETE FEATURE EXTRACTION FINISHED!")
print("=" * 70)
print(f" Output: {output_path}")
print(f" Flows processed: {len(df)}")
print(f" Features extracted: {len(df.columns)}")

print("\n" + "=" * 70)
print("FEATURE LIST:")
print("=" * 70)
for i, col in enumerate(df.columns, 1):
    print(f"{i:2}. {col}")

print("\n CONGRATULATIONS! Your feature extractor is complete!")
print("   You can now use this CSV for Task 3 (Dataset Harmonization)")