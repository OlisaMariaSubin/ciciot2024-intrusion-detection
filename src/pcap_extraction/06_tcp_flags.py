"""
STEP 6: Add TCP Flag Features
SYN, ACK, FIN, RST, PSH flags - Critical for attack detection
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

def count_tcp_flags(packet, direction, is_initiator):
    """Count TCP flags based on packet direction"""
    if TCP not in packet:
        return {}
    
    flags = packet[TCP].flags
    counts = {}
    
    # Check each flag
    counts['syn'] = 1 if (flags & 0x02) else 0
    counts['ack'] = 1 if (flags & 0x10) else 0
    counts['fin'] = 1 if (flags & 0x01) else 0
    counts['rst'] = 1 if (flags & 0x04) else 0
    counts['psh'] = 1 if (flags & 0x08) else 0
    counts['urg'] = 1 if (flags & 0x20) else 0
    
    return counts

print("=" * 60)
print("STEP 6: Adding TCP Flag Features")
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

# Extract features with TCP flags
all_features = []

for flow_id, flow_packets in flows.items():
    # Sort by time
    flow_packets.sort(key=lambda x: float(x.time))
    
    # Basic timing
    start_time = float(flow_packets[0].time)
    end_time = float(flow_packets[-1].time)
    duration = end_time - start_time
    
    # Get initiator
    initiator_ip = flow_initiator[flow_id]
    
    # Initialize flag counters
    fwd_syn = fwd_ack = fwd_fin = fwd_rst = fwd_psh = fwd_urg = 0
    bwd_syn = bwd_ack = bwd_fin = bwd_rst = bwd_psh = bwd_urg = 0
    total_syn = total_ack = total_fin = total_rst = total_psh = total_urg = 0
    
    # Separate forward/backward and count flags
    fwd_packets = []
    bwd_packets = []
    fwd_bytes = 0
    bwd_bytes = 0
    
    for pkt in flow_packets:
        if IP not in pkt:
            continue
        
        if pkt[IP].src == initiator_ip:
            fwd_packets.append(pkt)
            fwd_bytes += len(pkt)
            direction = "fwd"
        else:
            bwd_packets.append(pkt)
            bwd_bytes += len(pkt)
            direction = "bwd"
        
        # Count TCP flags
        if TCP in pkt:
            flags = pkt[TCP].flags
            
            # Count by direction
            if direction == "fwd":
                if flags & 0x02: fwd_syn += 1
                if flags & 0x10: fwd_ack += 1
                if flags & 0x01: fwd_fin += 1
                if flags & 0x04: fwd_rst += 1
                if flags & 0x08: fwd_psh += 1
                if flags & 0x20: fwd_urg += 1
            else:
                if flags & 0x02: bwd_syn += 1
                if flags & 0x10: bwd_ack += 1
                if flags & 0x01: bwd_fin += 1
                if flags & 0x04: bwd_rst += 1
                if flags & 0x08: bwd_psh += 1
                if flags & 0x20: bwd_urg += 1
            
            # Total counts
            if flags & 0x02: total_syn += 1
            if flags & 0x10: total_ack += 1
            if flags & 0x01: total_fin += 1
            if flags & 0x04: total_rst += 1
            if flags & 0x08: total_psh += 1
            if flags & 0x20: total_urg += 1
    
    # Packet length stats
    all_lengths = [float(len(pkt)) for pkt in flow_packets]
    fwd_lengths = [float(len(pkt)) for pkt in fwd_packets]
    bwd_lengths = [float(len(pkt)) for pkt in bwd_packets]
    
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
    
    # Calculate IAT for forward packets (reuse from step 5 logic)
    fwd_timestamps = [float(pkt.time) for pkt in fwd_packets]
    bwd_timestamps = [float(pkt.time) for pkt in bwd_packets]
    
    # Build features
    features = {
        'flow_id': flow_id,
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'protocol': protocol,
        'duration_seconds': duration,
        'total_packets': len(flow_packets),
        'total_bytes': sum(all_lengths),
        'mean_packet_len': float(np.mean(all_lengths)) if all_lengths else 0,
        'fwd_packets': len(fwd_packets),
        'bwd_packets': len(bwd_packets),
        'fwd_bytes': fwd_bytes,
        'bwd_bytes': bwd_bytes,
        
        # TCP Flags - Total
        'syn_count': total_syn,
        'ack_count': total_ack,
        'fin_count': total_fin,
        'rst_count': total_rst,
        'psh_count': total_psh,
        'urg_count': total_urg,
        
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
        
        # Flag ratios (normalized)
        'syn_ratio': total_syn / len(flow_packets) if len(flow_packets) > 0 else 0,
        'ack_ratio': total_ack / len(flow_packets) if len(flow_packets) > 0 else 0,
        'rst_ratio': total_rst / len(flow_packets) if len(flow_packets) > 0 else 0,
    }
    
    all_features.append(features)

# Save to CSV
df = pd.DataFrame(all_features)
output_path = r"D:\ciciot2024-intrusion-detection\data\csv_outputs\tcp_flags_features.csv"
df.to_csv(output_path, index=False)

print(f"\n Saved {len(df)} flows with TCP flag features")
print(f" {output_path}")

print("\n" + "=" * 60)
print("TCP FLAG FEATURES ADDED:")
print("=" * 60)
flag_features = ['syn_count', 'ack_count', 'fin_count', 'rst_count', 'psh_count', 'urg_count',
                 'fwd_syn_count', 'fwd_ack_count', 'fwd_fin_count', 'fwd_rst_count', 'fwd_psh_count',
                 'bwd_syn_count', 'bwd_ack_count', 'bwd_fin_count', 'bwd_rst_count', 'bwd_psh_count',
                 'syn_ratio', 'ack_ratio', 'rst_ratio']
for f in flag_features:
    print(f"  ✓ {f}")

print("\n" + "=" * 60)
print("TOTAL FEATURES NOW:")
print("=" * 60)
print(f"Columns in CSV: {len(df.columns)}")

print("\n TCP Flag features added successfully!")
print("These are CRITICAL for detecting port scans and connection attacks.")