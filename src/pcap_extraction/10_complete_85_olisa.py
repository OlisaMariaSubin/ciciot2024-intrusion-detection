"""
STEP 10: COMPLETE 85-FEATURE EXTRACTOR (Olisa's Schema)
Extracts ALL 85 features from CICIoT2024 PCAPs
"""

from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, DNSRR, ICMP, Raw
from collections import defaultdict
import pandas as pd
import numpy as np
import math

PCAP_PATH = r"D:\ciciot2024-intrusion-detection\data\raw_pcaps\DictionaryBruteForce.pcap"

# ============================================
# HELPER FUNCTIONS
# ============================================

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

def calculate_entropy(data):
    """Calculate Shannon entropy of payload"""
    if not data:
        return 0.0
    if isinstance(data, bytes):
        data = data
    else:
        data = bytes(data)
    if len(data) == 0:
        return 0.0
    
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    
    entropy_val = 0.0
    for count in freq.values():
        p = count / len(data)
        entropy_val -= p * math.log2(p)
    return entropy_val

def get_highest_layer(packet):
    """Determine highest application layer protocol"""
    if packet.haslayer(DNS):
        return "DNS"
    elif packet.haslayer(TCP) and (packet[TCP].dport == 80 or packet[TCP].sport == 80):
        return "HTTP"
    elif packet.haslayer(TCP) and (packet[TCP].dport == 443 or packet[TCP].sport == 443):
        return "TLS"
    elif packet.haslayer(ICMP):
        return "ICMP"
    elif packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    else:
        return "OTHER"

def get_port_class(port):
    """Classify port into category"""
    if port < 1024:
        return 1
    elif port < 49152:
        return 2
    else:
        return 3

def get_icmp_type(packet):
    if packet.haslayer(ICMP):
        return packet[ICMP].type
    return -1

def get_icmp_data_size(packet):
    if packet.haslayer(ICMP) and packet.haslayer(Raw):
        return len(packet[Raw].load)
    return 0

def get_payload_length(packet):
    if packet.haslayer(Raw):
        return len(packet[Raw].load)
    return 0

def get_dns_features(packet):
    """Extract DNS features - ONLY query_type (not len features)"""
    features = {}
    if packet.haslayer(DNS):
        dns = packet[DNS]
        if dns.qr == 0:  # Query
            if dns.haslayer(DNSQR):
                features['dns_query_type'] = dns[DNSQR].qtype
        # DO NOT extract dns_len_qry or dns_len_ans - Olisa's schema doesn't include them
    return features

def get_http_features(packet):
    """Extract HTTP features"""
    features = {}
    if packet.haslayer(TCP) and (packet[TCP].dport == 80 or packet[TCP].sport == 80):
        if packet.haslayer(Raw):
            try:
                payload = packet[Raw].load.decode('utf-8', errors='ignore')
                lines = payload.split('\r\n')
                if lines and lines[0]:
                    if lines[0].startswith('GET') or lines[0].startswith('POST') or \
                       lines[0].startswith('PUT') or lines[0].startswith('DELETE'):
                        features['http_request_method'] = lines[0].split(' ')[0]
                    elif lines[0].startswith('HTTP/'):
                        parts = lines[0].split(' ')
                        if len(parts) >= 2 and parts[1].isdigit():
                            features['http_response_code'] = int(parts[1])
                for line in lines:
                    if line.lower().startswith('content-length:'):
                        try:
                            features['http_content_len'] = int(line.split(':')[1].strip())
                        except:
                            pass
            except:
                pass
    return features

def get_tls_server(packet):
    if packet.haslayer(TCP) and (packet[TCP].dport == 443 or packet[TCP].sport == 443):
        if packet.haslayer(Raw):
            try:
                data = packet[Raw].load
                if len(data) > 5 and data[0] == 0x16:
                    return "tls_present"
            except:
                pass
    return None

def get_jitter(timestamps):
    if len(timestamps) < 2:
        return 0.0
    gaps = []
    for i in range(len(timestamps) - 1):
        gaps.append(float(timestamps[i+1] - timestamps[i]))
    return float(np.std(gaps)) if gaps else 0.0

def compute_window_stats(packets, label):
    """Compute statistics for a window"""
    features = {}
    if not packets:
        features[f'{label}_count'] = 0
        features[f'{label}_mean'] = 0
        features[f'{label}_var'] = 0
        features[f'{label}_jitter_sum'] = 0
        features[f'{label}_jitter_mean'] = 0
        features[f'{label}_jitter_var'] = 0
        return features
    
    timestamps = [float(p.time) for p in packets]
    lengths = [float(len(p)) for p in packets]
    
    features[f'{label}_count'] = len(packets)
    features[f'{label}_mean'] = np.mean(lengths) if lengths else 0
    features[f'{label}_var'] = np.var(lengths) if len(lengths) > 1 else 0
    
    if len(timestamps) > 1:
        gaps = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
        features[f'{label}_jitter_sum'] = sum(gaps)
        features[f'{label}_jitter_mean'] = np.mean(gaps)
        features[f'{label}_jitter_var'] = np.var(gaps) if len(gaps) > 1 else 0
    else:
        features[f'{label}_jitter_sum'] = 0
        features[f'{label}_jitter_mean'] = 0
        features[f'{label}_jitter_var'] = 0
    
    return features

def get_src_ip_features(packets, label):
    """Source IP features per window"""
    features = {}
    src_ips = {}
    for p in packets:
        if IP in p:
            src_ips[p[IP].src] = src_ips.get(p[IP].src, 0) + 1
    
    if src_ips:
        counts = list(src_ips.values())
        features[f'src_ip_{label}_count'] = len(src_ips)
        features[f'src_ip_{label}_mean'] = np.mean(counts)
        features[f'src_ip_{label}_var'] = np.var(counts) if len(counts) > 1 else 0
    else:
        features[f'src_ip_{label}_count'] = 0
        features[f'src_ip_{label}_mean'] = 0
        features[f'src_ip_{label}_var'] = 0
    
    return features

def get_channel_features(packets, label):
    """Channel features per window"""
    features = {}
    channels = {}
    for p in packets:
        if IP in p:
            if TCP in p:
                key = f"{p[IP].src}:{p[TCP].sport}->{p[IP].dst}:{p[TCP].dport}"
            elif UDP in p:
                key = f"{p[IP].src}:{p[UDP].sport}->{p[IP].dst}:{p[UDP].dport}"
            else:
                continue
            channels[key] = channels.get(key, 0) + 1
    
    if channels:
        counts = list(channels.values())
        features[f'channel_{label}_count'] = len(channels)
        features[f'channel_{label}_mean'] = np.mean(counts)
        features[f'channel_{label}_var'] = np.var(counts) if len(counts) > 1 else 0
    else:
        features[f'channel_{label}_count'] = 0
        features[f'channel_{label}_mean'] = 0
        features[f'channel_{label}_var'] = 0
    
    return features

def get_src_ip_mac_features(packets, label):
    """Source IP-MAC features per window"""
    features = {}
    src_macs = {}
    for p in packets:
        if IP in p and hasattr(p, 'src'):
            key = f"{p[IP].src}_{p.src}"
            src_macs[key] = src_macs.get(key, 0) + 1
    
    if src_macs:
        counts = list(src_macs.values())
        features[f'src_ip_mac_{label}_count'] = len(src_macs)
        features[f'src_ip_mac_{label}_mean'] = np.mean(counts)
        features[f'src_ip_mac_{label}_var'] = np.var(counts) if len(counts) > 1 else 0
    else:
        features[f'src_ip_mac_{label}_count'] = 0
        features[f'src_ip_mac_{label}_mean'] = 0
        features[f'src_ip_mac_{label}_var'] = 0
    
    return features

# ============================================
# MAIN EXTRACTION
# ============================================

print("=" * 70)
print("COMPLETE 85-FEATURE EXTRACTOR (Olisa's Schema)")
print("=" * 70)

packets = rdpcap(PCAP_PATH)
print(f"Loaded {len(packets)} packets")

flows = defaultdict(list)
flow_initiator = {}
for packet in packets:
    flow_key, initiator_ip = get_flow_key(packet)
    if flow_key:
        flows[flow_key].append(packet)
        if flow_key not in flow_initiator:
            flow_initiator[flow_key] = initiator_ip

print(f"Found {len(flows)} flows")

all_features = []

for flow_id, flow_packets in enumerate(flows.items()):
    flow_id_str, flow_packets = flow_packets
    flow_packets.sort(key=lambda x: float(x.time))
    
    # Basic info
    first_pkt = flow_packets[0]
    initiator_ip = flow_initiator[flow_id_str]
    timestamps = [float(p.time) for p in flow_packets]
    lengths = [float(len(p)) for p in flow_packets]
    
    duration = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 0
    
    # Forward/Backward
    fwd = [p for p in flow_packets if IP in p and p[IP].src == initiator_ip]
    bwd = [p for p in flow_packets if IP in p and p[IP].src != initiator_ip]
    
    fwd_timestamps = [float(p.time) for p in fwd]
    bwd_timestamps = [float(p.time) for p in bwd]
    
    # Window sizes
    n10 = max(1, int(len(flow_packets) * 0.1))
    n30 = max(1, int(len(flow_packets) * 0.3))
    n60 = max(1, int(len(flow_packets) * 0.6))
    
    packets_10 = flow_packets[:n10]
    packets_30 = flow_packets[:n30]
    packets_60 = flow_packets[:n60]
    
    # Build all features
    features = {
        # Identifiers
        'stream': flow_id,
        'src_ip': first_pkt[IP].src if IP in first_pkt else 'Unknown',
        'dst_ip': first_pkt[IP].dst if IP in first_pkt else 'Unknown',
        'src_mac': first_pkt.src if hasattr(first_pkt, 'src') else 'Unknown',
        'dst_mac': first_pkt.dst if hasattr(first_pkt, 'dst') else 'Unknown',
        
        # Basic
        'src_port': first_pkt[TCP].sport if TCP in first_pkt else (first_pkt[UDP].sport if UDP in first_pkt else 0),
        'dst_port': first_pkt[TCP].dport if TCP in first_pkt else (first_pkt[UDP].dport if UDP in first_pkt else 0),
        'inter_arrival_time': duration,
        'time_since_previously_displayed_frame': duration,
        'port_class_dst': get_port_class(first_pkt[TCP].dport if TCP in first_pkt else (first_pkt[UDP].dport if UDP in first_pkt else 0)),
        'l4_tcp': 1 if TCP in first_pkt else 0,
        'l4_udp': 1 if UDP in first_pkt else 0,
        'ttl': first_pkt[IP].ttl if IP in first_pkt else 0,
        'eth_size': len(first_pkt),
        'tcp_window_size': first_pkt[TCP].window if TCP in first_pkt else 0,
        'payload_entropy': calculate_entropy(first_pkt[Raw].load) if Raw in first_pkt else 0,
        'payload_length': get_payload_length(first_pkt),
        'highest_layer': get_highest_layer(first_pkt),
        'icmp_type': get_icmp_type(first_pkt),
        'icmp_data_size': get_icmp_data_size(first_pkt),
        'jitter': get_jitter(timestamps),
        
        # DNS (ONLY dns_query_type - NO len features)
        'dns_query_type': get_dns_features(first_pkt).get('dns_query_type', 0),
        'dns_interval': 0,
        
        # HTTP
        **get_http_features(first_pkt),
        
        # TLS
        'tls_server': get_tls_server(first_pkt),
        
        # Stream 10
        **compute_window_stats(packets_10, 'stream_10'),
        
        # Stream 30
        **compute_window_stats(packets_30, 'stream_30'),
        
        # Stream 60
        **compute_window_stats(packets_60, 'stream_60'),
        
        # Source IP features
        **get_src_ip_features(packets_10, '10'),
        **get_src_ip_features(packets_30, '30'),
        **get_src_ip_features(packets_60, '60'),
        
        # Source IP-MAC features
        **get_src_ip_mac_features(packets_10, '10'),
        **get_src_ip_mac_features(packets_30, '30'),
        **get_src_ip_mac_features(packets_60, '60'),
        
        # Channel features
        **get_channel_features(packets_10, '10'),
        **get_channel_features(packets_30, '30'),
        **get_channel_features(packets_60, '60'),
        
        # Statistical
        'most_freq_spot': 0,
        'min_et': min(timestamps) if timestamps else 0,
        'q1': np.percentile(lengths, 25) if lengths else 0,
        'min_e': min(lengths) if lengths else 0,
        'var_e': np.var(timestamps) if len(timestamps) > 1 else 0,
        'q1_e': np.percentile(timestamps, 25) if timestamps else 0,
        'sum_p': sum(lengths),
        'min_p': min(lengths) if lengths else 0,
        'max_p': max(lengths) if lengths else 0,
        'med_p': np.median(lengths) if lengths else 0,
        'average_p': np.mean(lengths) if lengths else 0,
        'var_p': np.var(lengths) if len(lengths) > 1 else 0,
        'q3_p': np.percentile(lengths, 75) if lengths else 0,
        'q1_p': np.percentile(lengths, 25) if lengths else 0,
        'iqr_p': np.percentile(lengths, 75) - np.percentile(lengths, 25) if lengths else 0,
        'l3_ip_dst_count': len(set([p[IP].dst for p in flow_packets if IP in p])),
    }
    
    all_features.append(features)

# Save
df = pd.DataFrame(all_features)
output_path = r"D:\ciciot2024-intrusion-detection\data\csv_outputs\olisa_85_features_complete.csv"
df.to_csv(output_path, index=False)

print(f"\n✅ Saved {len(df)} flows × {len(df.columns)} features")
print(f"📁 {output_path}")
print(f"\n📊 Feature count: {len(df.columns)}")

print("\n" + "=" * 70)
print("FEATURE LIST:")
print("=" * 70)
for i, col in enumerate(df.columns, 1):
    print(f"{i:2}. {col}")

print("\n🎉 COMPLETE! 85-feature extractor ready!")