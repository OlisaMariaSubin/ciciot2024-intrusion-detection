"""
STEP 2: Group packets into flows (conversations)
"""

from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict

PCAP_PATH = r"D:\ciciot2024-intrusion-detection\data\raw_pcaps\DictionaryBruteForce.pcap"

def get_flow_key(packet):
    """Create unique ID for each flow using 5-tuple"""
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

print("=" * 60)
print("Grouping packets into flows")
print("=" * 60)

# Read packets
packets = rdpcap(PCAP_PATH)
print(f"Loaded {len(packets)} packets")

# Group packets by flow
flows = defaultdict(list)
for packet in packets:
    flow_key = get_flow_key(packet)
    if flow_key:
        flows[flow_key].append(packet)

print(f"\n Found {len(flows)} unique flows")
print(f"Average packets per flow: {len(packets)/len(flows):.1f}")

print("\n" + "=" * 60)
print("First 5 flows:")
print("=" * 60)

for i, (flow_id, flow_packets) in enumerate(list(flows.items())[:5]):
    print(f"\n--- Flow {i+1} ---")
    print(f"  Flow ID: {flow_id}")
    print(f"  Packets: {len(flow_packets)}")
    
    first_pkt = flow_packets[0]
    last_pkt = flow_packets[-1]
    duration = last_pkt.time - first_pkt.time
    print(f"  Duration: {duration:.4f} seconds")
    print(f"  Start time: {first_pkt.time:.4f}")
    print(f"  End time: {last_pkt.time:.4f}")

print("\n" + "=" * 60)
print("Flow size distribution:")
print("=" * 60)

small_flows = 0   # 1-10 packets
medium_flows = 0  # 11-100 packets
large_flows = 0   # 100+ packets

for flow_packets in flows.values():
    size = len(flow_packets)
    if size <= 10:
        small_flows += 1
    elif size <= 100:
        medium_flows += 1
    else:
        large_flows += 1

print(f"Small flows (1-10 packets): {small_flows}")
print(f"Medium flows (11-100 packets): {medium_flows}")
print(f"Large flows (100+ packets): {large_flows}")

print("\n Flows grouped successfully!")