"""
STEP 1: Read PCAP file and understand what's inside
"""

from scapy.all import rdpcap, IP, TCP, UDP

# Path to your PCAP file
PCAP_PATH = r"D:\ciciot2024-intrusion-detection\data\raw_pcaps\DictionaryBruteForce.pcap"

print("=" * 60)
print("STEP 1: Reading PCAP file")
print("=" * 60)

# Read the PCAP
packets = rdpcap(PCAP_PATH)

print(f"\n Loaded {len(packets)} packets")
print(f" File: {PCAP_PATH}")

print("\n" + "=" * 60)
print("STEP 2: First 5 packets")
print("=" * 60)

for i, packet in enumerate(packets[:5]):
    print(f"\n--- Packet {i+1} ---")
    print(f"  Time: {packet.time}")
    print(f"  Length: {len(packet)} bytes")
    
    if IP in packet:
        print(f"  Source IP: {packet[IP].src}")
        print(f"  Destination IP: {packet[IP].dst}")
        
        if TCP in packet:
            print(f"  Protocol: TCP")
            print(f"  Source Port: {packet[TCP].sport}")
            print(f"  Destination Port: {packet[TCP].dport}")
        elif UDP in packet:
            print(f"  Protocol: UDP")
            print(f"  Source Port: {packet[UDP].sport}")
            print(f"  Destination Port: {packet[UDP].dport}")
    else:
        print(f"  Non-IP packet")

print("\n Done!")