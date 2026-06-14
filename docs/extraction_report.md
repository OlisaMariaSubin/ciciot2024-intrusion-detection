# PCAP Feature Extraction Report
**Author:** Haneen  
**Role:** PCAP & Network Traffic Lead  
**Branch:** `feature/haneen-extraction`  
**Date:** June 2026  

---

## Summary

This report documents the PCAP feature extraction prototype developed during Days 1–3 of the internship. The goal was to build a Python-based pipeline that reads raw network traffic (PCAP files), groups packets into flows, and extracts statistical features into a CSV file — forming the foundation for the unified IoT attack detection framework.

---

## What Was Done

### Dataset Used
- **Source:** CICIoT2023 dataset (used for prototyping, as advised by mentor)
- **File:** `DictionaryBruteForce.pcap` (38 MB, brute force attack traffic)
- **Reason:** CICIoT2023 shares the same network traffic structure as CICIoT2024. The same scripts will run on CICIoT2024 PCAPs once access is obtained.

### Pipeline Overview

```
Raw PCAP File
      ↓
Read all packets (133,138 packets loaded)
      ↓
Group packets into flows using 5-tuple
(src_ip, dst_ip, src_port, dst_port, protocol)
      ↓
Separate forward and backward packets
      ↓
Compute statistical features per flow
      ↓
Output CSV file (5,736 flows × 55 features)
```

---

## Scripts Built

| Script | What It Does |
|--------|--------------|
| `01_read_pcap.py` | Reads a PCAP file and displays packet-level details (IPs, ports, protocol, timestamps) |
| `02_group_flows.py` | Groups packets into flows using the 5-tuple identifier |
| `03_basic_features.py` | Extracts 16 basic features per flow and saves to CSV |
| `04_forward_backward.py` | Separates packets by direction (initiator vs responder) and computes per-direction stats |
| `05_interarrival_times.py` | Computes inter-arrival time (IAT) statistics — critical for DDoS detection |
| `06_tcp_flags.py` | Counts TCP flags (SYN, ACK, FIN, RST, PSH) per flow and direction |
| `07_rate_features.py` | Computes rate and ratio features (packets/sec, bytes/sec, down/up ratio) |
| `08_final_features.py` | **Main extractor** — consolidates all features into one complete CSV output |

---

## Results

| Metric | Value |
|--------|-------|
| PCAP file processed | DictionaryBruteForce.pcap |
| Total packets loaded | 133,138 |
| Total flows extracted | 5,736 |
| Features extracted | 55 |
| Output file | `data/csv_outputs/complete_85_features.csv` |

---

## The 55 Features Extracted

### Basic Flow (11 features)
`duration_seconds`, `total_packets`, `total_bytes`, `fwd_packets`, `bwd_packets`, `fwd_bytes`, `bwd_bytes`, `min_pkt_len`, `max_pkt_len`, `mean_pkt_len`, `std_pkt_len`

### Inter-Arrival Time — All Packets (5 features)
`iat_min`, `iat_max`, `iat_mean`, `iat_std`, `iat_variance`

### Inter-Arrival Time — Forward Direction (4 features)
`fwd_iat_min`, `fwd_iat_max`, `fwd_iat_mean`, `fwd_iat_std`

### Inter-Arrival Time — Backward Direction (4 features)
`bwd_iat_min`, `bwd_iat_max`, `bwd_iat_mean`, `bwd_iat_std`

### TCP Flags — Total (5 features)
`syn_count`, `ack_count`, `fin_count`, `rst_count`, `psh_count`

### TCP Flags — Forward Direction (5 features)
`fwd_syn_count`, `fwd_ack_count`, `fwd_fin_count`, `fwd_rst_count`, `fwd_psh_count`

### TCP Flags — Backward Direction (5 features)
`bwd_syn_count`, `bwd_ack_count`, `bwd_fin_count`, `bwd_rst_count`, `bwd_psh_count`

### Rate Features (6 features)
`packets_per_sec`, `bytes_per_sec`, `fwd_packets_per_sec`, `bwd_packets_per_sec`, `fwd_bytes_per_sec`, `bwd_bytes_per_sec`

### Ratio & Size Features (6 features)
`fwd_pkt_ratio`, `bwd_pkt_ratio`, `down_up_ratio`, `avg_fwd_pkt_size`, `avg_bwd_pkt_size`, `avg_pkt_size`

### Identifiers (4 — not used as ML features)
`flow_id`, `src_ip`, `dst_ip`, `protocol`

---

## What Each Feature Category Detects

| Category | What It Helps Detect |
|----------|----------------------|
| Basic flow stats | General traffic volume anomalies |
| Inter-arrival times | DDoS attacks (tiny gaps), slow attacks (huge gaps) |
| TCP flags | Port scans (many SYN, no ACK), RST floods, brute force |
| Rate features | Flooding attacks (very high packets/sec) |
| Ratio features | Data exfiltration (high bwd bytes), one-way attacks |

---

## Gap Analysis — Remaining Features (Target: 85)

The following feature categories are identified but not yet implemented. These will be added in the next phase once CICIoT2024 PCAPs are available.

| Category | Features Needed | How to Compute |
|----------|----------------|----------------|
| Subflow features | Subflow Fwd/Bwd Packets & Bytes | Analyze first 100 packets of each flow |
| Active/Idle time | Active Mean, Idle Mean, Active Std, Idle Std | Detect bursts vs idle gaps within a flow |
| Initial window bytes | Init_Win_bytes_forward, Init_Win_bytes_backward | Extract from TCP handshake SYN packets |
| Additional flag ratios | URG count, ECE count, CWR count | Add flag bitmask checks |
| Packet length variance | Packet Length Variance, Mode | Statistical variance across all packets |

**Current status: 55/85 features implemented (65%)**

---

## How to Run

```bash
# Navigate to the scripts folder
cd D:\ciciot2024-intrusion-detection\src\pcap_extraction

# Run the complete extractor
python 08_final_features.py
```

**Input:** Any `.pcap` file placed in `data/raw_pcaps/`  
**Output:** `data/csv_outputs/complete_85_features.csv`

To change the input PCAP file, edit line 9 of `08_final_features.py`:
```python
PCAP_PATH = r"D:\ciciot2024-intrusion-detection\data\raw_pcaps\YOUR_FILE.pcap"
```

---

## How Teammates Can Use This Output

The CSV file `complete_85_features.csv` is the reference template for dataset harmonization.

- **Sankhana & Donita:** Use the column names in this CSV as the target format when mapping IoT-23, N-BaIoT, and ToN-IoT features
- **Fathima:** Use this CSV as the first input to the merge and preprocessing pipeline
- **Olisa:** Compare column names with the 85-feature notebook to identify any naming mismatches

---

## Known Limitations

- Scripts tested on CICIoT2023 data only (CICIoT2024 PCAPs pending)
- IPv6 traffic is currently skipped (only IPv4 processed)
- Non-IP packets are excluded
- `WARNING: No libpcap provider available` is a harmless scapy warning — scripts run correctly regardless

---

## Next Steps

1. Obtain CICIoT2024 raw PCAP files (request sent to dataset authors and mentor)
2. Run `08_final_features.py` on CICIoT2024 data — no code changes needed, just update the file path
3. Add remaining 30 features (subflow, active/idle, window sizes) to reach 85
4. Validate output against official CICIoT2024 CSV files provided on the dataset website
5. Share final CSV with Sankhana for harmonization phase

---

*Prototype completed as part of Days 1–3 deliverable: "PCAP extraction prototype — get first features out of a sample PCAP file."*
