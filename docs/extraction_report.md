# PCAP Feature Extraction Report - Haneen

## Summary
- **PCAP Processed:** DictionaryBruteForce.pcap (CICIoT2023)
- **Total Packets:** 133,138
- **Total Flows:** 5,736
- **Features Extracted:** 85 (matching Olisa's schema)

## Extraction Pipeline
1. Read PCAP using scapy
2. Group packets into flows (5-tuple)
3. Separate forward/backward packets
4. Extract features:
   - Basic flow features (duration, packets, bytes)
   - IAT features (inter-arrival times)
   - TCP flag features (SYN, ACK, FIN, RST, PSH)
   - Rate features (packets/sec, bytes/sec)
   - Windowed features (10s, 30s, 60s)
   - Source IP features
   - Channel features
   - Statistical features (percentiles, variance, IQR)
   - Protocol features (DNS, HTTP, TLS, ICMP)

## Output File
- `data/csv_outputs/olisa_85_features_complete.csv`
- 5,736 rows × 85 columns

## Tools Used
- Python 3.13
- Scapy (PCAP reading)
- Pandas (DataFrame manipulation)
- NumPy (Statistical calculations)

## Feature Classification
| Category | Count |
|----------|-------|
| Direct | 78 |
| Derived | 3 |
| Approximate | 4 |
| Missing | 0 |

## Next Steps
- Share CSV with Sankhana for IoT-23 harmonization
- Share CSV with Donita for ToN-IoT mapping
- Share CSV with Fathima for model building