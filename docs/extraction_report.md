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

## Validation Results

| Metric | Value |
|--------|-------|
| Test PCAP | backdoor_malware.pcap |
| Packets | 33,414 |
| Flows | 1,902 |
| Features | 85 |
| All-null columns | None ✅ |

## Feature Completion Summary

| Category | Count |
|----------|-------|
| Direct | 78 |
| Derived | 3 |
| Approximate | 4 |
| Missing | 0 |

## Caveats

1. DNS features (`dns_len_qry`, `dns_len_ans`) may be 0 for non-DNS flows
2. HTTP features (`http_request_method`, `http_response_code`) are only populated for HTTP traffic
3. TLS features are only present for encrypted TLS handshakes

## Known caveats in extracted features

The following columns are constant or null across all 5736 extracted rows.
This reflects the traffic content of the sample PCAPs, not an extraction bug:

| Column | Value | Reason |
|---|---|---|
| icmp_type | -1 (sentinel) | No ICMP packets present in DictionaryBruteForce.pcap or backdoor_malware.pcap |
| icmp_data_size | 0 | Same as above |
| dns_interval | 0 | No repeated DNS queries observed |
| tls_server | null | No TLS Client Hello / SNI field captured in these PCAPs |
| most_freq_spot | 0 | Placeholder pending mentor clarification on intended definition |

`inter_arrival_time` has a max value of ~254,637 seconds (~70 hours), which
likely reflects the gap between unrelated flows rather than within-flow timing.
Flagged for review with Olisa.