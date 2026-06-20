# CICIoT2024 Feature Engineering Notebook

## 1. Introduction

Internet of Things (IoT) devices have become increasingly integrated into modern environments, including smart homes, healthcare systems, industrial automation, and smart cities. As the number of connected devices grows, IoT networks become attractive targets for cyberattacks such as Distributed Denial of Service (DDoS), brute-force attacks, reconnaissance activities, and botnet infections.

Traditional signature-based intrusion detection systems struggle to detect evolving attack patterns. Machine learning-based intrusion detection relies heavily on high-quality traffic features extracted from network data. The CICIoT2024 dataset provides a comprehensive collection of network traffic features designed specifically for IoT security research.

This notebook documents the mentor-approved CICIoT2024 feature set, explains the significance of each feature category, and serves as the reference guide for feature extraction, harmonisation, and machine learning model development.

---

## 2. Objectives

The objectives of this notebook are:

* Understand the CICIoT2024 feature space.
* Categorize the 85 approved features.
* Document feature definitions and metadata.
* Explain the relevance of features for attack detection.
* Support dataset harmonisation across multiple IoT datasets.
* Provide validation criteria for extracted features.

---

## 3. Overview of CICIoT2024 Dataset

CICIoT2024 is a network intrusion detection dataset developed for IoT security research. It contains network traffic generated from both benign and malicious activities.

The dataset was selected as the target feature space for this project because:

* It contains a rich and standardized feature representation.
* It supports multiple attack categories.
* It is suitable for machine learning-based attack detection.
* It serves as a common schema for harmonising multiple IoT datasets.

The mentor-approved schema consists of 85 selected features derived from the original CICIoT2024 feature space.

---

## 4. Feature Categories

### 4.1 Flow Features

Flow features describe communication sessions between network endpoints.

Examples:

* Flow Duration
* Total Packets
* Total Bytes
* Source Port
* Destination Port

Importance:

Flow characteristics help identify abnormal communication patterns and suspicious sessions.

---

### 4.2 Packet Length Features

Packet length features describe the size distribution of packets within a network flow.

Examples:

* Minimum Packet Length
* Maximum Packet Length
* Mean Packet Length
* Packet Length Standard Deviation

Importance:

Attack traffic often exhibits packet size patterns that differ significantly from legitimate traffic.

---

### 4.3 Inter-Arrival Time Features

Inter-arrival time (IAT) features describe the timing behavior of packets.

Examples:

* IAT Minimum
* IAT Maximum
* IAT Mean
* IAT Standard Deviation
* Forward IAT Mean
* Backward IAT Mean

Importance:

Automated attacks frequently generate packets at highly regular intervals, making timing features useful indicators.

---

### 4.4 TCP Flag Features

TCP flags provide information about connection states and packet intent.

Examples:

* SYN Count
* ACK Count
* FIN Count
* RST Count
* PSH Count

Importance:

Many attacks generate unusual TCP flag patterns that differ from normal communication behavior.

---

### 4.5 Rate-Based Features

Rate features measure traffic intensity.

Examples:

* Packets Per Second
* Bytes Per Second
* Forward Packets Per Second
* Backward Packets Per Second

Importance:

Flooding attacks and DDoS attacks typically produce abnormal traffic rates.

---

### 4.6 Forward and Backward Traffic Features

These features separately analyze traffic moving from source to destination and destination to source.

Examples:

* Forward Packet Count
* Backward Packet Count
* Forward Byte Count
* Backward Byte Count
* Forward Packet Size Average
* Backward Packet Size Average

Importance:

Directional traffic patterns provide valuable information about client-server behavior and attack activity.

---

### 4.7 Statistical Features

Statistical features summarize packet and flow behavior.

Examples:

* Mean
* Standard Deviation
* Variance
* Minimum
* Maximum

Importance:

Statistical measures capture traffic variability and distribution characteristics.

---

## 5. Feature Dictionary

A complete feature dictionary has been prepared separately in:

* feature_dictionary.csv
* feature_dictionary.json

Each feature includes:

* Feature Name
* Description
* Category
* Data Type
* Attack Relevance

These files serve as the primary reference for all team members during extraction and harmonisation.

---

## 6. Feature Extraction Review

The PCAP extraction pipeline developed for this project extracts network traffic features from raw packet captures.

Current extraction modules include:

* PCAP Reading
* Flow Grouping
* Basic Flow Features
* Forward and Backward Features
* Inter-Arrival Time Features
* TCP Flag Features
* Rate Features
* Final Feature Aggregation

The extraction pipeline successfully generates structured feature datasets from raw PCAP traffic.

---

## 7. Validation Methodology

All extracted features are validated against the mentor-approved CICIoT2024 schema.

Validation checks include:

### Schema Validation

* Feature names match approved definitions.
* Correct number of features are present.

### Data Validation

* Correct data types.
* No unexpected null values.
* Valid numerical ranges.

### Consistency Validation

* Feature calculations follow documented formulas.
* Naming conventions remain consistent across datasets.

---

## 8. Final Extraction Results

The extraction pipeline was extended beyond the initial CICFlowMeter-style flow features to match the mentor-approved 85-feature CICIoT2024 schema exactly, as defined in `feature_dictionary_85.csv`.

Final output: `olisa_85_features_complete.csv`

* 85 columns, matching the approved schema column-for-column
* 5,736 records, extracted from two sample PCAPs (`DictionaryBruteForce.pcap`, `backdoor_malware.pcap`)

Categories successfully extracted include:

* Flow and packet identifiers (IP, MAC, ports)
* Packet length and header features
* TCP flag and protocol-layer features
* Inter-arrival time and jitter statistics
* Windowed stream features (10s / 30s / 60s) per channel and source IP
* Statistical aggregates (mean, variance, quartiles) across packet and flow groupings

### Validation

The final CSV was validated using `validate_output.py`, which confirmed:

* All 85 target columns present, no shape mismatch
* Numeric ranges within expected bounds (e.g. `ttl` in [1, 255], `payload_entropy` in [0, 8])
* `l4_tcp` and `l4_udp` correctly mutually exclusive across all rows
* No duplicate flow identifiers

### Known caveats

A small number of columns are constant or null across all 5,736 rows, reflecting the traffic content of the sample PCAPs rather than extraction errors:

| Column | Value | Reason |
|---|---|---|
| `icmp_type` | -1 (sentinel) | No ICMP packets present in either sample PCAP |
| `icmp_data_size` | 0 | Same as above |
| `dns_interval` | 0 | No repeated DNS queries observed |
| `tls_server` | null | No TLS Client Hello / SNI field captured |
| `most_freq_spot` | 0 | Placeholder pending mentor clarification |

These are documented in `docs/extraction_report.md` and flagged to the Feature Engineering lead for review.

---

## 9. Role in Dataset Harmonisation

The CICIoT2024 feature schema serves as the target representation for harmonising:

* IoT-23
* N-BaIoT
* ToN-IoT
* Additional IoT datasets

Features from these datasets will be classified as:

* Directly Available
* Derived
* Computable
* Approximate
* Missing

This approach ensures a unified feature space for machine learning model training.

---

## 10. Conclusion

The CICIoT2024 feature set provides a comprehensive representation of IoT network behavior and forms the foundation of the unified intrusion detection framework. Proper feature extraction, validation, and harmonisation are critical for building reliable attack detection models across multiple IoT datasets.

The feature dictionary and validation process established in this notebook will guide all subsequent stages of dataset integration and model development.