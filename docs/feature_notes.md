# CICIoT2024 - 85 Feature Schema Notes

## Overview

The original CICIoT2024 dataset contains 135 features.

Based on project requirements and mentor guidance, 50 features were removed due to:

* Privacy concerns
* Device identifiers
* Domain-specific values
* Protocol-specific dependencies
* Low-information attributes
* Redundant short-window temporal features

The resulting feature set contains 85 features and serves as the master schema for dataset harmonisation and model training.

---

# Removed Feature Categories

## Privacy / Identifier Features

Removed because they uniquely identify devices rather than network behaviour.

* stream
* src_mac
* dst_mac
* src_ip
* dst_ip
* device_mac
* eth_src_oui
* eth_dst_oui

---

## Domain-Specific Features

Removed because they are environment-dependent and do not generalize well.

* http_host
* http_uri
* user_agent
* dns_server

---

## Temporal Features (1-second Window)

Removed to reduce redundancy.

Examples:

* stream_1_count
* stream_1_mean
* stream_1_var
* src_ip_1_count
* src_ip_1_mean
* src_ip_1_var

---

## Temporal Features (5-second Window)

Removed to reduce overlap with larger observation windows.

Examples:

* stream_5_count
* stream_5_mean
* stream_5_var
* src_ip_5_count
* src_ip_5_mean
* src_ip_5_var

---

## Protocol-Specific TLS Features

Removed because they only apply to TLS traffic.

* handshake_version
* handshake_cipher_suites_length
* handshake_ciphersuites
* handshake_extensions_length
* handshake_sig_hash_alg_len

---

## Low Information Features

Removed due to limited predictive value.

* icmp_checksum_status
* http_content_type
* ntp_interval

---

# Retained Feature Categories

## Network Features

Examples:

* src_port
* dst_port
* port_class_dst
* l4_tcp
* l4_udp
* ttl

Purpose:

* Traffic classification
* Protocol identification

---

## Packet Features

Examples:

* payload_length
* eth_size
* payload_entropy
* tcp_window_size

Purpose:

* Characterise packet structure
* Detect unusual packet behaviour

---

## TLS Metadata

Examples:

* tls_server

Purpose:

* Identify encrypted communication patterns

---

## HTTP Features

Examples:

* http_request_method
* http_response_code
* http_content_len

Purpose:

* Detect suspicious web activity

---

## DNS Features

Examples:

* dns_query_type
* dns_len_qry
* dns_len_ans
* dns_interval

Purpose:

* Detect DNS abuse and tunnelling

---

## ICMP Features

Examples:

* icmp_type
* icmp_data_size

Purpose:

* Detect scanning and reconnaissance

---

## Timing Features

Examples:

* inter_arrival_time
* time_since_previously_displayed_frame
* jitter

Purpose:

* Detect bursts, floods and anomalous timing patterns

---

## Behavioural Features

Retained temporal windows:

### 10 Second Window

* stream_10_count
* stream_10_mean
* stream_10_var

### 30 Second Window

* stream_30_count
* stream_30_mean
* stream_30_var

### 60 Second Window

* stream_60_count
* stream_60_mean
* stream_60_var

Purpose:

* Behaviour profiling
* Long-term anomaly detection

---

## Source IP Statistics

Examples:

* src_ip_10_count
* src_ip_30_count
* src_ip_60_count

Purpose:

* Detect abnormal device behaviour

---

## Channel Statistics

Examples:

* channel_10_count
* channel_30_count
* channel_60_count

Purpose:

* Communication pattern analysis

---

## Jitter Statistics

Examples:

* stream_jitter_10_mean
* stream_jitter_30_mean
* stream_jitter_60_mean

Purpose:

* Network stability analysis
* Attack behaviour detection

---

## Statistical Distribution Features

Examples:

* min_et
* q1
* min_e
* var_e
* q1_e
* sum_p
* min_p
* max_p
* med_p
* average_p
* var_p
* q3_p
* q1_p
* iqr_p

Purpose:

* Statistical traffic profiling
* Anomaly detection

---

# Harmonisation Guidelines

All datasets used in the project must be converted into this 85-feature schema.

Datasets:

* CICIoT2024
* IoT-23
* N-BaIoT
* ToN-IoT
* Additional dataset (if approved)

Missing features should be:

1. Derived when possible.
2. Approximated using related attributes.
3. Marked as NaN when unavailable.

---

# Notes for Team Members

Haneen:

* Validate extracted features against this schema.

Sankhana:

* Map IoT-23 and N-BaIoT features to this schema.

Donita:

* Map ToN-IoT and additional datasets to this schema.

Fathima:

* Use only harmonised 85-feature datasets for model training.

This document serves as the master feature reference for the project.
