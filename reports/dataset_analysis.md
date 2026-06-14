# Dataset Analysis

## Dataset Overview

The primary dataset used in this project is the CICIoT2024 dataset. This dataset was developed to support research in IoT cybersecurity and intrusion detection by providing a diverse collection of network traffic generated from IoT devices operating under both benign and malicious conditions.

The dataset contains a rich set of network, protocol, behavioural, and statistical features that can be used to train machine learning models for attack detection and anomaly identification.

## Original Feature Space

The original CICIoT2024 dataset contains a total of 135 features. These features cover multiple aspects of network communication, including:

* Network identifiers
* Device information
* Protocol metadata
* Packet characteristics
* Traffic timing information
* Behavioural statistics
* Application-layer information
* Security-related attributes

While comprehensive, some of these features introduce privacy concerns, dataset-specific dependencies, or redundant information that may reduce generalizability across datasets.

## Feature Reduction Strategy

Based on project requirements and mentor guidance, a feature selection process was applied to create a standardized feature schema.

A total of 50 features were removed from the original 135-feature set.

### Removed Categories

#### Privacy and Identifier Features

Examples:

* src_ip
* dst_ip
* src_mac
* dst_mac
* device_mac

These features uniquely identify devices but provide limited behavioural information for attack detection.

#### Domain-Specific Features

Examples:

* http_host
* http_uri
* user_agent
* dns_server

These features are highly environment-dependent and may not generalize across different datasets.

#### Short-Term Temporal Features

One-second and five-second aggregation windows were removed due to redundancy with larger temporal windows.

#### Protocol-Specific TLS Features

TLS handshake features were removed because they only apply to specific traffic types and reduce compatibility across datasets.

#### Low Information Features

Certain features demonstrated limited predictive value and were excluded from the final schema.

## Final Feature Schema

After feature reduction:

* Original Features: 135
* Removed Features: 50
* Final Features: 85

The resulting 85-feature schema serves as the standard representation for all datasets used in this project.

## Feature Categories

The retained features can be grouped into the following categories:

### Network Features

Examples:

* src_port
* dst_port
* ttl
* l4_tcp
* l4_udp

### Packet Features

Examples:

* payload_length
* eth_size
* payload_entropy
* tcp_window_size

### Protocol Features

Examples:

* tls_server
* http_request_method
* http_response_code
* dns_query_type

### Timing Features

Examples:

* inter_arrival_time
* jitter
* time_since_previously_displayed_frame

### Behavioural Features

Examples:

* stream_10_count
* stream_30_count
* stream_60_count

### Statistical Features

Examples:

* average_p
* var_p
* q1_p
* q3_p
* iqr_p

## Dataset Strengths

The CICIoT2024 dataset provides several advantages for machine learning research:

### Comprehensive Feature Representation

The dataset captures network, behavioural, protocol, and statistical information, enabling detailed traffic analysis.

### Support for Anomaly Detection

The retained feature set focuses on behavioural characteristics rather than device identities, improving generalization to unseen environments.

### Multi-Dataset Harmonisation

The standardized 85-feature schema provides a common target format that can be used to integrate datasets such as:

* IoT-23
* N-BaIoT
* ToN-IoT

### Machine Learning Compatibility

The feature space contains both low-level network attributes and higher-level behavioural statistics, making it suitable for traditional machine learning models as well as advanced learning techniques.

## Challenges

Several challenges must be addressed during preprocessing and harmonisation:

* Missing values for protocol-specific attributes.
* Differences in feature availability across datasets.
* Feature scaling and normalization requirements.
* Class imbalance between benign and attack traffic.
* Consistent label encoding across datasets.

Addressing these challenges is essential for building reliable and generalizable intrusion detection models.
