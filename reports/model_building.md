# Model Building — Unified IoT Attack Detection Framework

**Author:** Fathima AK — ML & Integration Lead  
**Project:** Unified IoT Intrusion Detection using CICIoT2024 Framework  
**Date:** July 2026

---

## 1. Overview

This document describes the complete preprocessing pipeline and model training methodology for the unified IoT attack detection framework. The goal is to train a single model capable of detecting attacks across multiple IoT datasets by standardising all data to a common 85-feature format derived from the CICIoT2024 dataset.

---

## 2. Datasets Used

| Dataset | Source | Rows (after cleaning) | Classes |
|---|---|---|---|
| CICIoT2024 | Haneen — PCAP extraction | 7,638 | 2 (BRUTEFORCE, BACKDOOR) |
| IoT-23 | Sankhana — Zeek conn.log | 150,168 | 4 (RECON, BENIGN, BOTNET, DDOS) |
| ToN-IoT | Donita — flow-level CSV | 6,106,281 | 4 (RECON, DOS, BENIGN, WEB_ATTACK) |
| **Merged** | All combined | **6,264,087** | **8** |

**BoT-IoT was excluded** due to two unresolvable data quality issues:
1. `inter_arrival_time` = 0.0 for all rows (Argus flow-summarisation tool discards per-packet timestamps)
2. Extreme class imbalance — 99.5% Reconnaissance in sampled data

---

## 3. Preprocessing Pipeline

The pipeline runs in 8 sequential steps, implemented in `src/data_preprocessing/pipeline.py`.

### Step 1: Load
Each dataset is loaded using a dataset-specific loader:
- `load_haneen_cicio2024_csv()` — drops identifier columns (stream, src/dst IP and MAC)
- `load_sankhana_iot23_csv()` — renames `attack_type` → `Label`, drops `iot23_label` and `detailed_label`
- `load_dataset()` — generic loader for ToN-IoT (already has a `Label` column)

### Step 2: Schema Validation
Each dataset is validated against the 85-feature schema. Missing features are flagged and filled with NaN in the cleaning step. CICIoT2024 was missing 3 features (`dns_len_ans`, `dns_len_qry`, `http_request_method`) due to the specific PCAPs processed.

### Step 3: Label Harmonisation
All dataset-specific label strings are mapped to a unified taxonomy of 8 classes using `LABEL_TAXONOMY` in `pipeline.py`. Any unmapped label becomes `UNKNOWN_ATTACK` and triggers a console warning — none appeared in the final run.

**Unified label taxonomy:**

| Unified Label | Source Labels Mapped |
|---|---|
| BENIGN | Benign, normal, Normal, BenignTraffic |
| RECON | Recon-PortScan, scanning, Scan, Intrusion, Reconnaissance |
| DOS | DoS, dos, DoS-TCP_Flood, etc. |
| DDOS | DDoS-ICMP_Flood, DDoS, ddos, etc. |
| BOTNET | bashlite_*, Mirai, Okiru, Torii, Malware, Theft |
| BRUTEFORCE | DictionaryBruteForce, password, Brute Force |
| WEB_ATTACK | Web-XSS, Web-SQLi, injection, CommandInjection, etc. |
| BACKDOOR | backdoor, backdoor_malware |

### Step 4: Cleaning

**Column type detection:** Columns are classified as numeric or categorical using a ratio-based approach. Four columns are hardcoded as categorical regardless of data content: `http_request_method`, `dns_query_type`, `highest_layer`, `tls_server`. This prevents all-NaN columns from being silently misclassified as numeric (a regression that was identified and fixed during development).

**Missing value strategy:**
- Count/length features (e.g. `dns_len_qry`, `stream_10_count`): filled with 0 — semantically correct since absence of traffic means count is zero
- Other fully-empty numeric features: filled with 0 with a WARNING (structurally unavailable from flow-summary datasets — see Section 6)
- Partial NaN in numeric features: median imputation (fitted per dataset, not globally)
- Empty categorical features: filled with `NOT_OBSERVED`
- Partial NaN in categorical features: most-frequent imputation

**Duplicate removal:** 3,893,719 duplicate rows removed from ToN-IoT.

**Outlier clipping:** Each numeric column clipped at 0.1th and 99.9th percentile.

### Step 5: Merge
All cleaned datasets concatenated into one DataFrame (6,264,087 rows × 87 columns including Label and source_dataset).

### Step 5b: Categorical Encoding (post-merge)
Categorical features are encoded to integers **once on the merged dataset**, not per-dataset. This guarantees consistent encoding across all source datasets — for example, `highest_layer = "DNS"` always maps to the same integer regardless of which dataset the row came from. Encoding per-dataset independently was an earlier bug that was identified and fixed.

6 categorical features encoded:
- `dns_query_type` (15 categories)
- `highest_layer` (46 categories)
- `http_request_method` (7 categories)
- `icmp_type` (5 categories)
- `most_freq_spot` (9 categories)
- `tls_server` (9 categories)

### Step 6: Label Encoding
8 class labels encoded to integers 0–7 using `LabelEncoder`.

### Step 7: Train/Val/Test Split
Stratified split maintaining class proportions across all three sets:
- Train: 4,384,860 rows (70%)
- Validation: 626,409 rows (10%)
- Test: 1,252,818 rows (20%)

Random seed: 42 (fixed for reproducibility).

### Step 8: Feature Scaling
`StandardScaler` fitted **on training data only**, then applied to validation and test sets. This prevents data leakage — test statistics have no influence on the scaler's mean and variance. Scaling is used for MLP only; tree-based models (RF, XGBoost, LightGBM) are trained on unscaled data.

---

## 4. Models

Four models were trained, covering both ensemble tree methods and neural networks.

### 4.1 Random Forest
- 200 estimators, max_depth=20
- `class_weight="balanced"` — automatically reweights minority classes
- Trained on unscaled features

### 4.2 XGBoost
- 300 estimators, learning_rate=0.1, max_depth=6
- Subsample=0.8, colsample_bytree=0.8 (regularisation)
- Early stopping: 20 rounds patience on validation set
- Objective: `multi:softprob` (multiclass)

### 4.3 LightGBM
- 300 estimators, learning_rate=0.05, num_leaves=63
- `class_weight="balanced"`
- Faster than XGBoost on large datasets due to histogram-based tree building

### 4.4 MLP (Multilayer Perceptron)
- Architecture: 85 → 256 → 128 → 64 → 8
- Activation: ReLU, Optimizer: Adam
- Early stopping: 10 rounds patience (stopped at epoch 5 out of 20 max)
- Trained on **scaled** features (required for neural networks — gradient descent is sensitive to feature scale)

---

## 5. Design Decisions and Rationale

**Why post-merge categorical encoding?**
Per-dataset encoding assigns arbitrary integers to category strings independently — `"GET"` might become 0 in one dataset and 2 in another. After merging, the model sees these as different values when they are the same concept. Encoding once on the full merged dataset eliminates this inconsistency.

**Why median imputation for partial-NaN numeric columns?**
Median is robust to outliers, unlike mean. Since IoT traffic features often have extreme skew (e.g. packet counts with occasional very large bursts), median better represents the typical value without being pulled by extremes.

**Why `class_weight="balanced"` for RF and LightGBM?**
The merged dataset has severe class imbalance — RECON accounts for 88.2% of rows, while BACKDOOR is 0.03%. Without balancing, models optimise for the majority class and learn to ignore rare attack types. Balanced weighting scales the loss contribution of each sample inversely proportional to its class frequency.

**Why not SMOTE or oversampling?**
With 6.2 million rows, the memory cost of oversampling minority classes to balance a dataset this large would be prohibitive. Class weighting achieves the same effect at zero memory cost.
