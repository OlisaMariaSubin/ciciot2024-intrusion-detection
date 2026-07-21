# Results — Unified IoT Attack Detection Framework

**Author:** Fathima AK — ML & Integration Lead  
**Project:** Unified IoT Intrusion Detection using CICIoT2024 Framework  
**Date:** July 2026

---

## 1. Model Comparison (Unified Dataset — Config 3)

All models were trained on the merged dataset (6,264,087 rows, 8 classes) and evaluated on a held-out test set of 1,252,818 rows.

| Model | Accuracy | Precision (Macro) | Recall (Macro) | **F1 (Macro)** | F1 (Weighted) |
|---|---|---|---|---|---|
| Random Forest | 99.97% | 99.90% | 99.95% | **99.93%** | 99.97% |
| XGBoost | 99.98% | 99.95% | 99.94% | **99.95%** | 99.98% |
| LightGBM | 99.98% | 99.93% | 99.96% | **99.95%** | 99.98% |
| MLP | 99.56% | 83.13% | 86.32% | **84.53%** | 99.55% |

**Primary metric: F1 Macro** — measures performance averaged equally across all 8 classes, unaffected by class imbalance. Weighted F1 is inflated by the dominant RECON class (88.2% of data) and is less informative here.

**Best models: XGBoost and LightGBM** — tied at F1 Macro = 99.95%.

---

## 2. Per-Class Performance

### 2.1 Tree Models (RF / XGBoost / LightGBM)

All three tree models achieved near-perfect per-class F1 scores across all 8 attack categories:

| Class | Test Samples | RF F1 | XGBoost F1 | LightGBM F1 |
|---|---|---|---|---|
| BACKDOOR | 380 | 1.0000 | 1.0000 | 1.0000 |
| BENIGN | 74,642 | 0.9972 | 0.9982 | 0.9984 |
| BOTNET | 6,268 | 0.9992 | 0.9994 | 0.9998 |
| BRUTEFORCE | 1,147 | 1.0000 | 1.0000 | 1.0000 |
| DDOS | 5,378 | 0.9996 | 0.9998 | 0.9999 |
| DOS | 35,245 | 0.9989 | 0.9990 | 0.9985 |
| RECON | 1,104,719 | 0.9999 | 0.9999 | 0.9999 |
| WEB_ATTACK | 25,039 | 0.9996 | 0.9997 | 0.9991 |

Notably, even the rarest classes (BACKDOOR: 380 samples, BRUTEFORCE: 1,147 samples) achieve perfect F1 scores under tree models. This confirms that `class_weight="balanced"` effectively compensated for the severe class imbalance in the merged dataset.

### 2.2 MLP

| Class | Test Samples | MLP F1 | Notes |
|---|---|---|---|
| BACKDOOR | 380 | 0.0000 | Complete failure — 0 correct predictions |
| BENIGN | 74,642 | 0.9875 | Good |
| BOTNET | 6,268 | 0.9913 | Good |
| BRUTEFORCE | 1,147 | 0.8503 | Moderate — recall 98% but precision only 75% |
| DDOS | 5,378 | 0.9979 | Good |
| DOS | 35,245 | 0.9733 | Good |
| RECON | 1,104,719 | 0.9979 | Good |
| WEB_ATTACK | 25,039 | 0.9639 | Good |

**Key finding:** MLP completely failed on the BACKDOOR class (F1 = 0.000, 0 out of 380 correctly identified) despite achieving 99.56% overall accuracy. This illustrates a classic imbalanced-data failure mode: the model's high overall accuracy is driven entirely by the dominant RECON class (88.2% of data), while rare classes are effectively ignored.

**Why MLP failed on BACKDOOR while tree models succeeded:**
- Tree models with `class_weight="balanced"` explicitly upweight rare classes during training
- MLP does not use `class_weight` here; its loss function treats all samples equally, so 380 BACKDOOR samples contribute negligibly compared to 5.5 million RECON samples
- Early stopping at epoch 5 (due to training on 4.3 million rows) likely prevented the model from converging on minority class patterns
- Gradient-based optimisation on highly imbalanced data tends to converge to predicting the majority class for ambiguous feature combinations

---

## 3. Analysis

### 3.1 Why are tree model results so high?

Several factors contribute to the near-perfect scores:

1. **Feature distinctiveness by dataset:** Each source dataset contains attacks that are very different from the others — BACKDOOR and BRUTEFORCE only appear in CICIoT2024, BOTNET and DDOS only in IoT-23, DOS and WEB_ATTACK only in ToN-IoT. A model can partially learn "which dataset did this row come from" as a proxy for the attack type, which inflates cross-class separation.

2. **Structural zeros as implicit dataset labels:** 65 features are zero for all ToN-IoT rows (structurally unavailable from flow-summary format) but have real values for CICIoT2024. The model can use the pattern of zeros to distinguish dataset origins.

3. **Train/test split is random across merged data:** The 80/20 split was applied to the merged dataset, so each class's test rows come from the same distribution as its training rows. This is the standard unified-model evaluation but does not test cross-dataset generalisation.

### 3.2 Cross-dataset generalisation (not evaluated)

The most scientifically rigorous configuration — leave-one-dataset-out (train on 2 datasets, test on the excluded one) — was not completed in this sprint due to time constraints. This configuration would test whether a model trained on CICIoT2024 + IoT-23 can detect attacks in ToN-IoT traffic it has never seen, which is the real-world deployment scenario. It would be expected to score lower than the unified results reported here.

---

## 4. Dataset Limitations

### 4.1 BoT-IoT — Excluded
- `inter_arrival_time` = 0.0 for all rows. Argus flow-summarisation does not preserve per-packet timestamps.
- Extreme class imbalance: 99.5% Reconnaissance in sampled data.
- Decision: excluded from all model training configurations.

### 4.2 Structurally Missing Features

IoT-23 (Zeek) and ToN-IoT (Zeek) are flow-level summaries that do not preserve per-packet header fields. The following 85-framework features are zero-filled for these datasets and carry no real signal:

**Packet-header features (unavailable from flow data):**
`ttl`, `eth_size`, `tcp_window_size`, `payload_entropy`, `jitter`, `icmp_type`, `icmp_data_size`

**Time-windowed behavioural features (require raw packet timestamps):**
All `stream_*/src_ip_*/channel_*/stream_jitter_*` features (10s, 30s, 60s windows)

**Statistical packet-size features (partially unavailable):**
`med_p`, `var_p`, `q3_p`, `q1_p`, `iqr_p`, `min_et`, `q1`, `min_e`, `var_e`, `q1_e`, `most_freq_spot`

These features have genuine values only in CICIoT2024 (extracted from raw PCAP). In the merged dataset, their columns mix real values (CICIoT2024 rows) with forced zeros (IoT-23 and ToN-IoT rows). Tree models may be learning to use these zero-patterns as a dataset-origin signal rather than a pure attack-behaviour signal.

### 4.3 Class Imbalance
RECON accounts for 88.2% of the merged dataset. While `class_weight="balanced"` compensates for tree models, this imbalance reflects the real composition of the source datasets (ToN-IoT has 61.4% RECON) rather than a preprocessing error.

### 4.4 CICIoT2024 Limited Coverage
Only 2 PCAP files were processed for CICIoT2024 (`DictionaryBruteForce.pcap`, `backdoor_malware.pcap`), resulting in only 7,638 rows covering 2 of the 8 attack classes. The full CICIoT2024 dataset covers more attack types; additional PCAP processing would improve class coverage.

---

## 5. Conclusion

XGBoost and LightGBM are the recommended models for this framework, achieving F1 Macro of **99.95%** on the unified test set. Random Forest is a close third at **99.93%**. MLP is not recommended for this use case due to its failure on rare minority classes without explicit class-balancing mechanisms.

The high overall performance demonstrates that the unified 85-feature framework successfully integrates heterogeneous IoT datasets into a common representation suitable for machine learning. However, the results should be interpreted with the limitations above in mind — particularly the structural zero-filling of 50+ features for flow-summary datasets, which may be contributing to the high separability between classes.
