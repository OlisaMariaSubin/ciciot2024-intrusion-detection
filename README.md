# CICIoT2024 Unified IoT Attack Detection

## Overview

This project aims to build a unified IoT attack detection framework by harmonizing multiple cybersecurity datasets into the CICIoT2024 feature space and training machine learning models for attack classification.

The project focuses on:

- Understanding and standardizing the 85 CICIoT2024 features
- Extracting features from raw network traffic
- Converting multiple IoT datasets into a common format
- Building and evaluating attack detection models
- Comparing model performance across datasets

---

## Team Members

| Member | Role |
|----------|----------|
| Olisa | Feature Engineering Lead |
| Haneen | PCAP & Network Traffic Lead |
| Sankhana | IoT-23 & N-BaIoT Lead |
| Donita | ToN-IoT & Additional Dataset Lead |
| Fathima | ML & Integration Lead |

---

## Project Structure

```text
project-root/

├── data/
│   ├── raw/
│   ├── processed/
│   └── external/
│
├── notebooks/
│
├── src/
│   ├── data_preprocessing/
│   ├── feature_engineering/
│   ├── modeling/
│   ├── evaluation/
│   └── utils/
│
├── docs/
│   ├── feature_dictionary.csv
│   ├── feature_dictionary.json
│   ├── dataset_analysis.md
│   └── meeting_notes.md
│
├── reports/
│   ├── introduction.md
│   ├── dataset_analysis.md
│   ├── feature_extraction.md
│   ├── harmonisation.md
│   ├── model_building.md
│   └── results.md
│
├── tests/
│
├── requirements.txt
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```

---

## Datasets

### Primary Dataset

- CICIoT2024

### Additional Datasets

- IoT-23
- CICIoT2023
- N-BaIoT
- ToN-IoT
- Additional dataset (to be confirmed)

---

## Project Workflow

### Phase 1 — Feature Engineering

- Study all 85 CICIoT2024 features
- Create feature metadata dictionary
- Document feature meanings and attack relevance

### Phase 2 — Feature Extraction

- Extract CICIoT2024 features from PCAP files
- Generate standardized CSV outputs

### Phase 3 — Dataset Harmonisation

- Map IoT-23 features to CICIoT2024
- Map N-BaIoT features to CICIoT2024
- Map ToN-IoT features to CICIoT2024
- Handle missing features and schema differences

### Phase 4 — Machine Learning

- Data preprocessing
- Feature selection
- Model training
- Model evaluation

### Phase 5 — Reporting

- Dataset analysis
- Feature extraction methodology
- Harmonisation strategy
- Model evaluation and results

---

## Models

The following models will be evaluated:

- Random Forest
- XGBoost
- LightGBM
- Multi-Layer Perceptron (MLP)

---

## Branching Strategy

### Main Branch

```text
main
```

### Feature Branches

```text
feature/olisa-feature-engineering
feature/haneen-extraction
feature/sankhana-harmonisation
feature/donita-converter
feature/fathima-modeling
```

---

## Getting Started

### Clone Repository

```bash
git clone <repository-url>
cd <repository-name>
```

### Create Virtual Environment

```bash
python -m venv venv
```

### Activate Environment

Windows:

```bash
venv\Scripts\activate
```

Linux / Mac:

```bash
source venv/bin/activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

---

## Deliverables

- Feature Dictionary (JSON/CSV)
- Feature Extraction Scripts
- Dataset Conversion Scripts
- Standardized Datasets
- Trained Models
- Evaluation Reports
- Final Project Report

---

## Repository Rules

- Commit regularly
- Push changes daily
- Use feature branches
- Create Pull Requests before merging
- Review at least one teammate's PR
- Document code while developing

---

## Status

🚧 Project Setup Complete

⏳ Feature Engineering In Progress

⏳ Dataset Harmonisation Pending

⏳ Model Training Pending

⏳ Final Report Pending

---

## License

This project is developed for academic and research purposes.
