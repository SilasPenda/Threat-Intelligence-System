# umanitek_assessment
# Social_Data_Anomaly_Detector

An AI-ready data pipeline and network analytics engine designed to ingest social data, map complex relational graphs, and deploy hybrid detection models to uncover behavioral anomalies. This tool isolates outlier connections, tracks patterns across social graphs, and generates comprehensive reports for analyst review.

---

## Features

- **Robust Social Ingestion:** Parses and cleans structural social data (`social_data.csv`) ensuring data integrity and early error trapping.
- **Hybrid Pattern Detection:** Couples rule-based filtering with advanced hybrid algorithms to spot multi-layered behavioral anomalies.
- **Dynamic Graph Construction:** Extracts node relationships from transactional or interaction data to build deep structural networks.
- **Automated Analyst Reporting:** Compiles network features and flagged items into structured analytical evaluation files under `reports/`.
- **Comprehensive Testing Suite:** Fully test-driven architecture verifying detector accuracy, data integrity, and connection health.
- **Production Logging & Monitoring:** Tracks operational performance and exceptions systematically to ensure pipeline reliability.

---

## Architecture

- **Data Engineering Layer (`src/ingest.py`, `src/utils.py`)**: Responsible for data cleaning, structural validation, and formatting pipelines.
- **Detection Core Engine (`src/detector.py`, `src/detector_hybrid.py`)**: Runs behavioral rule systems alongside hybrid inference models to compute anomaly indicators.
- **Relational Graph Processor (`src/graph_builder.py`)**: Computes edge lists, metrics, and mappings to translate row data into structural graphs.
- **Operations & Orchestration (`main.py`, `config.yaml`, `src/logger.py`)**: Provides a unified execution runtime managed entirely by a centralized configuration matrix.

---

## Getting Started

### Prerequisites

- Python 3.10+
- Active internet connection for structural dependencies

### Installation

1. Clone the repository:
   ```bash
   git clone <your-repository-url>
   cd umanitek_assessment