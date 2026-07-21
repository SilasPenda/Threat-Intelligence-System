# umanitek assessment
# Threat Intelligence System

An AI-ready data pipeline and network analytics engine designed to uncover behavioral anomalies. This tool isolates outlier connections, tracks patterns across social graphs, and generates comprehensive reports for analyst review.

---

## Features

- **Robust Social Ingestion:** Parses and cleans structural social data (`social_data.csv`) ensuring data integrity and early error trapping.
- **Hybrid Pattern Detection:** Couples rule-based filtering with advanced hybrid algorithms to spot multi-layered behavioral anomalies.
- **Dynamic Graph Construction:** Extracts node relationships from transactional or interaction data to build deep structural networks.
- **Automated Analyst Reporting:** Compiles network features and flagged items into structured analytical evaluation files under `reports/`.
- **Comprehensive Testing Suite:** Fully test-driven architecture verifying detector accuracy, data integrity, and connection health.
- **Production Logging & Monitoring:** Tracks operational performance and exceptions systematically to ensure pipeline reliability.

---

## Code Structure

- **Data Engineering Layer (`src/ingest.py`, `src/utils.py`)**: Responsible for data cleaning, structural validation, and formatting pipelines.
- **Detection Core Engine (`detect/detector.py`, `detect/detector_hybrid.py`)**: Runs behavioral rule systems alongside hybrid inference models to compute anomaly indicators.
- **Relational Graph Processor (`graph/graph_builder.py`)**: Computes edge lists, metrics, and mappings to translate row data into structural graphs.
- **Operations & Orchestration (`main.py`, `config.yaml`, `.env`)**: Provides a unified execution runtime managed entirely by a centralized configuration matrix.

---

## Getting Started

### Prerequisites

- Python 3.10+
- Ollama installation and setup https://www.datacamp.com/tutorial/ollama-python

### Installation

1. Ollama setup:
    ```bash
    ollama pull llama2

2. Clone the repository:

   ```bash
   git clone https://github.com/SilasPenda/umanitek_assessment
   cd umanitek_assessment

3. Create & activate virtual environment:

   ```bash
   python -m venv .venv
   source .venv/bin/activate (Linux & Mac)
   ./.venv/Scripts/activate (Windows)
   
4. Install requirements:

   ```bash
   python -m pip install --upgrade pip
   pip install -r requirements.txt

5. Create .env file and add "LLM_MODEL = llama2"

6. Run tests to confirm setup:
   ```bash
      pytest tests/

7. Launch detection and report generation:
   ```bash
      python main.py

NB: Result of report can be found in "reports/". This includes an analysis report, csv containing analysis results data, and knowledge graph .ttl file.



# Architectural Review & Brief Write-Up
## Approach
- **Dual-Stage Hybrid Architecture:** The engine relies on a dual-stage Hybrid Threat Detection Model to optimize accuracy, cost, and processing speed.
- **Programmatic Pre-Screening:** Rather than sending all social chatter directly to a slow, resource-heavy LLM context window, records pass through an initial deterministic programmatic rules screening layer. If explicit structural metadata flags an asset (such as an unverified handle mimicking a protected executive profile), the engine instantly assigns the configured rule risk weight and flags it, entirely bypassing the AI layer.
- **Structured LLM Validation:** If no strict structural identity rules trigger, the text payload passes into a local Ollama instance utilizing strict Pydantic schema-validated JSON extractions.

## Design Decisions
- **Semantic Graph Modeling (W3C RDF Standards):** Opting for an explicit triplestore format over typical relational tables (SQL) or standard nested JSON arrays allows the pipeline to cleanly scale its relationships. Entities can be mapped across separate data rows effortlessly using semantic connections. The resulting Turtle (.ttl) files can be imported into production-grade graph visualizers like GraphDB without restructuring.
- **Strict Pydantic JSON Schema Enforcements:** By passing a strict Pydantic model (ThreatAnalysis) directly through Ollama's structured format engine, the system eliminates traditional LLM string parsing issues and guarantees stable data extraction formats.

## Tradeoffs
- **Local Hardware Dependency & Performance:** Processing content using a local LLM rather than paid API makes execution time dependent on local hardware resources and accuracy lower.
- **Edge-Case Semantic Sensitivity:** Small local models can sometimes over-interpret generic historical strings as active threats (such as flagging a past conference appearance as an active tracking/surveillance vector). This is mitigated by explicit constraint instructions embedded in the prompt.

## Future Improvements:
- **Implement Asynchronous Model Processing:** Refactor the ingestion and extraction components to leverage asyncio batch worker pools, unlocking high-throughput parallel processing across multi-GPU setups.
- **Cache Processed Data:** Due to the computational cost of processing all data everytime new data is added, i will setup a database storage for all processed data and just update with new data.
- **APi Integration:** Implement a REST API using FastAPI to enable integration into production.
- **Introduce SHAP/LIME Model Explainability:** Layer deterministic feature importance scores alongside the raw text reasoning, giving security analysts transparency into exactly why a specific post breached threat limits.
- **Deepen Ontological Entity Resolution:** Integrate continuous identity matching logic to merge disparate network profiles (e.g., matching a user across both Twitter and LinkedIn handles) directly within the graph serialization step.

# Sample Graph Structure
<img width="566" height="685" alt="Screenshot 2026-07-21 at 9 48 17 AM" src="https://github.com/user-attachments/assets/fa14a0f5-1327-44d7-a2f6-c210c69d2601" />

