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
- **Detection Core Engine (`detect/detector.py`, `src/detector_hybrid.py`)**: Runs behavioral rule systems alongside hybrid inference models to compute anomaly indicators.
- **Relational Graph Processor (`graph/graph_builder.py`)**: Computes edge lists, metrics, and mappings to translate row data into structural graphs.
- **Operations & Orchestration (`main.py`, `config.yaml`, `.env`)**: Provides a unified execution runtime managed entirely by a centralized configuration matrix.

---

## Getting Started

### Prerequisites

- Python 3.10+
- Ollama installation and setup https://www.datacamp.com/tutorial/ollama-python
- Pull llm model from ollama e.g "ollama pull llama2"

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

7. Launch detection and repor:
   ```bash
      python main.py

NB: Result of report can be found in "reports/"



Architectural Review & Brief Write-Up
1. Approach
    - The engine relies on a dual-stage Hybrid Threat Detection Model Framework combined with a Graph-RAG pattern to optimize both accuracy and processing speed.
    - Rather than sending all social chatter directly to a costly or slow LLM context window, records are pushed through an initial programmatic rules screening.
    - If explicit structural metadata flags an asset (such as an unverified handle mimicking an executive's profile), the script instantly assigns appropriate rule risks and bypasses the AI layer entirely.
    - If no strict identity conflict matches, the post passes into the local LLM running Pydantic schema-validated JSON extractions.
    - The combined results are populated into an RDF Triplestore (rdflib). This acts as the centralized structured matrix for generating final analytics reports via targeted SPARQL extractions.

2. Design Decisions
    - **Semantic Graph Modeling (W3C RDF Standards):** Opting for an explicit triplestore format over typical relational tables (SQL) or standard nested JSON arrays allows the pipeline to cleanly scale its relationships. Entities can be mapped across separate data rows effortlessly using semantic connections. The resulting Turtle (.ttl) files can be imported into production-grade graph visualizers like GraphDB without restructuring.
    - **Strict Pydantic JSON Schema Enforcements:** By passing a strict Pydantic model (ThreatAnalysis) directly through Ollama's structured format engine, the system eliminates traditional LLM string parsing issues and guarantees stable data extraction formats.
    - **Idempotent Storage Indexing:** Instead of using a simple list counter which causes folder collisions if data records are deleted, the output runner actively parses out folder numeric suffixes to establish a collision-free run directory hierarchy.

3. Tradeoffs
    - **Local Latency vs. Dynamic Variance:** Processing content using a live local LLM instead of mock data inside tests ensures realistic data evaluation, but it makes the testing phase dependent on active local hardware performance.
    - **Edge-Case Semantic Sensitivity:** Small local models can sometimes over-interpret generic strings as active threats (such as flagging a past conference appearance as "Stalking & Surveillance"). To counteract this variance, the verification assertions evaluate broader numerical risk ranges ($\leq 0.30$) rather than fragile, exact string matches.

4. Given More Time, I Would:
- **Implement Asynchronous Model Processing:** Refactor the ingestion and extraction components to leverage asyncio batch worker pools, unlocking high-throughput parallel processing across multi-GPU setups.
- **Introduce SHAP/LIME Model Explainability:** Layer deterministic feature importance scores alongside the raw text reasoning, giving security analysts transparency into exactly why a specific post breached threat limits.
- **Deepen Ontological Entity Resolution:** Integrate continuous identity matching logic to merge disparate network profiles (e.g., matching a bad actor across both Twitter and LinkedIn handles) directly within the graph serialization step.