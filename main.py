import os
import datetime
from tqdm import tqdm

from src.ingest import load_social_data
# from src.detector import ThreatDetector
from src.detector_hybrid import ThreatDetector
from src.graph_builder import ThreatGraphBuilder
from src.analyst_report import generate_analyst_report
from src.logger import logging
from src.utils import read_yaml



def main():
    logging.info("Initializing Pipeline ...")
    config = read_yaml("config.yaml")
    data_path = config.get("DATA_PATH", "data/social_data.csv")
    output_dir = "reports"
    os.makedirs(output_dir, exist_ok=True)

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    report_dir = f"report_{timestamp}"
    
    # Ensure directories exist
    os.makedirs(os.path.join(output_dir, report_dir), exist_ok=True)

    graph_output = os.path.join(output_dir, report_dir, "knowledge_graph.ttl")
    report_output = os.path.join(output_dir, report_dir, "threat_report.pdf")
    csv_output = os.path.join(output_dir, report_dir, "threat_metrics.csv")
    
    # Step 1: Ingest Data
    raw_data = load_social_data(data_path)

    
    if not raw_data:
        logging.info("Data ingestion returned no records. Pipeline terminated.")
        return
        
    # Step 2: Enrich data (Rules + AI)
    logging.info(f"Processing {len(raw_data)} social media records for threat analysis.")
    detector = ThreatDetector(config)
    enriched_records = []

    for post in tqdm(raw_data, total=len(raw_data), desc="Analyzing posts", unit="post"):
        # Loop through data entries and analyze
        enriched = detector.analyze_item(post)
        enriched_records.append(enriched)

    # SAVE FOR VISUALIZATION
    detector.save_to_csv(enriched_records, csv_output)
        
    # Step 3: Populate Knowledge Graph
    logging.info("Building RDF Knowledge Graph...")
    builder = ThreatGraphBuilder()
    graph = builder.build_graph(enriched_records)
    builder.serialize(graph_output)
    logging.info(f"Knowledge graph serialized to format: {graph_output}")
    
    
    # Step 4: Run SPARQL Queries & Document Reports
    logging.info("Analyzing structure and outputting Analyst dashboard metrics...")
    generate_analyst_report(graph, report_output)
    logging.info("Pipeline Processing Complete")



if __name__ == "__main__":
    main()