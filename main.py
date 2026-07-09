import os
from src.ingest import load_social_data
from src.detector import ThreatDetector
from src.graph_builder import ThreatGraphBuilder
from src.analyst_report import generate_analyst_report
from src.logger import logging



def main():
    print("--- Initializing Pipeline ---")
    data_path = "data/social_data.csv"
    output_dir = "reports"
    report_dir = f"report_{len(os.listdir(output_dir)) + 1}"
    
    # Ensure directories exist
    os.makedirs(os.path.join(output_dir, report_dir), exist_ok=True)

    graph_output = os.path.join(output_dir, report_dir, "knowledge_graph.ttl")
    report_output = os.path.join(output_dir, report_dir, "threat_report.pdf")
    
    # Step 1: Ingest Data
    raw_data = load_social_data(data_path)
    if not raw_data:
        logging.info("Data ingestion returned no records. Pipeline terminated.")
        return
        
    # Step 2: Enrich data (Rules + AI)
    logging.info(f"Processing {len(raw_data)} social media records for threat analysis.")
    detector = ThreatDetector()
    enriched_records = []
    for post in raw_data:
        # Loop through data entries and analyze
        enriched = detector.analyze_item(post)
        enriched_records.append(enriched)
        
    # Step 3: Populate Knowledge Graph
    logging.info("Building RDF Knowledge Graph...")
    builder = ThreatGraphBuilder()
    graph = builder.build_graph(enriched_records)
    builder.serialize(graph_output)
    logging.info(f"Knowledge graph serialized to format: {graph_output}")
    
    
    # Step 4: Run SPARQL Queries & Document Reports
    logging.info("Analyzing structure and outputting Analyst dashboard metrics...")
    generate_analyst_report(graph, report_output)
    logging.info("--- Pipeline Processing Complete ---")



if __name__ == "__main__":
    main()