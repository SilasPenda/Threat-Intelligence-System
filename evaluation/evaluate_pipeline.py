import os
import sys
sys.path.insert(0, os.path.abspath(os.path.dirname(os.path.dirname(__file__))))

import time
from tqdm import tqdm
from rdflib import Graph, Namespace

from detect.detector_hybrid import ThreatDetector
from graph.graph_builder import ThreatGraphBuilder
from src.utils import read_yaml
from src.ingest import load_social_data


# Setup Ontology Namespaces matching your pipeline rules
TG = Namespace("http://umanitek.ai/threat#")
FOAF = Namespace("http://xmlns.com/foaf/0.1/")

def run_performance_benchmarking(raw_data, detector, builder):
    """
    Measures component latency and throughput profiles to isolate 
    bottlenecks in inference vs graph population operations.
    """
    print("--- Starting Pipeline Performance Evaluation ---")
    
    # 1. Benchmark Detection Engine Inference Rate
    start_detect = time.perf_counter()
    enriched_records = []
    
    for post in tqdm(raw_data, total=len(raw_data)):
        enriched_records.append(detector.analyze_item(post))
    detect_time = time.perf_counter() - start_detect
    
    # 2. Benchmark Graph Compilation Speed
    start_graph = time.perf_counter()
    graph = builder.build_graph(enriched_records)
    graph_time = time.perf_counter() - start_graph
    
    # Calculate performance yields
    total_records = len(raw_data)
    print(f"Inference Latency: {detect_time:.4f}s total | {detect_time/total_records:.4f}s per item")
    print(f"Graph Construction Latency: {graph_time:.4f}s total | {(graph_time/total_records)*1000:.2f}ms per item insertion")
    return graph

def evaluate_retrieval_precision(graph: Graph, ground_truth_threat_count: int):
    """
    Evaluates the information retrieval (RAG) layer accuracy. 
    Compares graph query extractions against validated baseline totals.
    """
    print("--- Starting Retrieval Metrics Evaluation ---")
    
    # Executing the fast reduction query used by your pipeline
    high_risk_query = """
    PREFIX tg: <http://umanitek.ai/threat#>
    SELECT ?post WHERE {
        ?post a tg:Post ;
              tg:riskScore ?score .
        FILTER (?score >= 0.6)
    }
    """
    results = list(graph.query(high_risk_query))
    extracted_threats = len(results)
    
    # Compute basic operational yields (simplifying True Positives vs False Negatives)
    if ground_truth_threat_count > 0:
        recall = (extracted_threats / ground_truth_threat_count) * 100
        print(f"System Threat Coverage Recall: {recall:.2f}% ({extracted_threats}/{ground_truth_threat_count} verified nodes found)")
    else:
        print("Ground truth count baseline unassigned; skipping percentage precision evaluation.")

def run_semantic_graph_sanity_tests(graph: Graph):
    """
    Runs automated assertions directly against the triple topology 
    to guarantee valid semantic serialization.
    """
    print("--- Running Graph Structural Sanity Unit-Tests ---")
    
    total_triples = len(graph)
    print(f"Total Triples Triangulated in Triplestore Memory: {total_triples}")
    
    # Rule 1: Every Post must link back to an Author node
    unauthored_posts_query = """
    PREFIX tg: <http://umanitek.ai/threat#>
    SELECT ?post WHERE {
        ?post a tg:Post .
        FILTER NOT EXISTS { ?post tg:hasAuthor ?author }
    }
    """
    unauthored = list(graph.query(unauthored_posts_query))
    assert len(unauthored) == 0, f"Graph Structural Integrity Error: Found {len(unauthored)} unauthored data nodes!"
    print("PASS: All post-nodes structurally bound to parent account identities.")
    
    # Rule 2: Risk metrics must fall within a strict boundary matrix (0.0 to 1.0)
    out_of_bounds_query = """
    PREFIX tg: <http://umanitek.ai/threat#>
    SELECT ?post ?score WHERE {
        ?post tg:riskScore ?score .
        FILTER (?score < 0.0 || ?score > 1.0)
    }
    """
    invalid_scores = list(graph.query(out_of_bounds_query))
    assert len(invalid_scores) == 0, f"Data Validation Error: Out of bounds scores detected: {invalid_scores}"
    print("PASS: All risk weights accurately positioned inside standard schema limits.")




if __name__ == "__main__":
    config = read_yaml("config.yaml")
    data_path = config.get("DATA_PATH", "data/social_data.csv")
    raw_data = load_social_data(data_path)[:10] # Subset profiling

    detector = ThreatDetector(config)
    builder = ThreatGraphBuilder()
    
    if raw_data:
        # Run execution diagnostics
        graph = run_performance_benchmarking(raw_data, detector, builder)
        evaluate_retrieval_precision(graph, ground_truth_threat_count=8) # Set based on data baselines
        run_semantic_graph_sanity_tests(graph)