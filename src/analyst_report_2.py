from rdflib import Graph
from transformers import pipeline

def generate_analyst_report(graph: Graph, output_path: str):
    """
    Executes structural SPARQL queries to extract threats, then leverages a local 
    instruction-tuned LLM to synthesize an executive intelligence briefing.
    """
    
    # --- 1. Extract Data Using SPARQL (Fast Data Reduction) ---
    high_risk_query = """
    PREFIX tg: <http://umanitek.ai/threat#>
    PREFIX foaf: <http://xmlns.com/foaf/0.1/>
    
    SELECT ?username ?platform ?score ?category ?desc WHERE {
        ?post a tg:Post ;
              tg:riskScore ?score ;
              tg:threatCategory ?category ;
              tg:explanation ?desc ;
              tg:hasAuthor ?account .
        ?account foaf:accountName ?username ;
                 tg:platform ?platform .
        FILTER (?score >= 0.6)
    } ORDER BY DESC(?score)
    """
    
    impersonator_query = """
    PREFIX tg: <http://umanitek.ai/threat#>
    PREFIX foaf: <http://xmlns.com/foaf/0.1/>
    
    SELECT ?username ?platform ?followers WHERE {
        ?account a tg:SocialMediaAccount ;
                 foaf:accountName ?username ;
                 tg:platform ?platform ;
                 tg:isImpersonator true ;
                 tg:followerCount ?followers .
    }
    """
    
    high_risk_results = graph.query(high_risk_query)
    impersonator_results = graph.query(impersonator_query)

    # --- 2. Format Extracted Graph Data into text context for the LLM ---
    threats_summary = ""
    for idx, row in enumerate(high_risk_results, 1):
        threats_summary += f"{idx}. [{row.platform}] User @{row.username} | Risk: {row.score} | Category: {row.category} | Reason: {row.desc}\n"
        
    impersonators_summary = ""
    for idx, row in enumerate(impersonator_results, 1):
        impersonators_summary += f"{idx}. [{row.platform}] User @{row.username} mimicking Alex Mercer with {row.followers} followers.\n"

    # Fallback text if graph returns nothing critical
    if not threats_summary: threats_summary = "No high-risk posts found.\n"
    if not impersonators_summary: impersonators_summary = "No active impersonators identified.\n"

    # --- 3. Run Local LLM to Synthesize Report Narrative ---
    print("Loading local text-generation model for executive report synthesis...")
    # Using a highly efficient, compact, instruct-tuned model that runs fast on standard CPUs
    generator = pipeline(
        "text-generation", 
        model="Qwen/Qwen2.5-1.5B-Instruct", 
        max_new_tokens=400,
        temperature=0.3
    )

    prompt = f"""You are a senior Threat Intelligence Director at Umanitek Guardian. 
Write a concise, professional Executive Summary Briefing based on the following structured indicators found regarding our protected persona, CEO Alex Mercer. 

CRITICAL INDICATORS EXTRACTED FROM KNOWLEDGE GRAPH:
=== High-Risk Content Detected ===
{threats_summary}

=== Identified Profile Impersonators ===
{impersonators_summary}

Provide a 1-2 paragraph executive assessment detailing:
1. The overall threat landscape facing Alex Mercer right now.
2. An analysis of the primary tactics observed (e.g., specific coordinated narratives, doxxing attempts, or identity abuse).
3. Strategic remediation recommendations for the operations team.

Do not include markdown headers like '# Executive Summary' in your response; start directly with the analysis text.
"""

    print("Synthesizing data into an executive narrative...")
    llm_output = generator(prompt, return_full_text=False)[0]['generated_text']

    # --- 4. Write Unified Markdown Artifact ---
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("# Umanitek Guardian - Threat Intelligence Analyst Report\n\n")
        
        f.write("## Executive Briefing (AI-Synthesized Narrative)\n")
        formatted_output = llm_output.strip().replace("\n", "\n> ")
        f.write(f"> {formatted_output}\n\n")
        
        f.write("## Appendix A: High-Risk Indicators Data Matrix\n")
        f.write("| Username | Platform | Risk Score | Category | Reasoning & Provenance |\n")
        f.write("| --- | --- | --- | --- | --- |\n")
        for row in high_risk_results:
            f.write(f"| {row.username} | {row.platform} | {row.score} | {row.category} | {row.desc} |\n")
            
        f.write("\n## Appendix B: Graph-Identified Profile Impersonators\n")
        f.write("| Username | Platform | Followers |\n")
        f.write("| --- | --- | --- |\n")
        for row in impersonator_results:
            f.write(f"| {row.username} | {row.platform} | {row.followers} |\n")
            
    print(f"Success: AI-Synthesized Analyst report populated at: {output_path}")