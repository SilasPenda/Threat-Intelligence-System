import os
from rdflib import Graph
from dotenv import load_dotenv
from ollama import Client as OllamaClient

# ReportLab imports for building the document structure
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

load_dotenv()




def generate_analyst_report(graph: Graph, output_path: str):
    """
    Executes SPARQL queries, runs the local LLM, and builds a professional, 
    highly readable PDF report using ReportLab.
    """
    # --- 1. Extract Data Using SPARQL ---
    high_risk_query = """
    PREFIX tg: <http://umanitek.ai/threat#>
    PREFIX foaf: <http://xmlns.com/foaf/0.1/>

    SELECT ?username ?platform ?score ?category ?desc ?text WHERE {
        ?post a tg:Post ;
            tg:text ?text ;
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
    
    high_risk_results = list(graph.query(high_risk_query))
    impersonator_results = list(graph.query(impersonator_query))

    # --- 2. Format Data for the LLM Prompt ---
    threats_summary = ""
    for idx, row in enumerate(high_risk_results, 1):
        threats_summary += f"{idx}. [{row.platform}] User @{row.username} | Risk: {row.score} | Category: {row.category} | Post: {row.text} | Reason: {row.desc}\n"

    impersonators_summary = ""
    for idx, row in enumerate(impersonator_results, 1):
        impersonators_summary += f"{idx}. [{row.platform}] User @{row.username} mimicking Alex Mercer with {row.followers} followers.\n"

    if not threats_summary: threats_summary = "No high-risk posts found.\n"
    if not impersonators_summary: impersonators_summary = "No active impersonators identified.\n"

    # --- 3. Run Local LLM for Executive Summary Narrative ---
    print("Loading text-generation model...")
    model = os.getenv("LLM_MODEL")
    client = OllamaClient(host="http://localhost:11434")

    prompt = f"""You are a senior Threat Intelligence Director at Umanitek Guardian. 
Write a concise, professional Executive Summary Briefing based on the following structured indicators found regarding our protected persona, CEO Alex Mercer. 

CRITICAL INDICATORS:
{threats_summary}
{impersonators_summary}

Provide a tight 1-2 paragraph executive assessment detailing the threat landscape, tactics, and mitigation steps. Do not use markdown headers."""
    
    response = client.chat(
                model=model,
                messages = [{"role": "user", "content": prompt}]
            )
    llm_output = response["message"]["content"]

    # --- 4. Process and Group Data for PDF Presentation ---
    unique_threats = {}
    safety_violations = []
    
    for row in high_risk_results:
        uname = str(row.username)
        plat = str(row.platform)
        score = float(row.score)
        cat = str(row.category)
        desc = str(row.desc)
        text = str(row.text)

        # Categorize severe risks for immediate alert visibility
        if "die" in desc.lower() or cat.lower() == "direct threat":
            safety_violations.append(f"• @{uname} ({plat.upper()}) - Direct Threat Indicator")
        elif "leaked" in desc.lower() or "address" in desc.lower():
            safety_violations.append(f"• @{uname} ({plat.upper()}) - Doxxing/Privacy Hazard")
            
        # Deduplicate repeating profiles
        key = (uname, plat)
        if key not in unique_threats:
            unique_threats[key] = {
                "score": score,
                "category": cat,
                "post": text,
                "reasons": {desc}
            }
        else:
            unique_threats[key]["reasons"].add(desc)

    doc = SimpleDocTemplate(output_path, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()
    story = []

    # Custom Typography Styles
    title_style = ParagraphStyle('DocTitle', parent=styles['Heading1'], fontSize=20, textColor=colors.HexColor('#1a252f'), spaceAfter=6)
    subtitle_style = ParagraphStyle('DocSubTitle', parent=styles['Normal'], fontSize=11, textColor=colors.HexColor('#7f8c8d'), spaceAfter=20)
    h2_style = ParagraphStyle('SectionHeader', parent=styles['Heading2'], fontSize=14, textColor=colors.HexColor('#2c3e50'), spaceBefore=15, spaceAfter=10)
    body_style = ParagraphStyle('BodyTextCustom', parent=styles['Normal'], fontSize=10, leading=14, textColor=colors.HexColor('#2d3748'))
    table_text = ParagraphStyle('TableText', parent=styles['Normal'], fontSize=9, leading=12)

    # Header Element
    story.append(Paragraph("Umanitek Guardian - Threat Intelligence Analyst Report", title_style))
    story.append(Paragraph("Target Profile: CEO Alex Mercer | Automated Graph-RAG Pipeline Output", subtitle_style))
    story.append(Spacer(1, 10))

    # Critical Alerts Box Component (If safety vectors match)
    if safety_violations:
        alert_text = "<b>CRITICAL SAFETY VIOLATIONS (Immediate Escalation Required):</b><br/>" + "<br/>".join(safety_violations[:5])
        alert_style = ParagraphStyle('AlertText', parent=body_style, textColor=colors.HexColor('#c53030'), leading=14)
        alert_p = Paragraph(alert_text, alert_style)
        
        # Wrapped container box table to give a bright crimson background fill color
        alert_table = Table([[alert_p]], colWidths=[530])
        alert_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#fff5f5')),
            ('PADDING', (0,0), (-1,-1), 12),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#e53e3e')),
        ]))
        story.append(alert_table)
        story.append(Spacer(1, 15))

    # LLM Briefing Segment
    story.append(Paragraph("Executive Briefing (AI-Synthesized Narrative)", h2_style))
    briefing_p = Paragraph(llm_output, body_style)
    briefing_table = Table([[briefing_p]], colWidths=[530])
    briefing_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f1f2f6')),
        ('PADDING', (0,0), (-1,-1), 15),
        ('LINELEFT', (0,0), (0,-1), 4, colors.HexColor('#1a252f')),
    ]))
    story.append(briefing_table)
    story.append(Spacer(1, 15))

    # Threat Matrix Layout Grid
    story.append(Paragraph("Appendix A: High-Risk Threat Metrics Matrix (Deduplicated)", h2_style))
    matrix_data = [["Username", "Platform", "Risk", "Category", "Post", "Reason"]]

    for (uname, plat), data in unique_threats.items():
        matrix_data.append([
            f"@{uname}",
            plat.upper(),
            f"{data['score']:.2f}",
            data["category"],
            Paragraph(data["post"], table_text),
            Paragraph("; ".join(data["reasons"]), table_text)
        ])

    t_matrix = Table(matrix_data, colWidths=[80, 60, 40, 90, 130, 130])
    t_matrix.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#edf2f7')),
        ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor('#4a5568')),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,0), 8),
        ('PADDING', (0,0), (-1,-1), 6),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(t_matrix)
    story.append(Spacer(1, 15))

    # Impersonator Table Component
    story.append(Paragraph("Appendix B: Graph-Identified Profile Impersonators", h2_style))
    imp_data = [["Target Handle", "Platform", "Audience Reach"]]
    
    if impersonator_results:
        for row in impersonator_results:
            imp_data.append([f"@{row.username}", str(row.platform).upper(), f"{int(row.followers):,} followers"])
    else:
        imp_data.append(["No lookalike entities flagged.", "-", "-"])
        
    t_imp = Table(imp_data, colWidths=[180, 150, 200])
    t_imp.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#edf2f7')),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('PADDING', (0,0), (-1,-1), 6),
    ]))
    story.append(t_imp)

    # Build the document
    doc.build(story)
    print(f"Success: Professional PDF Analyst report generated at: {output_path}")