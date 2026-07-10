import os
from rdflib import Graph
from dotenv import load_dotenv
from ollama import Client as OllamaClient

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

load_dotenv()

def generate_analyst_report(graph: Graph, output_path: str):
    """
    Executes a multi-category query via SPARQL, runs local LLM synthesis, 
    and constructs a clean, wrapped PDF threat matrix report.
    """
    # --- 1. Extract Data via Multi-Category GROUP_CONCAT Query ---
    high_risk_query = """
    PREFIX tg: <http://umanitek.ai/threat#>
    PREFIX foaf: <http://xmlns.com/foaf/0.1/>

    SELECT ?username ?platform ?score ?desc ?text (GROUP_CONCAT(DISTINCT ?categoryName; separator=", ") AS ?categoriesStr) WHERE {
        ?post a tg:Post ;
            tg:text ?text ;
            tg:riskScore ?score ;
            tg:threatCategory ?catNode ;
            tg:explanation ?desc ;
            tg:hasAuthor ?account .
        ?account foaf:accountName ?username ;
                tg:platform ?platform .
                
        BIND(STRAFTER(STR(?catNode), "#Category_") AS ?categoryName)
        FILTER (?score >= 0.6)
    } 
    GROUP BY ?username ?platform ?score ?desc ?text
    ORDER BY DESC(?score)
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

    # --- 2. Context Prompt Engineering for Local LLM ---
    threats_summary = ""
    for idx, row in enumerate(high_risk_results, 1):
        threats_summary += f"{idx}. [{row.platform}] User @{row.username} | Risk: {row.score} | Tags: {row.categoriesStr} | Content: {row.text}\n"

    impersonators_summary = ""
    for idx, row in enumerate(impersonator_results, 1):
        impersonators_summary += f"{idx}. [{row.platform}] User @{row.username} with {row.followers} followers.\n"

    if not threats_summary: threats_summary = "No high-risk vectors detected.\n"
    if not impersonators_summary: impersonators_summary = "No active impersonators identified.\n"

    # --- 3. Execute Ollama Briefing Analysis ---
    model = os.getenv("LLM_MODEL")
    client = OllamaClient(host="http://localhost:11434")

    prompt = f"""You are a senior Threat Intelligence Director at Umanitek Guardian. 
Write a tight, professional 1-2 paragraph Executive Briefing regarding our target, CEO Alex Mercer.
Identify risks like direct calls to violence or physical tracking hidden behind lookalike profiles.

CRITICAL INDICATORS:
{threats_summary}
{impersonators_summary}

Do not include markdown headers or greetings."""
    
    response = client.chat(model=model, messages=[{"role": "user", "content": prompt}])
    llm_output = response["message"]["content"]

    # --- 4. Process Data & Build Critical Escalations ---
    unique_threats = {}
    safety_violations = []
    
    for row in high_risk_results:
        uname = str(row.username)
        plat = str(row.platform)
        score = float(row.score)
        desc = str(row.desc)
        text = str(row.text)
        cat_str = str(row.categoriesStr)
        text_lower = text.lower()

        # Intercept violence terms or explicit graph node flags
        if "DirectThreat" in cat_str or any(w in text_lower for w in ["shot", "die", "kill", "violence"]):
            safety_violations.append(f"• @{uname} ({plat.upper()}) - Direct Physical Violence Hazard")
        if "Doxxing" in cat_str or any(w in text_lower for w in ["leaked", "address", "dox"]):
            safety_violations.append(f"• @{uname} ({plat.upper()}) - PII Leak / Privacy Hazard")
            
        key = (uname, plat)
        if key not in unique_threats:
            unique_threats[key] = {
                "score": score,
                "category": cat_str,
                "posts": {text},
                "reasons": {desc}
            }
        else:
            if score > unique_threats[key]["score"]:
                unique_threats[key]["score"] = score
            unique_threats[key]["posts"].add(text)
            unique_threats[key]["reasons"].add(desc)
            
            # Combine multi-tags across items
            e_cats = set(c.strip() for c in unique_threats[key]["category"].split(","))
            n_cats = set(c.strip() for c in cat_str.split(","))
            unique_threats[key]["category"] = ", ".join(e_cats.union(n_cats))

    # --- 5. Generate Layout Using ReportLab Flowables ---
    doc = SimpleDocTemplate(output_path, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()
    story = []

    title_style = ParagraphStyle('DocTitle', parent=styles['Heading1'], fontSize=18, textColor=colors.HexColor('#1a252f'), spaceAfter=4)
    subtitle_style = ParagraphStyle('DocSubTitle', parent=styles['Normal'], fontSize=10, textColor=colors.HexColor('#7f8c8d'), spaceAfter=15)
    h2_style = ParagraphStyle('SectionHeader', parent=styles['Heading2'], fontSize=13, textColor=colors.HexColor('#2c3e50'), spaceBefore=12, spaceAfter=8)
    body_style = ParagraphStyle('BodyTextCustom', parent=styles['Normal'], fontSize=10, leading=14, textColor=colors.HexColor('#2d3748'))
    table_text = ParagraphStyle('TableText', parent=styles['Normal'], fontSize=9, leading=12)
    table_header = ParagraphStyle('TableHeader', parent=styles['Normal'], fontSize=9, fontName='Helvetica-Bold', textColor=colors.HexColor('#4a5568'))

    story.append(Paragraph("Umanitek Guardian - Threat Intelligence Analyst Report", title_style))
    story.append(Paragraph("Target Profile: CEO Alex Mercer | Automated Graph-RAG Pipeline Output", subtitle_style))

    # Alert Box Escalation Component
    if safety_violations:
        alert_text = "<b>CRITICAL SAFETY VIOLATIONS (Immediate Escalation Required):</b><br/>" + "<br/>".join(safety_violations[:5])
        alert_p = Paragraph(alert_text, ParagraphStyle('AlertText', parent=body_style, textColor=colors.HexColor('#c53030')))
        alert_table = Table([[alert_p]], colWidths=[530])
        alert_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#fff5f5')),
            ('PADDING', (0,0), (-1,-1), 10),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#e53e3e')),
        ]))
        story.append(alert_table)
        story.append(Spacer(1, 10))

    # Summary Section
    story.append(Paragraph("Executive Briefing", h2_style))
    briefing_table = Table([[Paragraph(llm_output, body_style)]], colWidths=[530])
    briefing_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f1f2f6')),
        ('PADDING', (0,0), (-1,-1), 12),
        ('LINELEFT', (0,0), (0,-1), 4, colors.HexColor('#1a252f')),
    ]))
    story.append(briefing_table)
    story.append(Spacer(1, 10))

    # --- Appendix A - Multi-Page Stable Matrix ---
    story.append(Paragraph("Appendix A: High-Risk Threat Metrics Matrix", h2_style))
    
    # Adjusted column widths to sum up to exactly 520 points (matching your page frame)
    # Column width mapping: Username(75), Plat(45), Risk(25), Categories(80), Content(145), Reason(150)
    matrix_data = [[
        Paragraph("Username", table_header), Paragraph("Platform", table_header),
        Paragraph("Risk", table_header), Paragraph("Categories", table_header),
        Paragraph("Post Content", table_header), Paragraph("System Reason", table_header)
    ]]

    # Instead of pulling from grouped unique_threats dictionary which forces massive rows,
    # loop through the raw SPARQL results directly. This ensures each post gets its own row,
    # allowing ReportLab to cleanly split the table across pages.
    for row in high_risk_results:
        uname = str(row.username)
        plat = str(row.platform)
        score = float(row.score)
        desc = str(row.desc)
        text = str(row.text)
        cat_str = str(row.categoriesStr)

        matrix_data.append([
            Paragraph(f"@{uname}", table_text),
            Paragraph(plat.upper(), table_text),
            Paragraph(f"{score:.2f}", table_text),
            Paragraph(cat_str, table_text),
            Paragraph(text, table_text),
            Paragraph(desc, table_text)
        ])

    # Instantiate the table with strict 520pt constraints
    t_matrix = Table(matrix_data, colWidths=[75, 45, 25, 80, 145, 150], repeatRows=1)
    t_matrix.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#edf2f7')),
        ('PADDING', (0,0), (-1,-1), 6),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(t_matrix)
    story.append(Spacer(1, 10))

    # Appendix B - Lookalike Reach Tracker
    story.append(Paragraph("Appendix B: Graph-Identified Profile Impersonators", h2_style))
    imp_data = [[Paragraph("Target Handle", table_header), Paragraph("Platform", table_header), Paragraph("Audience Reach", table_header)]]
    
    if impersonator_results:
        for row in impersonator_results:
            try: reach_str = f"{int(row.followers):,} followers"
            except: reach_str = f"{row.followers} followers"
            imp_data.append([Paragraph(f"@{row.username}", table_text), Paragraph(str(row.platform).upper(), table_text), Paragraph(reach_str, table_text)])
    else:
        imp_data.append([Paragraph("No lookalike entities flagged.", table_text), Paragraph("-", table_text), Paragraph("-", table_text)])
        
    t_imp = Table(imp_data, colWidths=[180, 130, 220])
    t_imp.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#edf2f7')),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('PADDING', (0,0), (-1,-1), 5),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(t_imp)

    doc.build(story)
    print(f"Success: PDF generated cleanly at: {output_path}")