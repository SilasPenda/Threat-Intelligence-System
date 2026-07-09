import os
from typing import Dict, Any
from ollama import Client as OllamaClient
from pydantic import BaseModel, Field
from dotenv import load_dotenv

load_dotenv()  # Load environment variables from .env file

# Define structured output schema for the LLM
class ThreatAnalysis(BaseModel):
    risk_score: float = Field(description="Risk rating from 0.0 (completely safe) to 1.0 (imminent danger)")
    category: str = Field(description="Category: Impersonation, Harmless, Coordinated Narrative, Doxxing, or Direct Threat")
    reasoning: str = Field(description="Clear explanation of why this post constitutes a threat or is benign")

class ThreatDetector:
    def __init__(self):
        self.model = os.getenv("LLM_MODEL")

        self.client = OllamaClient(host="http://localhost:11434")

    def run_rules_engine(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """Performs deterministic heuristic risk calculations."""
        signals = {
            "is_impersonator": False,
            "rule_risk_modifier": 0.0,
            "rule_notes": []
        }
        
        username_lower = str(item.get("username", "")).lower()
        author_id = str(item.get("author_id", ""))
        
        # Rule 1: Impersonation check
        # Target: Alex Mercer / @alexmercer / The Mercerary
        if ("alexmercer" in username_lower or "mercerary" in username_lower) and author_id != "OFFICIAL_MERCER_ID":
            if not item.get("is_verified", False):
                signals["is_impersonator"] = True
                signals["rule_risk_modifier"] += 0.5
                signals["rule_notes"].append("Unverified account mimicking protected handle or nickname.")
                
        # Rule 2: Bot-like amplification behavior
        if item.get("follower_count", 0) < 50 and item.get("interactions", 0) > 500:
            signals["rule_risk_modifier"] += 0.3
            signals["rule_notes"].append("High engagement relative to an extremely low follower baseline (potential bot amplification).")
            
        return signals

    def run_llm_analysis(self, text: str) -> ThreatAnalysis:
        """Invokes Ollama with structured output constraints."""

        if not self.client:
            return ThreatAnalysis(
                risk_score=0.1,
                category="Harmless",
                reasoning="Mock analysis (No API key present)"
            )

        prompt = f"""
        Analyze the following social media post concerning public tech figure Alex Mercer (CEO of Meridian Labs).

        Evaluate if it contains:
        - identity abuse
        - misinformation
        - coordinated attack narratives
        - targeted threats

        Post Text:
        "{text}"
        """

        messages = [
            {
                "role": "system",
                "content": (
                    "You are an expert Threat Intelligence Analyst specialized "
                    "in executive protection. Return only JSON matching the schema."
                )
            },
            {
                "role": "user",
                "content": prompt
            }
        ]

        try:
            response = self.client.chat(
                model=self.model,
                messages=messages,
                format=ThreatAnalysis.model_json_schema()
            )

            llm_output = response["message"]["content"]

            return ThreatAnalysis.model_validate_json(llm_output)

        except Exception as e:
            return ThreatAnalysis(risk_score=0.5, category="Unknown", reasoning=f"LLM parsing failed: {str(e)}")

    def analyze_item(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """Combines structural heuristics and LLM evaluation into a unified payload."""
        
        rule_signals = self.run_rules_engine(item)
        llm_signals = self.run_llm_analysis(item.get("text", ""))
        
        # Synthesize hybrid risk score (capped at 1.0)
        final_score = min(1.0, llm_signals.risk_score + rule_signals["rule_risk_modifier"])
        
        combined_reasoning = llm_signals.reasoning
        if rule_signals["rule_notes"]:
            combined_reasoning = f"[Rule Alert: {'; '.join(rule_signals['rule_notes'])}] " + combined_reasoning
            
        return {
            "post_id": item["post_id"],
            "author_id": item["author_id"],
            "username": item["username"],
            "platform": item["platform"],
            "text": item["text"],
            "follower_count": item["follower_count"],
            "interactions": item["interactions"],
            "is_impersonator": rule_signals["is_impersonator"],
            "risk_score": round(final_score, 2),
            "category": llm_signals.category,
            "reasoning": combined_reasoning
        }