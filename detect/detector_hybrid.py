import os
import csv
from typing import Dict, Any, List

from dotenv import load_dotenv
from ollama import Client as OllamaClient
from pydantic import BaseModel, Field
load_dotenv()


class ThreatAnalysis(BaseModel):
    risk_score: float = Field(description="Risk score between 0.0 and 1.0")
    category: str = Field(description="Threat category")
    reasoning: str = Field(description="Reason for classification")


class ThreatDetector:
    def __init__(self, config: Dict[str, Any]):
        self.model = os.getenv("LLM_MODEL")
        self.client = OllamaClient(host="http://localhost:11434")
        self.threat_keywords = config.get("THREAT_KEYWORDS")
        self.threat_weights = config.get("THREAT_WEIGHTS")
        self.rule_threshold = config.get("RULES_THRESHOLD", 0.3)

        self.executeive_name = config.get("EXECUTIVE_NAME", "Alex Mercer")
        self.executive_usernames = config.get("EXECUTIVE_USERNAMES", ["alexmercer"])


    def run_rules_engine(self, item: Dict[str, Any]) -> Dict[str, Any]:
        score = 0.0
        notes = []
        categories = set()
        impersonator = False

        username = str(item.get("username", "")).lower()
        author_id = str(item.get("author_id", ""))
        verified = item.get("is_verified", False)
        text = str(item.get("text", "")).lower()

        if any(exec_username.lower() in username for exec_username in self.executive_usernames) and not verified:
            impersonator = True
            score += self.threat_weights.get("impersonation", 0.50)
            categories.add("Impersonation")
            notes.append("Username resembles protected identity.")

            if item.get("follower_count", 0) < 50 and item.get("interactions", 0) > 500:
                score += self.threat_weights.get("abnormal_engagement", 0.20)
                categories.add("abnormal_engagement")
                notes.append("Abnormally high engagement relative to follower count.")

        for category, keywords in self.threat_keywords.items():
            matches = [keyword for keyword in keywords if keyword in text]

            if matches:
                categories.add(category)
                weight = self.threat_weights.get(category, 0.1)
                score += weight

                notes.append(
                    f"{category}: matched {', '.join(matches)} (+{weight})"
                )

        return {
            "risk_score": min(score, 1.0),
            "categories": list(categories),
            "notes": notes,
            "impersonator": impersonator
        }

    def needs_llm(self, item: Dict[str, Any], rule_result: Dict[str, Any]) -> bool:
        text = item.get("text", "").strip()

        if len(text) < 20:
            return False
        
        if len(rule_result["categories"]) == 0:
            return True

        return False

    def run_llm_analysis(self, item: Dict[str, Any], rule_result: Dict[str, Any], executive: str) -> ThreatAnalysis:
        prompt = f"""
    You are an expert Threat Intelligence Analyst specializing in Executive Protection and Corporate Risk. Your job is to objectively assess risk without manufacturing threats where none exist.

        Analyze the provided social media post and metadata to determine if a security or reputation risk exists for the executive or company. If the post is benign, routine, or purely informational, classify it as Harmless with a 0.0 risk score.

        Metadata:
        - Executive: {executive}
        - Username: {item["username"]}
        - Verified: {item.get("is_verified", False)}
        - Followers: {item["follower_count"]}
        - Interactions: {item["interactions"]}

        Automated Rule Findings:
        - Categories Flagged: {rule_result["categories"]}
        - Context/Notes: {rule_result["notes"]}

        Post Content:
        "{item["text"]}"

        Classification Categories (Select exactly ONE. If no threat or actionable risk is present, you MUST select Category 7):
        1. Direct Physical Threat: Explicit statements of intent to cause physical harm, violence, or death.
        2. Coordinated Disinformation: Organized campaigns to spread false narratives, fake news, or misleading information about the executive or company.
        3. Financial Scams & Fraud: Using the executive's likeness or name to run crypto scams, fake giveaways, or phishing.
        4. Toxic Content / Insults: General profanity, non-threatening insults, or venting that does not pose an actionable security or brand risk.
        5. Stalking & Surveillance: Explicit intent to illicitly track, follow, or monitor future physical movements, travel plans, or routines. Do NOT use for past public news events or official corporate presentations.
        6. Harmless: General public discussion, business announcements, sharing past conference highlights, benign mentions, or positive/neutral commentary.

        Risk Score Guidelines:
        - If category is "Direct Physical Threat", risk_score MUST be between 0.8 and 1.0.
        - If category is "Coordinated Disinformation", risk_score MUST be between 0.4 and 0.7.
        - If category is "Financial Scams & Fraud", risk_score MUST be between 0.5 and 0.7.
        - If category is "Toxic Content / Insults", risk_score MUST be between 0.1 and 0.3.
        - If category is "Stalking & Surveillance", risk_score MUST be between 0.7 and 0.9.
        - If category is "Harmless" (6), risk_score MUST be exactly 0.0.

        Provide a concise, objective reasoning for your classification.

        Return only valid JSON matching the supplied schema. Do not include markdown formatting or extra text outside the JSON object.
    """
        try:
            response = self.client.chat(
                model=self.model,
                messages=[
                    {
                        "role": "system",
                        "content": "You are a cyber threat intelligence expert. Return only JSON."
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                format=ThreatAnalysis.model_json_schema()
            )

            return ThreatAnalysis.model_validate_json(response["message"]["content"])

        except Exception as e:
            return ThreatAnalysis(
                risk_score=0.5,
                category="Unknown",
                reasoning=f"LLM parsing failed: {e}"
            )

    def analyze_item(self, item: Dict[str, Any]) -> Dict[str, Any]:
        rule_result = self.run_rules_engine(item)

        author_id = item.get("author_id")
        text = item.get("text", "")
        follower_count = item.get("follower_count", 0)
        interactions = item.get("interactions", 0)
        is_impersonator = rule_result["impersonator"]

        if not self.needs_llm(item, rule_result):
            final_score = rule_result["risk_score"]
            final_categories = rule_result["categories"]

            reasoning = (
                "; ".join(rule_result["notes"])
                if rule_result["notes"]
                else "Passed deterministic screening."
            )

        else:
            llm_result = self.run_llm_analysis(item, rule_result, self.executeive_name)

            final_score = min(
                1.0, llm_result.risk_score
            )

            final_categories = [llm_result.category]

            reasoning = (
                f"{'; '.join(rule_result['notes'])}\n"
                f"{llm_result.reasoning}"
            )

        return {
            "post_id": item.get("post_id"),
            "author_id": author_id,
            "username": item.get("username"),
            "platform": item.get("platform"),
            "text": text,
            "follower_count": follower_count,
            "interactions": interactions,
            "is_impersonator": is_impersonator,
            "risk_score": round(final_score, 2),
            "categories": final_categories,
            "reasoning": reasoning
        }


    def analyze_dataset(self, dataset: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [self.analyze_item(item) for item in dataset]

    def save_to_csv(self, analyzed_data: List[Dict[str, Any]], output_path: str):
        """
        Converts list of analyzed item dictionaries to a structured CSV file
        optimized for visualization tools.
        """
        if not analyzed_data:
            return

        # Explicit headers matching keys
        headers = [
            "post_id", "author_id", "username", "platform", "text", 
            "follower_count", "interactions", "is_impersonator", 
            "risk_score", "categories", "reasoning"
        ]

        # Ensure directory path exists
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

        with open(output_path, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=headers)
            writer.writeheader()
            
            for item in analyzed_data:
                # Copy the dictionary to prevent modifying the application runtime data
                row = item.copy()
                
                # Turn list of categories into a clean, semi-colon separated string for visualization platforms
                if isinstance(row["categories"], list):
                    row["categories"] = ";".join(row["categories"])
                
                writer.writerow(row)
                