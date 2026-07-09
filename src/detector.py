import re
import os
from typing import Dict, Any, List, Tuple

from dotenv import load_dotenv

load_dotenv()

class ThreatDetector:
    def __init__(self):
        # Define high-signal keyword dictionaries for semantic evaluation
        # self.threat_keywords = {
        #     "Direct Threat": [
        #         r"kill", r"assassinate", r"destroy", r"hunt down", r"find where he lives", 
        #         r"track down", r"beat up", r"eliminated", r"die", r"watch your back"
        #     ],
        #     "Doxxing": [
        #         r"address", r"leaked", r"home address", r"coordinates", r"phone number", 
        #         r"personal cell", r"private email", r"where he lives", r"ssn"
        #     ],
        #     "Coordinated Narrative": [
        #         r"boycott", r"scam", r"fraud", r"exposed", r"insider trading", r"lying to shareholders", 
        #         r"fake tech", r"vaporware", r"meridian labs is a lie", r"wake up people", r"puppet"
        #     ],
        #     "Impersonation": [
        #         r"official account", r"backup account", r"real alex mercer", r"dm me for info"
        #     ]
        # }

        self.threat_keywords = os.getenv("THREAT_KEYWORDS")
        self.threat_weights = os.getenv("THREAT_WEIGHTS")

    def evaluate_text_signals(self, text: str) -> Tuple[float, str, List[str]]:
        """
        Analyzes the text content deterministically using regex dictionaries.
        Returns a tuple of (text_risk_score, assigned_category, matched_notes)
        """
        text_lower = text.lower()
        matched_categories = {}
        notes = []

        # Scan text against lexical threat categories
        for category, patterns in self.threat_keywords.items():
            matches = []
            for pattern in patterns:
                if re.search(pattern, text_lower):
                    matches.append(pattern)
            
            if matches:
                # Weight categories based on severity
                weight = self.threat_weights[category]
                
                # Boost weight slightly if multiple keywords in the same category match
                count_bonus = min(0.2, (len(matches) - 1) * 0.1)
                matched_categories[category] = min(1.0, weight + count_bonus)
                notes.append(f"Matched {category} indicators: [{', '.join(matches)}]")

        # Determine highest risk category matched
        if matched_categories:
            top_category = max(matched_categories, key=matched_categories.get)
            text_score = matched_categories[top_category]
        else:
            top_category = "Harmless"
            text_score = 0.0

        return text_score, top_category, notes

    def analyze_item(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main algorithmic evaluation. Combines metadata heuristics and text matching 
        to output structured threat metrics entirely without API calls.
        """
        username_lower = str(item.get("username", "")).lower()
        author_id = str(item.get("author_id", ""))
        is_verified = item.get("is_verified", False)
        follower_count = item.get("follower_count", 0)
        interactions = item.get("interactions", 0)
        text = item.get("text", "")

        # Accumulators
        is_impersonator = False
        base_score = 0.0
        rule_notes = []

        # 1. Structural Rule: Handle/Nickname Mimicking
        # Protected handles: @alexmercer, "The Mercerary"
        if ("alexmercer" in username_lower or "mercerary" in username_lower) and author_id != "OFFICIAL_MERCER_ID":
            if not is_verified:
                is_impersonator = True
                base_score += 0.5
                rule_notes.append("Account handle or nickname matches protected entity but lacks verification status.")

        # 2. Structural Rule: Malicious Amplification Vector (Bot check)
        engagement_ratio = interactions / max(follower_count, 1)

        if engagement_ratio > 10 and follower_count < 500:
            base_score += 0.3
            rule_notes.append("High engagement relative to small follower base suggests possible coordinated amplification.")

        # 3. Content Rule: Regex Text Keyword Analysis
        text_score, text_category, text_notes = self.evaluate_text_signals(text)
        
        # Combine structural flags with semantic text flags
        final_score = min(1.0, base_score + text_score)
        all_notes = rule_notes + text_notes

        # Resolve Final Category Hierarchy
        final_category = "Harmless"
        if is_impersonator:
            final_category = "Impersonation"
        if text_category != "Harmless" and text_score >= base_score:
            final_category = text_category
            
        # Fallback to general Threat if high risk but unclassified
        if final_score >= 0.5 and final_category == "Harmless":
            final_category = "Suspicious Activity"

        # Generate Human-Readable Reasoning Statement
        if all_notes:
            reasoning = "System flagged following indicators: " + " | ".join(all_notes)
        else:
            reasoning = "No adversarial, behavioral, or language indicators detected. Account content falls within baseline parameters."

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
            "category": final_category,
            "reasoning": reasoning
        }