# import re
# import os
# from typing import Dict, Any, List, Tuple
# from dotenv import load_dotenv
# from src.utils import read_yaml

# load_dotenv()

# class ThreatDetector:
#     def __init__(self, config_path: str):
#         config = read_yaml(config_path)
#         self.threat_keywords = config.get("THREAT_KEYWORDS")
#         self.threat_weights = config.get("THREAT_WEIGHTS")

#     def evaluate_text_signals(self, text: str) -> Tuple[float, List[str], List[str]]:
#         """
#         Analyzes the text content deterministically using regex dictionaries.
#         Returns a tuple of (max_text_risk_score, assigned_categories_list, matched_notes)
#         """
#         text_lower = text.lower()
#         matched_categories = {}
#         notes = []

#         for category, patterns in self.threat_keywords.items():
#             matches = []
#             for pattern in patterns:
#                 if re.search(pattern, text_lower):
#                     matches.append(pattern)
            
#             if matches:
#                 weight = self.threat_weights[category]
#                 # count_bonus = min(0.2, (len(matches) - 1) * 0.1)
#                 # matched_categories[category] = min(1.0, weight + count_bonus)

#                 matched_categories[category] = min(1.0, weight)
#                 notes.append(f"Matched {category} indicators: [{', '.join(matches)}]")

#         if matched_categories:
#             sorted_categories = sorted(matched_categories, key=matched_categories.get, reverse=True)
#             max_score = matched_categories[sorted_categories[0]]
#             return max_score, sorted_categories, notes
        
#         return 0.0, [], []

#     def analyze_item(self, item: Dict[str, Any]) -> Dict[str, Any]:
#         """
#         Main algorithmic evaluation. Combines metadata heuristics and text matching 
#         to output structured threat metrics entirely without API calls.
#         """
#         username_lower = str(item.get("username", "")).lower()
#         author_id = str(item.get("author_id", ""))
#         is_verified = item.get("is_verified", False)
#         follower_count = item.get("follower_count", 0)
#         interactions = item.get("interactions", 0)
#         text = item.get("text", "")

#         is_impersonator = False
#         base_score = 0.0
#         rule_notes = []
#         final_categories = []

#         # 1. Structural Rule: Handle/Nickname Mimicking
#         if ("alexmercer" in username_lower or "mercerary" in username_lower) and author_id != "OFFICIAL_MERCER_ID":
#             if not is_verified:
#                 is_impersonator = True
#                 base_score += 0.5
#                 rule_notes.append("Account handle or nickname matches protected entity but lacks verification status.")
#                 final_categories.append("Impersonation")

#         # 2. Structural Rule: Malicious Amplification Vector
#         if follower_count < 50 and interactions > 500: 
#             base_score += 0.3 
#             rule_notes.append("High engagement profile behavior observed against a critically low follower baseline.")

#         # 3. Content Rule: Regex Text Keyword Analysis
#         text_score, text_categories, text_notes = self.evaluate_text_signals(text)
        
#         for cat in text_categories:
#             if cat not in final_categories:
#                 final_categories.append(cat)

#         final_score = min(1.0, base_score + text_score)
#         all_notes = rule_notes + text_notes

#         if final_score >= 0.5 and not final_categories:
#             final_categories.append("Suspicious Activity")
#         elif not final_categories:
#             final_categories.append("Harmless")

#         if all_notes:
#             reasoning = "System flagged following indicators: " + " | ".join(all_notes)
#         else:
#             reasoning = "No adversarial, behavioral, or language indicators detected."

#         return {
#             "post_id": item.get("post_id"),
#             "author_id": author_id,
#             "username": item.get("username"),
#             "platform": item.get("platform"),
#             "text": text,
#             "follower_count": follower_count,
#             "interactions": interactions,
#             "is_impersonator": is_impersonator,
#             "risk_score": round(final_score, 2),
#             "categories": final_categories, 
#             "reasoning": reasoning
#         }



import re
import os
import csv
from typing import Dict, Any, List, Tuple
from dotenv import load_dotenv
from src.utils import read_yaml

load_dotenv()

class ThreatDetector:
    def __init__(self, config_path: str):
        config = read_yaml(config_path)
        self.threat_keywords = config.get("THREAT_KEYWORDS")
        self.threat_weights = config.get("THREAT_WEIGHTS")

    def evaluate_text_signals(self, text: str) -> Tuple[float, List[str], List[str]]:
        """
        Analyzes the text content deterministically using regex dictionaries.
        Returns a tuple of (max_text_risk_score, assigned_categories_list, matched_notes)
        """
        text_lower = text.lower()
        matched_categories = {}
        notes = []

        for category, patterns in self.threat_keywords.items():
            matches = []
            for pattern in patterns:
                if re.search(pattern, text_lower):
                    matches.append(pattern)
            
            if matches:
                weight = self.threat_weights[category]
                matched_categories[category] = min(1.0, weight)
                notes.append(f"Matched {category} indicators: [{', '.join(matches)}]")

        if matched_categories:
            sorted_categories = sorted(matched_categories, key=matched_categories.get, reverse=True)
            max_score = matched_categories[sorted_categories[0]]
            return max_score, sorted_categories, notes
        
        return 0.0, [], []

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

        is_impersonator = False
        base_score = 0.0
        rule_notes = []
        final_categories = []

        # 1. Structural Rule: Handle/Nickname Mimicking
        # if ("alexmercer" in username_lower or "mercerary" in username_lower) and author_id != "OFFICIAL_MERCER_ID":
        if ("alexmercer" in username_lower or "mercerary" in username_lower):
            if not is_verified:
                is_impersonator = True
                base_score += 0.5
                rule_notes.append("Account handle or nickname matches protected entity but lacks verification status.")
                final_categories.append("Impersonation")

        # 2. Structural Rule: Malicious Amplification Vector
        if follower_count < 50 and interactions > 500: 
            base_score += 0.3 
            rule_notes.append("High engagement profile behavior observed against a critically low follower baseline.")

        # 3. Content Rule: Regex Text Keyword Analysis
        text_score, text_categories, text_notes = self.evaluate_text_signals(text)
        
        for cat in text_categories:
            if cat not in final_categories:
                final_categories.append(cat)

        final_score = min(1.0, base_score + text_score)
        all_notes = rule_notes + text_notes

        if final_score >= 0.5 and not final_categories:
            final_categories.append("Suspicious Activity")
        elif not final_categories:
            final_categories.append("Harmless")

        if all_notes:
            reasoning = "System flagged following indicators: " + " | ".join(all_notes)
        else:
            reasoning = "No adversarial, behavioral, or language indicators detected."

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
                
        # print(f"Success: Visualization-ready CSV saved to: {output_path}")