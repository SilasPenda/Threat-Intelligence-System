import pandas as pd
from typing import Dict, Any, List

def load_social_data(file_path: str) -> List[Dict[str, Any]]:
    """Loads social media data from CSV or JSON and returns a list of dictionaries."""
    try:
        if file_path.endswith('.csv'):
            df = pd.read_csv(file_path)
        elif file_path.endswith('.json'):
            df = pd.read_json(file_path)
        else:
            raise ValueError("Unsupported file format. Please use .csv or .json")
        
        # Ensure numerical or boolean column defaults
        df['follower_count'] = df['follower_count'].fillna(0).astype(int)
        df['interactions'] = df['interactions'].fillna(0).astype(int)
        df['is_verified'] = df['is_verified'].fillna(False).astype(bool)
        df['text'] = df['text'].fillna("")

        df = df.sample(n=min(len(df), 100), random_state=42)  # Limit to 100 records for testing

        return df.to_dict(orient='records')
    
    except Exception as e:
        print(f"Error loading data from {file_path}: {e}")
        return []