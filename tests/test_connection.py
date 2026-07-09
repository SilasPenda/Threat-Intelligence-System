import os
from src.logger import logging

import pytest
from dotenv import load_dotenv
from ollama import Client as OllamaClient


load_dotenv()

qdrant_url = os.getenv("QDRANT_URL")
qdrant_api_key = os.getenv("QDRANT_API_KEY")
llm_type = os.getenv("LLM_TYPE")
model_name = os.getenv("MODEL_NAME")
contract_collection = os.getenv("CONTRACT_COLLECTION_NAME")
policy_collection = os.getenv("POLICY_COLLECTION_NAME")


def test_llm_connection():
    """
    Test if the LLM can be instantiated and respond.
    """
    try:
        model = os.getenv("LLM_MODEL")
        client = OllamaClient(host="http://localhost:11434")

        response = client.chat(
                model=model,
                messages = [{"role": "user", "content": "What is today's date?"}]
            )
        llm_output = response["message"]["content"]

        assert llm_output is not None, "LLM did not return a response."
        logging.info("LLM connection test passed.")

    except Exception as e:
        pytest.fail(f"Failed to connect to LLM '{llm_type}': {e}")
