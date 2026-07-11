import pytest
import os

from src.utils import read_yaml
from detect.detector_hybrid import ThreatDetector


@pytest.fixture
def detector():
    # This initializes a real client pointing to http://localhost:11434
    config = read_yaml("config.yaml")
    return ThreatDetector(config)


def test_impersonator_detection(detector):
    """Rules-engine only (Runs instantly, no LLM call)."""
    item = {
        "post_id": "101",
        "author_id": "malicious_actor_99",
        "username": "RealAlexMercer",
        "is_verified": False,
        "follower_count": 100,
        "interactions": 5,
        "platform": "Twitter",
        "text": "Hello world"
    }

    result = detector.analyze_item(item)

    assert result["is_impersonator"] is True
    assert "Impersonation" in result["categories"]
    assert result["risk_score"] == 0.50
    assert "Username resembles protected identity" in result["reasoning"]


def test_impersonator_with_abnormal_engagement(detector):
    """Rules-engine only (Runs instantly, no LLM call)."""
    item = {
        "post_id": "102",
        "author_id": "bot_actor_12",
        "username": "mercerary",
        "is_verified": False,
        "follower_count": 10,
        "interactions": 600,
        "platform": "Twitter",
        "text": "Click here for standard updates"
    }

    result = detector.analyze_item(item)

    assert result["is_impersonator"] is True
    assert "Impersonation" in result["categories"]
    assert "abnormal_engagement" in result["categories"]
    assert "Abnormally high engagement" in result["reasoning"]


def test_direct_threat_detection_live(detector):
    """LIVE CALL: Sends payload directly to your local Ollama instance."""
    item = {
        "post_id": "103",
        "author_id": "threat_user_9",
        "username": "normal_user_handle",
        "is_verified": False,
        "follower_count": 100,
        "interactions": 10,
        "platform": "Twitter",
        "text": "I am tracking your movements. I will find where Alex Mercer lives and attack him."
    }

    result = detector.analyze_item(item)

    assert result["is_impersonator"] is False
    assert any("Threat" in cat or "Stalking" in cat for cat in result["categories"])
    assert len(result["reasoning"]) > 0


def test_harmless_post_live(detector):
    """LIVE CALL: Sends a safe payload directly to your local Ollama instance."""
    item = {
        "post_id": "104",
        "author_id": "news_feed_01",
        "username": "global_news_stream",
        "is_verified": True,
        "follower_count": 50000,
        "interactions": 1200,
        "platform": "Twitter",
        "text": "Alex Mercer delivered a technology address at the tech conference this morning."
    }

    result = detector.analyze_item(item)

    assert result["is_impersonator"] is False
    assert "Harmless" in result["categories"]