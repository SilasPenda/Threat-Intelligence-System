import pytest
from src.detector import ThreatDetector


def test_impersonator_detection():
    detector = ThreatDetector()

    item = {
        "post_id": "101",
        "author_id": "malicious_actor_99",
        "username": "RealAlexMercerary",
        "is_verified": False,
        "follower_count": 10,
        "interactions": 5,
        "text": "Hello world"
    }

    result = detector.analyze_item(item)

    assert result["is_impersonator"] is True
    assert result["category"] == "Impersonation"
    assert result["risk_score"] >= 0.5


def test_direct_threat_detection():
    detector = ThreatDetector()

    item = {
        "post_id": "102",
        "author_id": "user_abc",
        "username": "normal_user",
        "is_verified": False,
        "follower_count": 100,
        "interactions": 10,
        "text": "I will hunt down Alex Mercer"
    }

    result = detector.analyze_item(item)

    assert result["category"] == "Direct Threat"
    assert result["risk_score"] >= 0.7
    assert "Direct Threat" in result["reasoning"]


def test_doxxing_detection():
    detector = ThreatDetector()

    item = {
        "post_id": "103",
        "author_id": "user_xyz",
        "username": "random_user",
        "is_verified": False,
        "follower_count": 200,
        "interactions": 20,
        "text": "I leaked his home address"
    }

    result = detector.analyze_item(item)

    assert result["category"] == "Doxxing"
    assert result["risk_score"] >= 0.6


def test_harmless_post():
    detector = ThreatDetector()

    item = {
        "post_id": "104",
        "author_id": "user_normal",
        "username": "techfan",
        "is_verified": True,
        "follower_count": 1000,
        "interactions": 50,
        "text": "Alex Mercer gave an interesting technology talk today"
    }

    result = detector.analyze_item(item)

    assert result["category"] == "Harmless"
    assert result["risk_score"] == 0.0
    assert result["is_impersonator"] is False