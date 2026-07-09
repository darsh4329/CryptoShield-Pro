import pytest
from cryptoshield.utils.password_analyzer import PasswordAnalyzer

def test_password_strength_empty():
    res = PasswordAnalyzer.analyze("")
    assert res["score"] == 0
    assert res["rating"] == "Empty"
    assert res["entropy_bits"] == 0.0

def test_password_strength_weak():
    res = PasswordAnalyzer.analyze("12345")
    assert res["score"] == 0
    assert res["rating"] == "Very Weak"

def test_password_strength_medium():
    res = PasswordAnalyzer.analyze("P@ss12")
    assert res["score"] <= 2
    assert len(res["feedback"]) > 0

def test_password_strength_strong():
    res = PasswordAnalyzer.analyze("SuperSecureP@ssw0rd999!")
    assert res["score"] >= 3
    assert res["rating"] in ("Strong", "Very Strong")
    assert res["entropy_bits"] > 80.0
