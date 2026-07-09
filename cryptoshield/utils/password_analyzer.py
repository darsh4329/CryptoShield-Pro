import math
import re
from typing import Dict, Any, Tuple

class PasswordAnalyzer:
    @staticmethod
    def analyze(password: str) -> Dict[str, Any]:
        """
        Analyzes a password's strength using character pool entropy and rule-based heuristic checks.
        Returns:
            Dict containing:
            - 'entropy_bits': Shannon entropy estimate in bits
            - 'score': 0 (Very Weak) to 4 (Very Strong)
            - 'rating': Human readable label
            - 'color': Visual feedback color (hex/bootstrap color name)
            - 'feedback': List of improvement tips
        """
        feedback = []
        if not password:
            return {
                "entropy_bits": 0.0,
                "score": 0,
                "rating": "Empty",
                "color": "danger",
                "feedback": ["Password cannot be empty."]
            }

        length = len(password)
        
        # Calculate character pool size (R)
        has_lower = bool(re.search(r"[a-z]", password))
        has_upper = bool(re.search(r"[A-Z]", password))
        has_digit = bool(re.search(r"[0-9]", password))
        has_special = bool(re.search(r"[^a-zA-Z0-9]", password))
        
        pool_size = 0
        if has_lower:
            pool_size += 26
        if has_upper:
            pool_size += 26
        if has_digit:
            pool_size += 10
        if has_special:
            pool_size += 32 # Common ASCII special characters count
            
        # Entropy: L * log2(R)
        entropy = length * math.log2(pool_size) if pool_size > 0 else 0.0
        
        # Collect improvement suggestions
        if length < 8:
            feedback.append("Increase length to at least 8 characters (12+ recommended).")
        if not has_lower:
            feedback.append("Add lowercase letters.")
        if not has_upper:
            feedback.append("Add uppercase letters.")
        if not has_digit:
            feedback.append("Add numbers.")
        if not has_special:
            feedback.append("Add special characters (e.g., !, @, #, $, %).")
            
        # Score calculation based on entropy and length
        if entropy < 30 or length < 6:
            score = 0
            rating = "Very Weak"
            color = "danger"
        elif entropy < 50 or length < 8:
            score = 1
            rating = "Weak"
            color = "warning"
        elif entropy < 70 or not (has_lower and has_upper and (has_digit or has_special)):
            score = 2
            rating = "Medium"
            color = "warning"
        elif entropy < 90:
            score = 3
            rating = "Strong"
            color = "success"
        else:
            score = 4
            rating = "Very Strong"
            color = "success"
            
        if score >= 3 and len(feedback) == 0:
            feedback.append("Excellent password! Meets all complexity guidelines.")
            
        return {
            "entropy_bits": round(entropy, 1),
            "score": score,
            "rating": rating,
            "color": color,
            "feedback": feedback
        }
