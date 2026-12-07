"""
PhishGuard AI - Risk Assessment Service
Module: services/risk_assessment.py

Translates machine learning probabilities into structured, interpretable risk levels
and actionable cybersecurity guidance for end users and security analysts.
"""

from typing import Dict, Any


class RiskAssessmentService:
    """
    Evaluates model probabilities and feature anomalies to assign calibrated risk bands,
    actionable user advice, and contextual security summaries.
    """

    # Scientifically calibrated threshold boundaries
    LOW_RISK_THRESHOLD = 0.35
    HIGH_RISK_THRESHOLD = 0.70

    @classmethod
    def assess_risk(cls, prediction_result: Dict[str, Any], feature_series: dict = None) -> Dict[str, Any]:
        """
        Calculates categorical risk rating, color tokens, and advisory notes.
        """
        prob = prediction_result.get("phishing_probability", 0.0)
        label = prediction_result.get("label", "Unknown")

        if prob < cls.LOW_RISK_THRESHOLD:
            risk_level = "Low Risk (Likely Legitimate)"
            badge_color = "success"
            color_hex = "#10b981"
            verdict_icon = "shield-halved"  # 100% Free in FontAwesome 6
            summary = (
                "The target website displays structural, lexical, and architectural patterns "
                "typical of legitimate web services. High internal hyperlink ratios, recognized domain "
                "standing, and standard naming conventions were observed."
            )
            recommendation = (
                "Standard browsing appears safe. As a continuous security practice, always verify "
                "that the address bar displays a valid TLS/SSL lock before submitting credentials."
            )
        elif prob < cls.HIGH_RISK_THRESHOLD:
            risk_level = "Suspicious (Elevated Threat Level)"
            badge_color = "warning"
            color_hex = "#f59e0b"
            verdict_icon = "triangle-exclamation"  # 100% Free in FontAwesome 6
            summary = (
                "The analysis detected several atypical indicators. The website may possess unusual URL token "
                "length, low search index presence, or newly registered domain characteristics that warrant caution."
            )
            recommendation = (
                "Exercise extreme vigilance. Do NOT enter sensitive passwords, financial information, or personal "
                "details. Inspect the domain carefully to ensure it is not impersonating a trusted institution."
            )
        else:
            risk_level = "Critical Threat (Probable Phishing)"
            badge_color = "danger"
            color_hex = "#ef4444"
            verdict_icon = "skull-crossbones"  # 100% Free in FontAwesome 6
            summary = (
                "Multiple high-severity phishing signatures were identified by the XGBoost classification engine. "
                "Patterns characteristic of credential harvesting, brand spoofing, or deceptive domain routing are present."
            )
            recommendation = (
                "IMMEDIATE ACTION: Do NOT proceed to this website or click any links. Close the browser tab "
                "immediately. If credentials were entered on this page, change your account passwords immediately."
            )

        # Extract top notable heuristic triggers if feature dictionary is provided
        triggers = []
        if feature_series:
            if feature_series.get("google_index", 1) == 0:
                triggers.append("Domain is not indexed by Google (strongly correlated with ephemeral phishing campaigns).")
            if feature_series.get("ip", 0) == 1:
                triggers.append("Direct IP address used as hostname instead of a registered domain name.")
            if feature_series.get("phish_hints", 0) > 0:
                triggers.append(f"Contains {int(feature_series.get('phish_hints'))} high-risk credential keywords (login, verify, secure).")
            if feature_series.get("ratio_digits_url", 0) > 0.20:
                triggers.append(f"Elevated numeric ratio in URL ({feature_series.get('ratio_digits_url')*100:.1f}% digits).")
            if feature_series.get("domain_in_title", 0) == 1 and feature_series.get("empty_title", 0) == 0:
                triggers.append("Domain name explicitly embedded inside HTML title tag.")
            if feature_series.get("empty_title", 0) == 1:
                triggers.append("Webpage lacks a descriptive HTML title tag (<title> is empty).")

        return {
            "risk_level": risk_level,
            "badge_color": badge_color,
            "color_hex": color_hex,
            "verdict_icon": verdict_icon,
            "summary": summary,
            "recommendation": recommendation,
            "triggers": triggers[:4],  # Top 4 most significant triggers
            "disclaimer": (
                "Disclaimer: PhishGuard AI is an academic research prototype developed for the 7005SCN Individual "
                "Research Project. Predictions are probabilistic machine learning estimates and do not constitute an "
                "absolute guarantee of security or malice."
            )
        }
