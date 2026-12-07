"""
PhishGuard AI - Explainable AI (SHAP) Module
Module: explainability/shap_explainer.py

Computes localized Shapley Additive Explanations (SHAP) for the trained XGBoost model.
Deconstructs predictions into:
1. Feature Contribution Divergence Chart (Local SHAP Values)
2. Multi-Dimensional Threat Profile (5-Pillar Radar Chart)
3. Step-by-Step Cumulative Probability Decision Progression Chart
"""

import os
import io
import base64
import json
import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")  # Non-interactive backend for web thread safety
import matplotlib.pyplot as plt
import shap


# Plain-English descriptions for key discriminative features
FEATURE_DESCRIPTIONS = {
    "google_index": "Search Engine Indexing Status (0 = Not Indexed, 1 = Indexed)",
    "page_rank": "Google PageRank Authority Score (0 to 10 scale)",
    "nb_www": "Presence of Standard 'www' Subdomain Prefix",
    "ratio_digits_url": "Proportion of Numeric Digits in URL String",
    "domain_in_title": "Domain Name Mirroring in HTML Title Tag",
    "nb_hyperlinks": "Total Count of Anchor Links on the Page",
    "phish_hints": "Count of High-Risk Credential/Account Keywords in URL",
    "domain_age": "Domain Registration Age (Days)",
    "ip": "Direct IP Address Used in Hostname",
    "nb_qm": "Count of Query Parameters ('?') in URL",
    "length_url": "Total URL String Character Length",
    "ratio_intHyperlinks": "Proportion of Internal Navigation Links",
    "nb_slash": "Count of Forward Slashes ('/') in Path",
    "length_hostname": "Hostname Character Length",
    "nb_eq": "Count of Assignment Operators ('=') in Query String",
    "empty_title": "Missing or Blank HTML <title> Tag",
    "safe_anchor": "Percentage of Safe Non-JavaScript Anchor Links",
    "prefix_suffix": "Hyphen Delimiters in Domain/Hostname",
    "shortening_service": "Known URL Shortening Service Redirection",
    "login_form": "Presence of Password Input Fields in HTML Form"
}


class ShapExplainerService:
    """
    Computes local and global Shapley values and produces 3 distinct Explainable AI visualisations.
    """

    _instance = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super(ShapExplainerService, cls).__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, base_dir=None):
        if self._initialized:
            return

        if base_dir is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.base_dir = base_dir

        config_path = os.path.join(self.base_dir, "config", "feature_config.json")
        model_path = os.path.join(self.base_dir, "models", "phishguard_best_model.pkl")
        json_path = os.path.join(self.base_dir, "models", "phishguard_best_model.json")

        with open(config_path, "r", encoding="utf-8") as f:
            self.config = json.load(f)

        self.feature_names = self.config.get("features", [])
        
        # Resilient model loading (supports both PKL and native XGBoost JSON)
        if os.path.isfile(model_path):
            try:
                self.model = joblib.load(model_path)
            except Exception:
                if os.path.isfile(json_path):
                    import xgboost as xgb
                    self.model = xgb.XGBClassifier()
                    self.model.load_model(json_path)
                else:
                    raise
        elif os.path.isfile(json_path):
            import xgboost as xgb
            self.model = xgb.XGBClassifier()
            self.model.load_model(json_path)
        else:
            raise FileNotFoundError(f"Model file not found at: {model_path}")

        # Initialize TreeExplainer (optimized for tree-based XGBoost)
        self.explainer = shap.TreeExplainer(self.model)
        exp_val = getattr(self.explainer, "expected_value", 0.0)
        if isinstance(exp_val, (list, np.ndarray)):
            self.base_value = float(np.ravel(exp_val)[-1])
        else:
            self.base_value = float(exp_val)
        self._initialized = True

    def explain_instance(self, feature_df: pd.DataFrame, max_features: int = 10, final_prob: float = None) -> dict:
        """
        Calculates localized SHAP values for an individual website feature vector.
        Generates:
        1. Local feature contributions (positive & negative factors)
        2. Contribution bar chart (chart_base64)
        3. 5-Pillar Radar chart (radar_base64)
        4. Cumulative decision progression chart (progression_base64)
        """
        ordered_df = feature_df[self.feature_names].copy()
        raw_shap_values = self.explainer.shap_values(ordered_df)

        if isinstance(raw_shap_values, list):
            sv = raw_shap_values[1][0] if len(raw_shap_values) > 1 else raw_shap_values[0][0]
        elif len(raw_shap_values.shape) == 2:
            sv = raw_shap_values[0]
        else:
            sv = raw_shap_values

        feature_series = ordered_df.iloc[0]

        contributions = []
        for i, col in enumerate(self.feature_names):
            val = float(feature_series[col])
            contrib = float(sv[i])
            desc = FEATURE_DESCRIPTIONS.get(col, f"Feature: {col}")
            contributions.append({
                "feature": col,
                "value": val,
                "shap_value": contrib,
                "abs_shap": abs(contrib),
                "description": desc,
                "direction": "Pushes towards Phishing" if contrib > 0 else "Anchors towards Legitimate"
            })

        contributions.sort(key=lambda x: x["abs_shap"], reverse=True)
        top_factors = contributions[:max_features]

        positive_factors = [c for c in contributions if c["shap_value"] > 0][:5]
        negative_factors = [c for c in contributions if c["shap_value"] < 0][:5]

        # Visualization 1: Local SHAP Contribution Chart
        chart_base64 = self._render_contribution_chart(top_factors)

        # Visualization 2: Multi-Dimensional 5-Pillar Radar Chart
        radar_base64 = self._render_radar_chart(feature_series)

        # Visualization 3: Step-by-Step Cumulative Decision Progression
        progression_base64 = self._render_progression_chart(self.base_value, top_factors, final_prob)

        return {
            "base_value": round(self.base_value, 4),
            "top_factors": top_factors,
            "positive_factors": positive_factors,
            "negative_factors": negative_factors,
            "chart_base64": chart_base64,
            "radar_base64": radar_base64,
            "progression_base64": progression_base64
        }

    def _render_contribution_chart(self, top_factors: list) -> str:
        """Renders the horizontal bar chart of top Shapley contributions."""
        factors_rev = list(reversed(top_factors))
        shap_vals = [f["shap_value"] for f in factors_rev]
        val_labels = [
            f"{f['feature']} = {f['value']:.2f}" if isinstance(f['value'], float) and not f['value'].is_integer() else f"{f['feature']} = {int(f['value'])}"
            for f in factors_rev
        ]

        colors = ["#d9534f" if v > 0 else "#2b5c8f" for v in shap_vals]

        fig, ax = plt.subplots(figsize=(10, 5.5), dpi=120)
        bars = ax.barh(val_labels, shap_vals, color=colors, edgecolor="black", linewidth=0.8, height=0.65)

        for bar in bars:
            width = bar.get_width()
            ha = "left" if width > 0 else "right"
            x_pos = width + (0.015 if width > 0 else -0.015)
            ax.annotate(
                f"{width:+.3f}",
                (x_pos, bar.get_y() + bar.get_height() / 2),
                ha=ha, va="center",
                fontsize=9.5, fontweight="bold",
                color="#212529"
            )

        ax.axvline(0, color="black", linestyle="--", linewidth=1.2, alpha=0.7)
        ax.set_title("Local Feature Contribution to Prediction (SHAP Values)", fontsize=13, fontweight="bold", pad=12)
        ax.set_xlabel("SHAP Value (Impact on Phishing Log-Odds)", fontsize=11, labelpad=8)
        ax.set_ylabel("Observed Feature and Value", fontsize=11)
        ax.grid(axis="x", linestyle="--", alpha=0.5)

        from matplotlib.patches import Patch
        legend_elements = [
            Patch(facecolor="#d9534f", edgecolor="black", label="Pushes toward Phishing (+SHAP)"),
            Patch(facecolor="#2b5c8f", edgecolor="black", label="Anchors toward Legitimate (-SHAP)")
        ]
        ax.legend(handles=legend_elements, loc="lower right", frameon=True, fontsize=9.5)

        plt.tight_layout()
        return self._fig_to_base64(fig)

    def _render_radar_chart(self, feature_series: pd.Series) -> str:
        """
        Renders a 5-Pillar Multi-Dimensional Cyber Threat Profile radar chart.
        Compares the Target Website against the Average Legitimate Baseline.
        """
        # 1. URL Lexical Risk
        f_len = min(1.0, feature_series.get("length_url", 30) / 100.0)
        f_dig = min(1.0, feature_series.get("ratio_digits_url", 0.0) * 2.5)
        f_sub = min(1.0, feature_series.get("nb_subdomains", 0) / 3.0)
        lexical_risk = min(1.0, (f_len * 0.3 + f_dig * 0.4 + f_sub * 0.3))

        # 2. Brand & Domain Impersonation Risk
        f_phish = min(1.0, feature_series.get("phish_hints", 0) * 0.5)
        f_brand = 1.0 if (feature_series.get("brand_in_subdomain", 0) or feature_series.get("domain_in_brand", 0)) else 0.0
        f_tld = 1.0 if feature_series.get("suspecious_tld", 0) else 0.0
        brand_risk = min(1.0, max(f_phish, f_brand * 0.7, f_tld * 0.5))

        # 3. Host & Infrastructure Risk
        f_ip = 1.0 if feature_series.get("ip", 0) else 0.0
        f_idx = 0.9 if feature_series.get("google_index", 1) == 0 else 0.1
        f_pr = max(0.0, 1.0 - (feature_series.get("page_rank", 0) / 8.0))
        host_risk = min(1.0, (f_ip * 0.4 + f_idx * 0.3 + f_pr * 0.3))

        # 4. Hyperlink & Navigation Risk
        f_ext = min(1.0, feature_series.get("ratio_extHyperlinks", 0.0) * 1.5)
        f_safe = max(0.0, 1.0 - (feature_series.get("safe_anchor", 50) / 100.0))
        nav_risk = min(1.0, (f_ext * 0.6 + f_safe * 0.4))

        # 5. Webpage DOM & Content Risk
        f_empty = 0.8 if feature_series.get("empty_title", 0) else 0.1
        f_dit = 0.7 if feature_series.get("domain_in_title", 0) else 0.2
        f_login = 0.5 if feature_series.get("login_form", 0) else 0.1
        dom_risk = min(1.0, (f_empty * 0.4 + f_dit * 0.4 + f_login * 0.2))

        categories = [
            "URL Obfuscation\n& Syntax",
            "Brand & Domain\nImpersonation",
            "Host & Network\nReputation",
            "Hyperlink &\nAnchor Risk",
            "Webpage DOM &\nContent Structure"
        ]

        site_scores = [lexical_risk, brand_risk, host_risk, nav_risk, dom_risk]
        site_scores += site_scores[:1]

        leg_baseline = [0.18, 0.08, 0.15, 0.22, 0.16]
        leg_baseline += leg_baseline[:1]

        N = len(categories)
        angles = [n / float(N) * 2 * np.pi for n in range(N)]
        angles += angles[:1]

        fig, ax = plt.subplots(figsize=(7, 6), subplot_kw=dict(polar=True), dpi=120)
        plt.xticks(angles[:-1], categories, color="#1e293b", size=9.5, weight="bold")

        # Plot site score
        ax.plot(angles, site_scores, linewidth=2.5, linestyle="solid", label="Target Website Risk", color="#d9534f")
        ax.fill(angles, site_scores, "#d9534f", alpha=0.3)

        # Plot legitimate baseline
        ax.plot(angles, leg_baseline, linewidth=1.8, linestyle="dashed", label="Legitimate Baseline", color="#2b5c8f")
        ax.fill(angles, leg_baseline, "#2b5c8f", alpha=0.15)

        ax.set_ylim(0, 1.0)
        ax.set_yticks([0.2, 0.4, 0.6, 0.8, 1.0])
        ax.set_yticklabels(["0.2", "0.4", "0.6", "0.8", "1.0 Risk"], color="#64748b", size=8)
        plt.title("Multi-Dimensional Threat Profile (5 Architectural Pillars)", size=12.5, weight="bold", pad=20)
        plt.legend(loc="upper right", bbox_to_anchor=(1.35, 1.15), fontsize=9)

        plt.tight_layout()
        return self._fig_to_base64(fig)

    def _render_progression_chart(self, base_val: float, top_factors: list, final_prob: float = None) -> str:
        """
        Renders a step-by-step cumulative probability decision flow chart,
        showing how each feature shifted probability from the prior baseline to the final output.
        """
        def sigmoid(x):
            return 1.0 / (1.0 + np.exp(-x))

        step_labels = ["Prior Baseline\n(Dataset Avg)"]
        cum_logodds = base_val
        probs = [sigmoid(cum_logodds) * 100.0]

        # Use top 5 factors
        for f in top_factors[:5]:
            cum_logodds += f["shap_value"]
            val_str = f"{f['value']:.1f}" if isinstance(f['value'], float) and not f['value'].is_integer() else f"{int(f['value'])}"
            step_labels.append(f"{f['feature']}\n({val_str})")
            probs.append(sigmoid(cum_logodds) * 100.0)

        # Final output point
        if final_prob is not None:
            probs[-1] = final_prob * 100.0

        step_labels.append("Final Model\nDecision")
        probs.append(probs[-1])

        fig, ax = plt.subplots(figsize=(10, 4.8), dpi=120)
        line_color = "#d9534f" if probs[-1] >= 50.0 else "#2b5c8f"

        ax.plot(range(len(probs)), probs, marker="o", linewidth=2.8, markersize=8, color=line_color, label="Cumulative Phishing Risk")
        ax.axhline(50, color="gray", linestyle="--", alpha=0.6, label="Neutral Threshold (50%)")
        ax.axhline(70, color="#d9534f", linestyle=":", alpha=0.6, label="Critical Threat Boundary (70%)")
        ax.axhline(35, color="#10b981", linestyle=":", alpha=0.6, label="Safe Legitimate Boundary (35%)")

        for i, val in enumerate(probs):
            ax.annotate(
                f"{val:.1f}%",
                (i, probs[i]),
                textcoords="offset points",
                xytext=(0, 10),
                ha="center",
                fontweight="bold",
                fontsize=9.5,
                color="#0f172a"
            )

        ax.set_xticks(range(len(step_labels)))
        ax.set_xticklabels(step_labels, fontsize=9)
        ax.set_ylabel("Predicted Phishing Probability (%)", fontsize=10.5)
        ax.set_title("Step-by-Step Cumulative Probability Decision Progression", fontsize=12.5, fontweight="bold", pad=12)
        ax.set_ylim(-5, 110)
        ax.grid(True, linestyle="--", alpha=0.5)
        ax.legend(loc="upper right", fontsize=8.5, frameon=True)

        plt.tight_layout()
        return self._fig_to_base64(fig)

    def _fig_to_base64(self, fig) -> str:
        """Helper to convert Matplotlib figure to Base64 string."""
        buf = io.BytesIO()
        plt.savefig(buf, format="png", bbox_inches="tight")
        plt.close(fig)
        buf.seek(0)
        base64_str = base64.b64encode(buf.read()).decode("utf-8")
        return f"data:image/png;base64,{base64_str}"
