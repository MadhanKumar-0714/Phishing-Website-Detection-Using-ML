"""
PhishGuard AI - Main Flask Application Entrypoint
Module: app.py

Author: Individual Research Project (7005SCN)
Description: Web application interface connecting URL feature extraction,
XGBoost machine learning inference, risk assessment, and dynamic SHAP Explainable AI.
"""

import os
import sys
import traceback
from flask import Flask, render_template, request, jsonify, redirect, url_for

# Ensure base directory is in sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from feature_extraction.feature_pipeline import FeaturePipeline
from services.prediction_service import PredictionService
from services.risk_assessment import RiskAssessmentService
from explainability.shap_explainer import ShapExplainerService

# Initialize Flask application
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "phishguard-ai-academic-secret-key-2026")
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB max payload

# Initialize application services (Singletons)
pipeline = FeaturePipeline(base_dir=BASE_DIR)
pred_service = PredictionService(base_dir=BASE_DIR)
shap_service = ShapExplainerService(base_dir=BASE_DIR)

# Curated benchmark sample URLs for instant demonstration
EXAMPLE_URLS = [
    {
        "label": "Legitimate (Global Portal)",
        "url": "https://www.wikipedia.org",
        "category": "legitimate",
        "description": "High PageRank, established domain age, standard www prefix."
    },
    {
        "label": "Legitimate (Software Service)",
        "url": "https://github.com",
        "category": "legitimate",
        "description": "Established corporate infrastructure, active SSL, deep internal links."
    },
    {
        "label": "Phishing (Deceptive Account Update)",
        "url": "http://e710z0ear.du.r.appspot.com/c:/users/user/desktop/update.html",
        "category": "phishing",
        "description": "Suspicious subdomains, credential hints, unindexed path."
    },
    {
        "label": "Phishing (Suspicious Banking Verification)",
        "url": "http://support-appleld.com.secureupdate.duilawyeryork.com/ap/89e6a3b4b063b8d/?cmd=_update&dispatch=89e6a3b4b063b8d1b&locale=_",
        "category": "phishing",
        "description": "Long query parameters, brand in subdomain, excessive dot delimiters."
    }
]


@app.route("/", methods=["GET"])
def index():
    """Renders the main PhishGuard AI dashboard."""
    return render_template("index.html", example_urls=EXAMPLE_URLS)


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Primary analysis endpoint:
    Accepts target URL, executes 81-feature extraction, runs XGBoost model,
    calculates risk assessment, and generates SHAP local explanations.
    """
    raw_url = request.form.get("url", "").strip()

    if not raw_url:
        return render_template(
            "error.html",
            error_title="Missing Input",
            error_message="Please enter a valid website URL to analyze.",
            error_type="Validation Error"
        ), 400

    try:
        # 1. Feature Extraction Pipeline (with SSRF check & defensive fetch)
        feature_df, metadata = pipeline.extract_features_from_url(raw_url, fetch_live_page=True)

        # 2. Machine Learning Inference (XGBoost)
        pred_result = pred_service.predict(feature_df)

        # 3. Risk Assessment & Heuristic Evaluation
        feature_dict = feature_df.iloc[0].to_dict()
        risk_result = RiskAssessmentService.assess_risk(pred_result, feature_dict)

        # 4. Explainable AI (SHAP)
        shap_result = shap_service.explain_instance(
            feature_df,
            max_features=10,
            final_prob=pred_result["phishing_probability"]
        )

        # 5. Format features for the expandable inspection table
        feature_table = []
        for col in pipeline.feature_names:
            val = feature_dict[col]
            # Format float or int nicely
            formatted_val = f"{val:.4f}" if isinstance(val, float) and not val.is_integer() else f"{int(val)}"
            feature_table.append({
                "name": col,
                "value": formatted_val
            })

        return render_template(
            "results.html",
            url=metadata.get("validated_url", raw_url),
            metadata=metadata,
            prediction=pred_result,
            risk=risk_result,
            shap=shap_result,
            features=feature_table,
            total_features=len(feature_table)
        )

    except PermissionError as pe:
        # SSRF or private network block
        return render_template(
            "error.html",
            error_title="Security Restriction (SSRF Blocked)",
            error_message=str(pe),
            error_type="Network Security Guard"
        ), 403

    except ValueError as ve:
        # Invalid URL syntax
        return render_template(
            "error.html",
            error_title="Invalid URL Format",
            error_message=str(ve),
            error_type="Input Validation Error"
        ), 400

    except Exception as e:
        # Internal unexpected failure
        traceback.print_exc()
        return render_template(
            "error.html",
            error_title="Analysis Error",
            error_message=f"An unexpected error occurred during analysis: {str(e)}",
            error_type="System Error"
        ), 500


@app.route("/about", methods=["GET"])
def about():
    """Renders the research project overview, methodology, and benchmark comparison."""
    benchmark_data = [
        {"model": "XGBoost (Selected Champion)", "accuracy": "96.11%", "precision": "95.67%", "recall": "96.59%", "f1": "96.13%", "roc_auc": "99.27%", "fn": 39},
        {"model": "Random Forest", "accuracy": "96.02%", "precision": "95.82%", "recall": "96.24%", "f1": "96.03%", "roc_auc": "99.23%", "fn": 43},
        {"model": "Logistic Regression", "accuracy": "93.74%", "precision": "94.09%", "recall": "93.35%", "f1": "93.72%", "roc_auc": "98.03%", "fn": 76},
        {"model": "Decision Tree", "accuracy": "93.53%", "precision": "93.91%", "recall": "93.09%", "f1": "93.50%", "roc_auc": "93.53%", "fn": 79}
    ]
    return render_template("about.html", benchmarks=benchmark_data)


@app.errorhandler(404)
def page_not_found(e):
    return render_template(
        "error.html",
        error_title="Page Not Found (404)",
        error_message="The requested endpoint does not exist.",
        error_type="HTTP 404"
    ), 404


@app.errorhandler(500)
def server_error(e):
    return render_template(
        "error.html",
        error_title="Server Error (500)",
        error_message="An internal server error occurred.",
        error_type="HTTP 500"
    ), 500


if __name__ == "__main__":
    print("=" * 65)
    print("PHISHGUARD AI - LAUNCHING LOCAL FLASK SERVER")
    print("Serving on: http://127.0.0.1:5000")
    print("=" * 65)
    app.run(host="127.0.0.1", port=5000, debug=True)

