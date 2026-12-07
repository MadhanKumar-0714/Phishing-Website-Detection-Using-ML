# tests/test_features.py
# Verification of Stage 3: Feature Extraction Pipeline

import os
import sys

base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, base_dir)

from feature_extraction.feature_pipeline import FeaturePipeline
from services.prediction_service import PredictionService

try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

print("=" * 65)
print("PHISHGUARD AI - STAGE 3 FEATURE EXTRACTION TEST")
print("=" * 65)

pipeline = FeaturePipeline(base_dir=base_dir)
pred_service = PredictionService(base_dir=base_dir)

# 1. Test SSRF Protection
print("\n--- Test 1: SSRF Defense Validation ---")
test_ssrf_urls = [
    "http://127.0.0.1:8080/admin",
    "http://localhost/secret",
    "http://192.168.1.1/router",
    "http://10.0.0.1/private"
]

for bad_url in test_ssrf_urls:
    try:
        pipeline.sanitize_and_validate_url(bad_url)
        print(f"  [X] Failed: {bad_url} was not blocked!")
        assert False, f"SSRF vulnerability: {bad_url} was allowed!"
    except PermissionError as e:
        print(f"  [OK] Successfully blocked SSRF target: {bad_url}")

# 2. Test Feature Extraction on Public URL
print("\n--- Test 2: Feature Extraction on Public Domain ---")
test_url = "https://www.wikipedia.org"
feature_df, meta = pipeline.extract_features_from_url(test_url, fetch_live_page=False)

print(f"Target URL: {test_url}")
print(f"Extracted DataFrame Shape: {feature_df.shape} (Expected: 1 row x 81 columns)")
assert feature_df.shape == (1, 81), f"Expected (1, 81), got {feature_df.shape}"

# Verify columns match configuration exactly
assert list(feature_df.columns) == pipeline.feature_names, "Columns order mismatch!"
print("  [OK] All 81 features extracted in exact configuration order.")

# 3. Test End-to-End Inference with Extracted Features
print("\n--- Test 3: End-to-End Prediction from Extracted Features ---")
pred_result = pred_service.predict(feature_df)
print(f"Model Prediction: {pred_result['label']}")
print(f"Phishing Probability: {pred_result['phishing_percentage']}%")
print(f"Legitimate Probability: {pred_result['legitimate_percentage']}%")
assert pred_result["prediction"] in (0, 1)

print("\n" + "=" * 65)
print("STAGE 3 VERIFICATION PASSED: Feature Pipeline fully operational.")
print("=" * 65)

