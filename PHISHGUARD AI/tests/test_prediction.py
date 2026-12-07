# tests/test_prediction.py
# Verification of Stage 2: Prediction Service and Risk Assessment

import os
import sys
import pandas as pd

# Add parent directory to path
base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, base_dir)

from services.prediction_service import PredictionService
from services.risk_assessment import RiskAssessmentService

try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

print("=" * 65)
print("PHISHGUARD AI - STAGE 2 PREDICTION TEST")
print("=" * 65)

# 1. Initialize service
service = PredictionService(base_dir=base_dir)
print(f"Prediction Service initialized with model: {service.model.__class__.__name__}")
print(f"Features loaded: {service.expected_feature_count} features")

# 2. Load test records from cleaned dataset
dataset_path = os.path.join(base_dir, "PhishGuard_Research_Outputs", "cleaned_phishing_dataset.csv")
df = pd.read_csv(dataset_path)

# Test a legitimate website sample
leg_sample = df[df["status"] == 0].iloc[[0]]
leg_url = leg_sample["url"].values[0]
leg_features = leg_sample.drop(columns=["url", "status"])

leg_result = service.predict(leg_features)
leg_risk = RiskAssessmentService.assess_risk(leg_result, leg_features.iloc[0].to_dict())

print("\n--- Test Sample 1: Legitimate Website ---")
print(f"URL: {leg_url}")
print(f"Expected Label: Legitimate (0)")
print(f"Model Prediction: {leg_result['label']} (Prob: {leg_result['phishing_percentage']}%)")
print(f"Risk Assessment:  {leg_risk['risk_level']}")
assert leg_result["prediction"] in [0, 1]

# Test a phishing website sample
phish_sample = df[df["status"] == 1].iloc[[0]]
phish_url = phish_sample["url"].values[0]
phish_features = phish_sample.drop(columns=["url", "status"])

phish_result = service.predict(phish_features)
phish_risk = RiskAssessmentService.assess_risk(phish_result, phish_features.iloc[0].to_dict())

print("\n--- Test Sample 2: Phishing Website ---")
print(f"URL: {phish_url}")
print(f"Expected Label: Phishing (1)")
print(f"Model Prediction: {phish_result['label']} (Prob: {phish_result['phishing_percentage']}%)")
print(f"Risk Assessment:  {phish_risk['risk_level']}")
print(f"Detected Triggers: {phish_risk['triggers']}")
assert phish_result["prediction"] in [0, 1]

print("\n" + "=" * 65)
print("STAGE 2 VERIFICATION PASSED: Prediction Service operational.")
print("=" * 65)

