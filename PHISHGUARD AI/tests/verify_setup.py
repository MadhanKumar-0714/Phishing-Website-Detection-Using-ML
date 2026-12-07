# tests/verify_setup.py
# Verification script for Stage 1: Environment and Project Structure Setup

import os
import sys
import json
import joblib

try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

print("=" * 65)
print("PHISHGUARD AI - STAGE 1 SETUP VERIFICATION")
print("=" * 65)

base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
print(f"Project Root Directory: {base_dir}")

# 1. Verify Subdirectories
required_dirs = [
    "config",
    "models",
    "data",
    "feature_extraction",
    "explainability",
    "services",
    "templates",
    "static/css",
    "static/js",
    "tests"
]

all_dirs_exist = True
for r_dir in required_dirs:
    full_path = os.path.join(base_dir, r_dir)
    exists = os.path.isdir(full_path)
    status = "[OK] Found" if exists else "[X] Missing"
    print(f"  {status}: {r_dir}/")
    if not exists:
        all_dirs_exist = False

# 2. Verify Core Artifacts
config_path = os.path.join(base_dir, "config", "feature_config.json")
model_path = os.path.join(base_dir, "models", "phishguard_best_model.pkl")

print("\nVerifying Core Artifacts:")
if os.path.isfile(config_path):
    with open(config_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    num_feats = cfg.get("number_of_features", 0)
    print(f"  [OK] Config File: {config_path}")
    print(f"       Selected Model Architecture: {cfg.get('selected_model')}")
    print(f"       Recognized Input Features:   {num_feats} features (Expected: 81)")
    if num_feats != 81:
        print("       [!] WARNING: Expected exactly 81 features!")
else:
    print(f"  [X] Missing Config File: {config_path}")

if os.path.isfile(model_path):
    print(f"  [OK] Model File: {model_path} ({os.path.getsize(model_path) / 1024:.2f} KB)")
    try:
        model = joblib.load(model_path)
        print(f"       Successfully Loaded Model Object: {type(model).__name__}")
        if hasattr(model, "n_features_in_"):
            print(f"       Model Expects n_features_in_:     {model.n_features_in_} features")
    except Exception as e:
        print(f"       [X] Error loading model: {e}")
else:
    print(f"  [X] Missing Model File: {model_path}")

print("=" * 65)
if all_dirs_exist and os.path.isfile(config_path) and os.path.isfile(model_path):
    print("STAGE 1 VERIFICATION PASSED: Ready for Model & Feature Services.")
else:
    print("STAGE 1 VERIFICATION INCOMPLETE: Please check the missing items.")
print("=" * 65)
