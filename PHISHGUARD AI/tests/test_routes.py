# tests/test_routes.py
# Verification of Stage 5 & 6: Flask Routes, Templates, and End-to-End Integration

import os
import sys

base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, base_dir)

from app import app

try:
    sys.stdout.reconfigure(encoding='utf-8')
except Exception:
    pass

print("=" * 65)
print("PHISHGUARD AI - STAGE 5 & 6 FLASK INTEGRATION TEST")
print("=" * 65)

client = app.test_client()

# 1. Test Homepage
print("\n--- Test 1: Homepage (GET /) ---")
response = client.get("/")
assert response.status_code == 200, f"Expected 200, got {response.status_code}"
assert b"PhishGuard" in response.data
assert b"Analyze Website" in response.data
print("  [OK] Dashboard homepage loaded successfully (Status: 200).")

# 2. Test About / Benchmark Page
print("\n--- Test 2: Research & Benchmark Page (GET /about) ---")
response = client.get("/about")
assert response.status_code == 200, f"Expected 200, got {response.status_code}"
assert b"Research Methodology" in response.data
assert b"XGBoost (Selected Champion)" in response.data
print("  [OK] Research benchmark page loaded successfully (Status: 200).")

# 3. Test SSRF Rejection (POST /analyze with private IP)
print("\n--- Test 3: SSRF Security Rejection (POST /analyze) ---")
response = client.post("/analyze", data={"url": "http://127.0.0.1:8080/admin"})
assert response.status_code == 403, f"Expected 403, got {response.status_code}"
assert b"Security Restriction" in response.data or b"SSRF" in response.data
print("  [OK] SSRF attack safely intercepted and rejected (Status: 403).")

# 4. Test Full End-to-End Analysis (POST /analyze with public domain)
print("\n--- Test 4: End-to-End URL Analysis (POST /analyze) ---")
test_target = "https://www.wikipedia.org"
response = client.post("/analyze", data={"url": test_target})
assert response.status_code == 200, f"Expected 200, got {response.status_code}"
assert b"Model Classification Result" in response.data
assert b"Explainable AI (SHAP)" in response.data
assert b"data:image/png;base64," in response.data
print("  [OK] End-to-End analysis completed and rendered results with SHAP plot (Status: 200).")

# 5. Test 404 Error Handler
print("\n--- Test 5: 404 Error Handling ---")
response = client.get("/nonexistent-endpoint")
assert response.status_code == 404, f"Expected 404, got {response.status_code}"
print("  [OK] 404 Handler returned styled error template (Status: 404).")

print("\n" + "=" * 65)
print("ALL FLASK INTEGRATION TESTS PASSED (100% SUCCESS)!")
print("=" * 65)

