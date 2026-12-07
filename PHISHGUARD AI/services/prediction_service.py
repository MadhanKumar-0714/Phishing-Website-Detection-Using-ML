"""
PhishGuard AI - Prediction Service
Module: services/prediction_service.py

Loads the serialized XGBoost classification model and the authoritative 81-feature
configuration JSON. Validates feature completeness, column ordering, and numeric data
types prior to running inference.
"""

import os
import json
import joblib
import pandas as pd
import numpy as np


class PredictionService:
    """
    Manages model loading, feature validation, and machine learning inference.
    Strictly enforces 81-feature alignment with the trained Colab model.
    """
    
    _instance = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super(PredictionService, cls).__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, base_dir=None):
        if self._initialized:
            return

        if base_dir is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.base_dir = base_dir

        self.config_path = os.path.join(self.base_dir, "config", "feature_config.json")
        self.model_path = os.path.join(self.base_dir, "models", "phishguard_best_model.pkl")

        self.config = self._load_config()
        self.feature_names = self.config.get("features", [])
        self.expected_feature_count = len(self.feature_names)

        self.model = self._load_model()
        self._initialized = True

    def _load_config(self):
        """Loads and parses the feature configuration JSON."""
        if not os.path.isfile(self.config_path):
            raise FileNotFoundError(f"Configuration file not found at: {self.config_path}")
        with open(self.config_path, "r", encoding="utf-8") as f:
            config = json.load(f)
        return config

    def _load_model(self):
        """
        Loads the trained XGBoost classification model.
        Supports both joblib/pickle format and version-independent native JSON format.
        """
        json_path = os.path.join(self.base_dir, "models", "phishguard_best_model.json")
        pkl_path = self.model_path

        # 1. Try loading from PKL first
        if os.path.isfile(pkl_path):
            try:
                model = joblib.load(pkl_path)
                return model
            except Exception as e:
                # If unpickling fails due to XGBoost version differences, gracefully fall back to JSON
                if os.path.isfile(json_path):
                    import xgboost as xgb
                    model = xgb.XGBClassifier()
                    model.load_model(json_path)
                    return model
                raise e

        # 2. Try loading from native JSON
        if os.path.isfile(json_path):
            import xgboost as xgb
            model = xgb.XGBClassifier()
            model.load_model(json_path)
            return model

        raise FileNotFoundError(f"Trained model not found at: {self.model_path}")

    def validate_features(self, feature_df: pd.DataFrame) -> pd.DataFrame:
        """
        Validates that the input DataFrame has all required features in the exact
        order expected by the model. Ensures all values are numerical.
        """
        if not isinstance(feature_df, pd.DataFrame):
            raise TypeError("Feature input must be a pandas DataFrame.")

        if feature_df.empty:
            raise ValueError("Feature DataFrame is empty.")

        # Check for missing columns
        missing_cols = [col for col in self.feature_names if col not in feature_df.columns]
        if missing_cols:
            raise ValueError(f"Feature matrix is missing {len(missing_cols)} required columns: {missing_cols[:5]}...")

        # Reorder columns to match the training configuration exactly
        ordered_df = feature_df[self.feature_names].copy()

        # Enforce numeric data types and fill any NaN with zero
        ordered_df = ordered_df.apply(pd.to_numeric, errors="coerce").fillna(0.0)

        return ordered_df

    def predict(self, feature_df: pd.DataFrame) -> dict:
        """
        Executes prediction on the validated feature DataFrame.
        Returns a structured dictionary with predictions, probabilities, and metadata.
        """
        validated_df = self.validate_features(feature_df)

        # Run model inference
        pred_class = int(self.model.predict(validated_df)[0])
        probabilities = self.model.predict_proba(validated_df)[0]
        
        prob_legitimate = float(probabilities[0])
        prob_phishing = float(probabilities[1])

        label = "Phishing" if pred_class == 1 else "Legitimate"

        return {
            "prediction": pred_class,
            "label": label,
            "phishing_probability": round(prob_phishing, 4),
            "legitimate_probability": round(prob_legitimate, 4),
            "phishing_percentage": round(prob_phishing * 100, 2),
            "legitimate_percentage": round(prob_legitimate * 100, 2),
            "model_name": self.config.get("selected_model", "XGBoost"),
            "feature_count": self.expected_feature_count,
            "feature_names": self.feature_names,
            "features_df": validated_df
        }

