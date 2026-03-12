"""Detection Engine - Core ML inference logic"""
import os
import pickle
from pathlib import Path
from typing import Dict, List, Tuple
import random

# Optional numeric/ML dependencies — wrap imports so the API can start even when
# system policies block native C-extensions (NumPy) or sklearn binaries.
try:
    import numpy as np
    import pandas as pd
    from sklearn.ensemble import RandomForestClassifier
    SKLEARN_AVAILABLE = True
except Exception as _err:
    np = None
    pd = None
    RandomForestClassifier = None
    SKLEARN_AVAILABLE = False
    print(f"Warning: Sklearn/NumPy import failed: {_err}")

from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class DetectionEngine:
    """ML-based detection engine for malware identification"""
    
    def __init__(self, model_path: str = None, scaler_path: str = None):
        """Initialize detection engine with trained models"""
        self.model_path = model_path or str(Path(__file__).parent / "models" / "malware_detector.pkl")
        self.scaler_path = scaler_path or str(Path(__file__).parent / "models" / "scaler.pkl")
        self.model = None
        self.scaler = None
        self.is_ready = False
        
        self._load_models()
    
    def _load_models(self):
        """Load pre-trained model and scaler"""
        try:
            if os.path.exists(self.model_path):
                with open(self.model_path, 'rb') as f:
                    self.model = pickle.load(f)
                logger.info(f"[OK] Model loaded from {self.model_path}")
            else:
                logger.warning(f"Model not found at {self.model_path}")
                self._create_dummy_model()
            
            if os.path.exists(self.scaler_path):
                with open(self.scaler_path, 'rb') as f:
                    self.scaler = pickle.load(f)
                logger.info(f"[OK] Scaler loaded from {self.scaler_path}")
            else:
                logger.warning(f"Scaler not found at {self.scaler_path}")
                self._create_dummy_scaler()
            
            self.is_ready = True
        except Exception as e:
            logger.error(f"Error loading models: {e}")
            self._create_dummy_model()
            self._create_dummy_scaler()
            self.is_ready = True
    
    def _create_dummy_model(self):
        """Create a dummy model for demonstration or a lightweight fallback when sklearn is unavailable."""
        logger.info("[INFO] Creating dummy model for demonstration")
        if SKLEARN_AVAILABLE and RandomForestClassifier is not None and np is not None:
            try:
                self.model = RandomForestClassifier(n_estimators=10, random_state=42)
                # Fit with dummy data
                X_dummy = np.random.rand(100, 45)
                y_dummy = np.random.randint(0, 2, 100)
                self.model.fit(X_dummy, y_dummy)
                return
            except Exception as _e:
                logger.warning(f"Failed to create sklearn model, falling back: {_e}")

        # Enhanced intelligent model using sophisticated detection logic
        class _IntelligentModel:
            def predict(self, X):
                predictions = []
                for features in X:
                    threat_score = self._calculate_threat_score(features)
                    predictions.append(1 if threat_score > 0.3 else 0)
                return predictions

            def predict_proba(self, X):
                probabilities = []
                for features in X:
                    threat_score = self._calculate_threat_score(features)
                    benign_prob = 1 - threat_score
                    probabilities.append([benign_prob, threat_score])
                return probabilities

            def _calculate_threat_score(self, features):
                """Score features that are already normalized to 0-1 range.

                Feature map (matches MonitorWorker.build_features):
                  0  - response_time normalized
                  1  - slowloris indicator (rt > 5s)
                  2  - timing anomaly
                  3  - HTTP 5xx
                  4  - HTTP 403
                  5  - HTTP 429
                  6  - any 4xx/5xx
                  7  - content size normalized
                  8  - empty response
                  9  - huge response
                  10 - suspiciously small 2xx
                  11 - missing x-frame-options
                  12 - missing x-content-type-options
                  13 - missing CSP
                  14 - missing HSTS
                  15 - old/bad server header
                  16 - bad server name
                  17 - redirect in Location header
                  18 - SQL keywords in body
                  19 - XSS patterns in body
                  20 - command injection patterns
                  21 - malware keywords in body
                  22 - error/stack-trace disclosure
                  23 - suspicious file extension links
                  24 - obfuscated/encoded content
                  25 - redirect status code (301/302/307)
                """
                features = list(features)
                # Pad if shorter than expected
                while len(features) < 26:
                    features.append(0.0)

                # --- HIGH-SEVERITY indicators (weighted 0.15–0.25 each) ---
                score = 0.0

                # Malware/XSS/cmd keywords found in response body
                score += features[21] * 0.25   # malware keywords
                score += features[19] * 0.20   # XSS patterns
                score += features[20] * 0.20   # command injection
                score += features[18] * 0.18   # SQL keywords
                score += features[22] * 0.15   # error disclosure
                score += features[23] * 0.15   # suspicious file links (.exe, .dll, etc.)

                # --- MEDIUM-SEVERITY indicators ---
                score += features[8]  * 0.12   # empty response
                score += features[3]  * 0.12   # HTTP 5xx
                score += features[1]  * 0.10   # slowloris (rt > 5s)
                score += features[9]  * 0.10   # huge response
                score += features[24] * 0.10   # obfuscated/encoded content
                score += features[10] * 0.08   # suspiciously small 2xx

                # --- LOW-SEVERITY / missing security headers ---
                score += features[13] * 0.05   # missing CSP
                score += features[14] * 0.05   # missing HSTS
                score += features[11] * 0.03   # missing x-frame-options
                score += features[12] * 0.03   # missing x-content-type-options

                return min(score, 1.0)
        self.model = _IntelligentModel()
    
    def _create_dummy_scaler(self):
        """Create a dummy scaler for demonstration or a no-op scaler when sklearn is unavailable."""
        logger.info("[INFO] Creating dummy scaler for demonstration")
        if SKLEARN_AVAILABLE and np is not None:
            try:
                from sklearn.preprocessing import StandardScaler
                self.scaler = StandardScaler()
                X_dummy = np.random.rand(100, 45)
                self.scaler.fit(X_dummy)
                return
            except Exception as _e:
                logger.warning(f"Failed to create sklearn scaler, falling back: {_e}")

        # Fallback: no-op scaler
        class _NoOpScaler:
            def fit(self, X):
                return self
            def transform(self, X):
                return X
        self.scaler = _NoOpScaler()
    
    def predict(self, features: List[float]) -> Dict:
        """Make prediction on network features"""
        try:
            if not self.is_ready:
                return {"error": "Model not ready", "prediction": None, "confidence": 0}
            
            # Convert features into the format expected by the model
            if np is not None:
                X = np.array(features).reshape(1, -1)
            else:
                X = [features]

            # Scale features if scaler available
            if self.scaler:
                try:
                    X_scaled = self.scaler.transform(X)
                except Exception:
                    X_scaled = X
            else:
                X_scaled = X

            # Make prediction
            preds = self.model.predict(X_scaled)
            prediction = preds[0] if isinstance(preds, (list, tuple)) or (hasattr(preds, '__len__')) else int(preds)

            # Get probability
            try:
                probabilities = self.model.predict_proba(X_scaled)[0]
            except Exception:
                probabilities = [0.5, 0.5]
            confidence = float(max(probabilities))
            
            result = {
                "prediction": int(prediction),
                "confidence": confidence,
                "label": "Malicious" if prediction == 1 else "Benign",
                "malware_probability": float(probabilities[1]) if len(probabilities) > 1 else 0
            }
            
            logger.info(f"[PREDICTION] Made: {result}")
            return result
            
        except Exception as e:
            logger.error(f"Prediction error: {e}")
            return {"error": str(e), "prediction": None, "confidence": 0}
    
    def batch_predict(self, features_list: List[List[float]]) -> List[Dict]:
        """Make predictions on multiple samples"""
        results = []
        for features in features_list:
            results.append(self.predict(features))
        return results
    
    def get_feature_importance(self) -> Dict[str, float]:
        """Get feature importance from the model"""
        if self.model and hasattr(self.model, 'feature_importances_'):
            importances = self.model.feature_importances_
            features = {f"feature_{i}": float(imp) for i, imp in enumerate(importances)}
            return dict(sorted(features.items(), key=lambda x: x[1], reverse=True)[:10])
        return {}
