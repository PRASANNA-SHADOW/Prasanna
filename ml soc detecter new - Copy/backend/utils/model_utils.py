"""Model utility functions"""
import pickle
from pathlib import Path
try:
    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
    SKLEARN_METRICS_AVAILABLE = True
except Exception as _err:
    accuracy_score = precision_score = recall_score = f1_score = confusion_matrix = None
    SKLEARN_METRICS_AVAILABLE = False
    print(f"Warning: sklearn.metrics import failed: {_err}")
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class ModelUtils:
    """Utility functions for model operations"""
    
    @staticmethod
    def save_model(model, filepath: str):
        """Save trained model to disk"""
        try:
            Path(filepath).parent.mkdir(parents=True, exist_ok=True)
            with open(filepath, 'wb') as f:
                pickle.dump(model, f)
            logger.info(f"Model saved to {filepath}")
        except Exception as e:
            logger.error(f"Error saving model: {e}")
            raise
    
    @staticmethod
    def load_model(filepath: str):
        """Load model from disk"""
        try:
            with open(filepath, 'rb') as f:
                model = pickle.load(f)
            logger.info(f"Model loaded from {filepath}")
            return model
        except Exception as e:
            logger.error(f"Error loading model: {e}")
            raise
    
    @staticmethod
    def evaluate_model(y_true, y_pred) -> dict:
        """Evaluate model performance"""
        if not SKLEARN_METRICS_AVAILABLE:
            logger.warning("sklearn metrics not available – returning empty evaluation")
            return {'accuracy': 0, 'precision': 0, 'recall': 0, 'f1': 0, 'confusion_matrix': []}
        metrics = {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, average='weighted', zero_division=0),
            'recall': recall_score(y_true, y_pred, average='weighted', zero_division=0),
            'f1': f1_score(y_true, y_pred, average='weighted', zero_division=0)
        }
        
        cm = confusion_matrix(y_true, y_pred)
        metrics['confusion_matrix'] = cm.tolist()
        
        logger.info(f"Model evaluation: {metrics}")
        return metrics
    
    @staticmethod
    def print_metrics(metrics: dict):
        """Print model metrics"""
        print("\n" + "="*50)
        print("MODEL EVALUATION METRICS")
        print("="*50)
        for key, value in metrics.items():
            if key != 'confusion_matrix':
                print(f"{key.upper():<15}: {value:.4f}")
        print("="*50 + "\n")
