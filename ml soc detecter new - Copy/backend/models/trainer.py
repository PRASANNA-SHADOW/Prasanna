"""Model training script"""
try:
    import pandas as pd
    import numpy as np
    from sklearn.model_selection import train_test_split
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    SKLEARN_AVAILABLE = True
except Exception as _err:
    pd = None
    np = None
    train_test_split = None
    RandomForestClassifier = None
    StandardScaler = None
    SKLEARN_AVAILABLE = False
    print(f"Warning: Sklearn/Pandas import failed in trainer: {_err}")

from pathlib import Path
from backend.utils.logger import setup_logger
from backend.utils.model_utils import ModelUtils
from backend.utils.data_preprocessor import DataPreprocessor

logger = setup_logger(__name__)

class ModelTrainer:
    """Train and manage malware detection models"""
    
    def __init__(self, test_size=0.2, random_state=42):
        self.test_size = test_size
        self.random_state = random_state
        self.model = None
        self.scaler = None
        self.preprocessor = DataPreprocessor()
    
    def load_data(self, filepath: str) -> pd.DataFrame:
        """Load training data"""
        df = self.preprocessor.load_csv(filepath)
        return df
    
    def prepare_data(self, df: pd.DataFrame, target_col: str) -> tuple:
        """Prepare data for training"""
        X, y = self.preprocessor.preprocess(df, target_col=target_col)
        
        X_train, X_test, y_train, y_test = train_test_split(
            X, y,
            test_size=self.test_size,
            random_state=self.random_state,
            stratify=y
        )
        
        logger.info(f"Data split: Train {X_train.shape}, Test {X_test.shape}")
        return X_train, X_test, y_train, y_test
    
    def train(self, X_train, y_train, n_estimators=100, max_depth=15):
        """Train Random Forest model"""
        logger.info(f"Training Random Forest with {n_estimators} estimators...")
        
        self.model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            random_state=self.random_state,
            n_jobs=-1
        )
        
        self.model.fit(X_train, y_train)
        logger.info("✓ Model training completed")
        
        return self.model
    
    def evaluate(self, X_test, y_test):
        """Evaluate model on test set"""
        if self.model is None:
            raise ValueError("Model not trained yet")
        
        y_pred = self.model.predict(X_test)
        metrics = ModelUtils.evaluate_model(y_test, y_pred)
        
        return metrics
    
    def save(self, model_path: str, scaler_path: str):
        """Save model and scaler"""
        if self.model is None:
            raise ValueError("Model not trained yet")
        
        ModelUtils.save_model(self.model, model_path)
        ModelUtils.save_model(self.preprocessor.scaler, scaler_path)
        logger.info("✓ Model and scaler saved")
    
    def get_feature_importance(self, top_n=10) -> dict:
        """Get top N important features"""
        if self.model is None:
            raise ValueError("Model not trained yet")
        
        importances = self.model.feature_importances_
        indices = np.argsort(importances)[::-1][:top_n]
        
        features = {f"feature_{i}": float(importances[i]) for i in indices}
        return dict(sorted(features.items(), key=lambda x: x[1], reverse=True))

def train_model(data_path: str, output_dir: str = None):
    """Main training function"""
    if output_dir is None:
        output_dir = str(Path(__file__).parent)
    
    try:
        # Initialize trainer
        trainer = ModelTrainer()
        
        # Load data
        df = trainer.load_data(data_path)
        
        # Prepare data
        X_train, X_test, y_train, y_test = trainer.prepare_data(df, target_col='Label')
        
        # Train model
        trainer.train(X_train, y_train)
        
        # Evaluate
        metrics = trainer.evaluate(X_test, y_test)
        
        # Save model
        model_path = Path(output_dir) / "malware_detector.pkl"
        scaler_path = Path(output_dir) / "scaler.pkl"
        trainer.save(str(model_path), str(scaler_path))
        
        # Print results
        ModelUtils.print_metrics(metrics)
        
        logger.info("✓ Training pipeline completed successfully")
        return trainer, metrics
        
    except Exception as e:
        logger.error(f"Training failed: {e}")
        raise

if __name__ == "__main__":
    # Example usage
    data_path = str(Path(__file__).parent.parent / "data" / "training_data.csv")
    train_model(data_path)
