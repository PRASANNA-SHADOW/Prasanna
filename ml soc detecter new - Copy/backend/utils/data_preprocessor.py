"""Data preprocessing utilities"""
try:
    import pandas as pd
    import numpy as np
    from sklearn.preprocessing import StandardScaler, LabelEncoder
    SKLEARN_AVAILABLE = True
except Exception as _err:
    pd = None
    np = None
    StandardScaler = None
    LabelEncoder = None
    SKLEARN_AVAILABLE = False
    print(f"Warning: Sklearn/Pandas import failed in data_preprocessor: {_err}")

from typing import Tuple, List
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class DataPreprocessor:
    """Handle data loading and preprocessing"""
    
    def __init__(self):
        # Only create a real StandardScaler when sklearn is available.
        # Otherwise use a no-op scaler so import/initialization doesn't fail
        if SKLEARN_AVAILABLE and StandardScaler is not None:
            try:
                self.scaler = StandardScaler()
            except Exception:
                class _NoOpScaler:
                    def fit(self, X):
                        return self
                    def transform(self, X):
                        return X
                self.scaler = _NoOpScaler()
        else:
            class _NoOpScaler:
                def fit(self, X):
                    return self
                def transform(self, X):
                    return X
            self.scaler = _NoOpScaler()
        self.label_encoders = {}
    
    def load_csv(self, filepath: str) -> pd.DataFrame:
        """Load CSV file"""
        try:
            df = pd.read_csv(filepath)
            logger.info(f"Loaded data from {filepath}: {df.shape}")
            return df
        except Exception as e:
            logger.error(f"Error loading CSV: {e}")
            raise
    
    def remove_duplicates(self, df: pd.DataFrame) -> pd.DataFrame:
        """Remove duplicate rows"""
        initial_shape = df.shape[0]
        df = df.drop_duplicates()
        logger.info(f"Removed {initial_shape - df.shape[0]} duplicates")
        return df
    
    def handle_missing_values(self, df: pd.DataFrame, strategy: str = 'mean') -> pd.DataFrame:
        """Handle missing values"""
        if df.isnull().sum().sum() == 0:
            logger.info("No missing values found")
            return df
        
        if strategy == 'mean':
            df = df.fillna(df.mean(numeric_only=True))
        elif strategy == 'median':
            df = df.fillna(df.median(numeric_only=True))
        elif strategy == 'drop':
            df = df.dropna()
        
        logger.info(f"Handled missing values using {strategy} strategy")
        return df
    
    def encode_categorical(self, df: pd.DataFrame, columns: List[str] = None) -> pd.DataFrame:
        """Encode categorical features"""
        if columns is None:
            columns = df.select_dtypes(include=['object']).columns
        
        for col in columns:
            if col in df.columns:
                le = LabelEncoder()
                df[col] = le.fit_transform(df[col].astype(str))
                self.label_encoders[col] = le
                logger.info(f"Encoded categorical feature: {col}")
        
        return df
    
    def scale_features(self, df: pd.DataFrame, fit: bool = True) -> pd.DataFrame:
        """Scale numerical features"""
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        
        if fit:
            df[numeric_cols] = self.scaler.fit_transform(df[numeric_cols])
            logger.info(f"Fitted and scaled {len(numeric_cols)} features")
        else:
            df[numeric_cols] = self.scaler.transform(df[numeric_cols])
            logger.info(f"Scaled {len(numeric_cols)} features")
        
        return df
    
    def preprocess(self, df: pd.DataFrame, target_col: str = None) -> Tuple[pd.DataFrame, pd.Series]:
        """Complete preprocessing pipeline"""
        df = self.remove_duplicates(df)
        df = self.handle_missing_values(df)
        df = self.encode_categorical(df)
        
        if target_col and target_col in df.columns:
            y = df[target_col]
            X = df.drop(columns=[target_col])
            X = self.scale_features(X, fit=True)
            logger.info(f"Preprocessing complete: X shape {X.shape}, y shape {y.shape}")
            return X, y
        else:
            X = self.scale_features(df, fit=True)
            logger.info(f"Preprocessing complete: X shape {X.shape}")
            return X, None
