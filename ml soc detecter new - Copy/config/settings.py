"""Configuration settings for ML SOC detector"""
import os
from pathlib import Path
from pydantic import BaseModel

BASE_DIR = Path(__file__).parent.parent

class Settings(BaseModel):
    # Application Settings
    APP_NAME: str = "ML-Based SOC Malware Detection"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    
    # Server Settings
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8001
    FRONTEND_URL: str = "http://localhost:3000"
    
    # Model Settings
    MODEL_PATH: Path = BASE_DIR / "backend" / "models" / "malware_detector.pkl"
    SCALER_PATH: Path = BASE_DIR / "backend" / "models" / "scaler.pkl"
    LABEL_ENCODER_PATH: Path = BASE_DIR / "backend" / "models" / "label_encoder.pkl"
    
    # Data Settings
    DATA_DIR: Path = BASE_DIR / "backend" / "data"
    RAW_DATA_DIR: Path = DATA_DIR / "raw"
    PROCESSED_DATA_DIR: Path = DATA_DIR / "processed"
    
    # Dataset paths
    TRAINING_DATA_PATH: Path = PROCESSED_DATA_DIR / "training_data.csv"
    TEST_DATA_PATH: Path = PROCESSED_DATA_DIR / "test_data.csv"
    
    # Model hyperparameters
    TEST_SIZE: float = 0.2
    RANDOM_STATE: int = 42
    MAX_SAMPLES: int = 10000
    
    # Detection thresholds
    MALWARE_THRESHOLD: float = 0.5
    ALERT_THRESHOLD: float = 0.7
    
    # Logging
    LOG_DIR: Path = BASE_DIR / "logs"
    LOG_LEVEL: str = "INFO"
    
    class Config:
        env_file = BASE_DIR / ".env"
        case_sensitive = True

# Create settings instance
settings = Settings()
