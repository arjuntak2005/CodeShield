"""
CodeShield - Global Configuration Module
----------------------------------------
Centralizes all default environment settings, ports, timeout parameters, and URLs.
"""

import os

class Config:
    """
    Centralized configuration management for CodeShield backend.
    """
    HOST: str = os.getenv("CODESHIELD_HOST", "127.0.0.1")
    PORT: int = int(os.getenv("CODESHIELD_PORT", "8000"))
    
    # Ollama AI Configuration
    OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    DEFAULT_OLLAMA_MODEL: str = os.getenv("DEFAULT_OLLAMA_MODEL", "llama3")
    OLLAMA_TIMEOUT_SECONDS: float = float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "8.0"))

    # Security Rule Engine Limits
    SHANNON_ENTROPY_THRESHOLD: float = float(os.getenv("SHANNON_ENTROPY_THRESHOLD", "4.5"))
    MAX_FILE_SIZE_BYTES: int = int(os.getenv("MAX_FILE_SIZE_BYTES", str(1024 * 1024))) # 1MB

config = Config()
