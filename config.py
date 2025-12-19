import os
from cryptography.fernet import Fernet

class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    BIO_ENC_KEY = os.environ.get("BIO_ENC_KEY")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

class DevelopmentConfig(Config):
    DEBUG = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///site.db"
    SECRET_KEY = "dev-secret-key"
    BIO_ENC_KEY = Fernet.generate_key().decode()
    SESSION_COOKIE_SECURE = False

class ProductionConfig(Config):
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL")
    SESSION_COOKIE_SECURE = True
