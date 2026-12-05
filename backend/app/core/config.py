"""Central configuration loaded from environment variables / .env file."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "RansomShield"
    environment: str = "development"
    database_url: str = "sqlite:///./ransomshield.db"
    secret_key: str = "dev-only-change-me"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    cors_origins: str = "http://localhost:5173"
    authorized_root: str = "../monitored_test_dir"

    # Login protection
    max_failed_logins: int = 5
    lockout_minutes: int = 15

    # First administrator, created automatically on first start (skipped if password empty)
    admin_username: str = "admin"
    admin_email: str = "admin@ransomshield.local"
    admin_password: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
