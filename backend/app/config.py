from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    app_env: str = "development"
    database_url: str = "sqlite:///./shield.db"
    postgres_password: str = ""
    redis_url: str = "redis://localhost:6379/0"
    redis_password: str = ""
    allowed_hosts: str = "localhost,127.0.0.1,testserver"
    jwt_secret: str = "CHANGE_ME_BEFORE_DEPLOYMENT"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 30
    max_request_body_bytes: int = 27262976
    cookie_secure: bool = False
    cookie_samesite: str = "lax"
    frontend_origin: str = "http://localhost:3000"
    scan_connect_timeout: int = 5
    scan_total_timeout: int = 12
    scan_max_response_bytes: int = 32768
    authorization_grant_days: int = 30
    payhere_merchant_id: str = ""
    payhere_merchant_secret: str = ""
    payhere_app_id: str = ""
    payhere_app_secret: str = ""
    payhere_sandbox: bool = True
    public_base_url: str = "http://localhost:3000"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    ai_provider: str = "none"
    openai_api_key: str = ""
    openai_model: str = "gpt-4.1-mini"
    ollama_base_url: str = "http://ollama:11434"
    ollama_model: str = "qwen2.5:7b"
    clamd_host: str = "clamav"
    clamd_port: int = 3310
    platform_admin_emails: str = ""
    agent_enrollment_minutes: int = 20
    mfa_encryption_key: str = ""
    billing_enforce_entitlements: bool = True
    free_scan_monthly_limit: int = 3
    model_config = SettingsConfigDict(env_file="../.env", extra="ignore")

    @property
    def admin_email_set(self):
        return {x.strip().lower() for x in self.platform_admin_emails.split(",") if x.strip()}

    @property
    def allowed_host_set(self):
        return {x.strip().lower() for x in self.allowed_hosts.split(",") if x.strip()}

settings = Settings()
