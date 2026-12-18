"""SentinelX - Member 2: Email Threat Detection (modules.email_threat)."""
from .service import analyze_email
from .detector import analyze_message
from .router import router

__all__ = ["analyze_email", "analyze_message", "router"]
