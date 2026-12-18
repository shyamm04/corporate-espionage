from sqlalchemy import Column, String, Integer, Float, DateTime, JSON, Enum, Boolean
from sqlalchemy.sql import func
from database import Base
import enum

class SeverityEnum(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

class StatusEnum(str, enum.Enum):
    open = "open"
    under_investigation = "under_investigation"
    resolved = "resolved"

class Employee(Base):
    __tablename__ = "employees"
    employee_id   = Column(String, primary_key=True)
    name          = Column(String)
    department    = Column(String)
    role          = Column(String)
    dlp_permission = Column(String, default="public")
    password_hash  = Column(String, nullable=True)
    manager_id     = Column(String, nullable=True)
    current_risk_score = Column(Float, default=0.0)  # rolling risk score 0-100
    risk_frozen    = Column(Boolean, default=False)   # True = manager approved, block downloads

class EmployeeDomain(Base):
    """Which data domains each employee is authorized to access."""
    __tablename__ = "employee_domains"
    id          = Column(Integer, primary_key=True, autoincrement=True)
    employee_id = Column(String)
    domain      = Column(String)   # purchases / sales / hr / management / it / finance
    assigned_by = Column(String)   # who granted this (admin employee_id)
    assigned_at = Column(DateTime, server_default=func.now())

class DataDomain(Base):
    """Maps file keywords to a domain category."""
    __tablename__ = "data_domains"
    id      = Column(Integer, primary_key=True, autoincrement=True)
    keyword = Column(String, unique=True)
    domain  = Column(String)   # purchases / sales / hr / management / it / finance

class LoginEvent(Base):
    """Login/logout history. Member 3 writes login events; logout_time/session_duration
    are populated when the session ends (or estimated from seed data).
    TEAM NOTE: logout_time and session_duration_minutes added by Member 1 for ML features.
    Member 3 should populate these when a logout/session-end event is detected."""
    __tablename__ = "login_events"
    id                       = Column(Integer, primary_key=True, autoincrement=True)
    employee_id              = Column(String)
    ip_address               = Column(String)
    city                     = Column(String)
    country                  = Column(String, default="India")
    latitude                 = Column(Float)
    longitude                = Column(Float)
    success                  = Column(Boolean, default=True)
    timestamp                = Column(DateTime, server_default=func.now())
    logout_time              = Column(DateTime, nullable=True)   # None = session still active
    session_duration_minutes = Column(Float, nullable=True)      # None until logout recorded

class EmployeeBehaviourBaseline(Base):
    """ML-learned normal behaviour per employee."""
    __tablename__ = "employee_behaviour_baseline"
    id                    = Column(Integer, primary_key=True, autoincrement=True)
    employee_id           = Column(String, unique=True)
    avg_daily_downloads   = Column(Float, default=0)
    avg_daily_accesses    = Column(Float, default=0)
    usual_login_hour_start = Column(Integer, default=9)
    usual_login_hour_end  = Column(Integer, default=18)
    usual_cities          = Column(JSON, default=[])   # ["Bengaluru", "Mysuru"]
    primary_domains       = Column(JSON, default=[])   # ["purchases", "internal"]
    last_updated          = Column(DateTime, server_default=func.now())

class FileEvent(Base):
    __tablename__ = "file_events"
    id                 = Column(Integer, primary_key=True, autoincrement=True)
    employee_id        = Column(String)
    file_name          = Column(String)
    file_classification = Column(String)
    file_domain        = Column(String)   # which domain this file belongs to
    action             = Column(String)   # access / download / transfer
    destination        = Column(String)
    file_count         = Column(Integer, default=1)
    ip_address         = Column(String)
    city               = Column(String)
    timestamp          = Column(DateTime, server_default=func.now())

class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    id          = Column(Integer, primary_key=True, autoincrement=True)
    employee_id = Column(String)
    module      = Column(String)
    event_type  = Column(String)
    severity    = Column(Enum(SeverityEnum))
    risk_score  = Column(Float)
    timestamp   = Column(DateTime, server_default=func.now())
    status      = Column(Enum(StatusEnum), default=StatusEnum.open)
    details     = Column(JSON, default={})

class RiskScore(Base):
    __tablename__ = "risk_scores"
    id                   = Column(Integer, primary_key=True, autoincrement=True)
    employee_id          = Column(String)
    score                = Column(Float)
    contributing_modules = Column(JSON)
    timestamp            = Column(DateTime, server_default=func.now())

class RiskAuditLog(Base):
    """Tracks every risk score change — rollback uses this history."""
    __tablename__ = "risk_audit_log"
    id            = Column(Integer, primary_key=True, autoincrement=True)
    employee_id   = Column(String)
    old_score     = Column(Float)
    new_score     = Column(Float)
    reason        = Column(String)   # 'alert_triggered' / 'manager_rollback' / 'ceo_reset'
    changed_by    = Column(String)   # employee_id of who made the change
    alert_id      = Column(Integer, nullable=True)
    timestamp     = Column(DateTime, server_default=func.now())

class RiskApproval(Base):
    """CEO grants a manager permission to adjust risk scores for their team."""
    __tablename__ = "risk_approvals"
    id          = Column(Integer, primary_key=True, autoincrement=True)
    manager_id  = Column(String)   # who is approved to adjust
    granted_by  = Column(String)   # CEO employee_id
    active      = Column(Boolean, default=True)
    granted_at  = Column(DateTime, server_default=func.now())
