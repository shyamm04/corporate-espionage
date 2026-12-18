from sqlalchemy import Column, String, Integer, Float, DateTime, JSON, Enum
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
    employee_id = Column(String, primary_key=True)
    name = Column(String)
    department = Column(String)
    role = Column(String)
    dlp_permission = Column(String, default="public")  # public / internal / confidential / restricted

class FileEvent(Base):
    __tablename__ = "file_events"
    id = Column(Integer, primary_key=True, autoincrement=True)
    employee_id = Column(String)
    file_name = Column(String)
    file_classification = Column(String)
    action = Column(String)           # access / download / transfer
    destination = Column(String)
    file_count = Column(Integer, default=1)
    timestamp = Column(DateTime, server_default=func.now())

class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    id = Column(Integer, primary_key=True, autoincrement=True)
    employee_id = Column(String)
    module = Column(String)           # dlp / email_threat / network_ids / ueba
    event_type = Column(String)
    severity = Column(Enum(SeverityEnum))
    risk_score = Column(Float)
    timestamp = Column(DateTime, server_default=func.now())
    status = Column(Enum(StatusEnum), default=StatusEnum.open)
    details = Column(JSON, default={})

class RiskScore(Base):
    __tablename__ = "risk_scores"
    id = Column(Integer, primary_key=True, autoincrement=True)
    employee_id = Column(String)
    score = Column(Float)
    contributing_modules = Column(JSON)
    timestamp = Column(DateTime, server_default=func.now())
