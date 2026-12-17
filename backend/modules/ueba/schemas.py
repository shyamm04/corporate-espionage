"""
Pydantic schemas for the UEBA module.

The Alert schema follows the shared SentinelX contract exactly —
do not add or rename top-level fields.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Shared Alert contract (all four modules)
# ---------------------------------------------------------------------------

AlertSeverity = Literal["low", "medium", "high"]
AlertStatus = Literal["open", "investigating", "closed"]
UEBAEventType = Literal[
    "unusual_file_access",
    "abnormal_login_time",
    "bulk_download",
    "multi_module_correlation",
    "insider_threat_risk",
]


class Alert(BaseModel):
    """
    Shared alert shape used by every SentinelX module.
    module is always 'ueba' for alerts emitted by this module.
    """

    employee_id: str = Field(..., examples=["EMP104"])
    module: str = Field(default="ueba")
    event_type: str = Field(..., examples=["bulk_download"])
    severity: AlertSeverity
    risk_score: int = Field(...)  # clamped to [0, 100] by clamp_risk_score validator
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    status: AlertStatus = Field(default="open")
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("risk_score", mode="before")
    @classmethod
    def clamp_risk_score(cls, v: int) -> int:
        """Clamp risk_score to [0, 100] before the ge/le constraints are applied."""
        try:
            return max(0, min(100, int(v)))
        except (TypeError, ValueError):
            return 0

    model_config = {"json_encoders": {datetime: lambda dt: dt.isoformat()}}


class AlertRead(Alert):
    """Alert as returned from the database (includes DB id)."""

    id: int

    model_config = {"from_attributes": True}


class AlertStatusUpdate(BaseModel):
    status: AlertStatus


# ---------------------------------------------------------------------------
# UEBA-specific schemas
# ---------------------------------------------------------------------------


class RiskComponent(BaseModel):
    """One contribution to an employee's overall risk score."""

    name: str
    max_points: int
    points: float
    detected: bool
    evidence: str


class EmployeeRisk(BaseModel):
    """Full risk assessment for one employee."""

    employee_id: str
    score: int = Field(..., ge=0, le=100)
    level: Literal["low", "medium", "high"]
    components: list[RiskComponent]
    recommendation: str
    computed_at: datetime = Field(default_factory=datetime.utcnow)
    low_confidence: bool = False      # True when history is insufficient


class EmployeeRiskRead(EmployeeRisk):
    """Risk as returned from the database (includes DB id)."""

    id: int

    model_config = {"from_attributes": True}


class ActivityRecord(BaseModel):
    """One day of activity for one employee."""

    employee_id: str
    date: str                         # YYYY-MM-DD
    login_hour: Optional[float] = None
    files_accessed: int = 0
    confidential_files_accessed: int = 0
    downloads: int = 0
    failed_logins: int = 0
    device_count: int = 1
    off_hours_flag: bool = False


class BaselineRecord(BaseModel):
    """Stored per-employee, per-metric baseline statistics."""

    employee_id: str
    metric: str
    mean: float
    std: float
    median: float
    mad: float
    updated_at: datetime = Field(default_factory=datetime.utcnow)


class EmployeeDetail(BaseModel):
    """Full employee detail for the dashboard drawer."""

    employee_id: str
    risk: Optional[EmployeeRisk] = None
    activity_history: list[dict[str, Any]] = Field(default_factory=list)
    today_activity: Optional[dict[str, Any]] = None
    baselines: dict[str, dict[str, float]] = Field(default_factory=dict)
    correlated_alerts: list[AlertRead] = Field(default_factory=list)
    low_confidence: bool = False
    # DLP integration fields (populated by dlp_adapter)
    dlp_alerts: list[dict[str, Any]] = Field(default_factory=list)
    dlp_status: str = "no_alerts"   # "db", "http", "no_alerts", "unavailable"


class DashboardSummary(BaseModel):
    """High-level KPI summary for the dashboard."""

    employees_monitored: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    unusual_activity_count: int
    pending_investigations: int
    risk_distribution: dict[str, int]
    last_updated: datetime = Field(default_factory=datetime.utcnow)


class EmployeeListItem(BaseModel):
    """Compact employee row for the risk table."""

    employee_id: str
    score: int
    level: str
    status: str
    last_activity: Optional[str] = None
    recommendation: str


class SimulateResponse(BaseModel):
    """Response after injecting a demo anomaly scenario."""

    employee_id: str
    message: str
    risk: Optional[EmployeeRisk] = None
    alert_id: Optional[int] = None


class RunPipelineResponse(BaseModel):
    """Response after running the full pipeline."""

    employees_processed: int
    alerts_emitted: int
    high_risk: int
    medium_risk: int
    low_risk: int
    duration_seconds: float
