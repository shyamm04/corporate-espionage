from pydantic import BaseModel
from typing import Optional, Dict, Any
from datetime import datetime
from enum import Enum

class SeverityEnum(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

class StatusEnum(str, Enum):
    open = "open"
    under_investigation = "under_investigation"
    resolved = "resolved"

# Shared alert schema — ALL modules must return this shape
class AlertOut(BaseModel):
    employee_id: str
    module: str
    event_type: str
    severity: SeverityEnum
    risk_score: float
    timestamp: datetime
    status: StatusEnum
    details: Dict[str, Any] = {}

    model_config = {"from_attributes": True}

class FileEventIn(BaseModel):
    employee_id: str
    file_name: str
    file_classification: Optional[str] = None
    action: str
    destination: Optional[str] = None
    file_count: int = 1
    ip_address: Optional[str] = None
    city: Optional[str] = None
