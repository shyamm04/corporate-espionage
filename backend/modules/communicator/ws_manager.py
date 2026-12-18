"""In-process WebSocket connection manager."""
from __future__ import annotations
import json, logging
from fastapi import WebSocket
from typing import Dict, List

logger = logging.getLogger(__name__)


class ConnectionManager:
    def __init__(self):
        self.active: Dict[str, List[WebSocket]] = {}   # employee_id → [sockets]

    async def connect(self, employee_id: str, ws: WebSocket):
        await ws.accept()
        self.active.setdefault(employee_id, []).append(ws)
        logger.info("WS connected: %s (total %d)", employee_id, sum(len(v) for v in self.active.values()))

    def disconnect(self, employee_id: str, ws: WebSocket):
        if employee_id in self.active:
            self.active[employee_id].discard(ws) if hasattr(self.active[employee_id], "discard") else \
                ([self.active[employee_id].remove(ws)] if ws in self.active[employee_id] else None)
            if not self.active[employee_id]:
                del self.active[employee_id]

    async def send_to(self, employee_id: str, payload: dict):
        for ws in list(self.active.get(employee_id, [])):
            try:
                await ws.send_text(json.dumps(payload))
            except Exception as exc:
                logger.warning("WS send failed for %s: %s", employee_id, exc)

    async def broadcast_to_members(self, member_ids: list[str], payload: dict):
        for eid in member_ids:
            await self.send_to(eid, payload)


manager = ConnectionManager()
