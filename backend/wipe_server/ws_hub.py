"""PRD F06 & §4.1: Thread-safe WebSocket real-time dashboard broadcast hub (<10s latency target)."""

from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket


class DashboardHub:
    """Manages active dashboard WebSocket connections and broadcasts events safely from sync/async endpoints."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._clients: list[tuple[WebSocket, asyncio.AbstractEventLoop]] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        loop = asyncio.get_running_loop()
        with self._lock:
            self._clients.append((ws, loop))

    def disconnect(self, ws: WebSocket) -> None:
        with self._lock:
            self._clients = [(c, lp) for (c, lp) in self._clients if c is not ws]

    def broadcast_sync(self, event_type: str, payload: dict[str, Any]) -> None:
        """Broadcast an event from any synchronous FastAPI route thread."""
        message = json.dumps(
            {
                "type": event_type,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "payload": payload,
            },
            ensure_ascii=False,
        )
        with self._lock:
            snapshot = list(self._clients)

        for ws, loop in snapshot:
            try:
                if not loop.is_closed():
                    asyncio.run_coroutine_threadsafe(self._safe_send(ws, message), loop)
            except RuntimeError:
                self.disconnect(ws)

    async def _safe_send(self, ws: WebSocket, text: str) -> None:
        try:
            await ws.send_text(text)
        except Exception:
            self.disconnect(ws)
