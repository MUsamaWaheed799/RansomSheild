"""WebSocket broadcast hub. Background threads call publish(); the event loop sends."""
import asyncio
import json

from fastapi import WebSocket


class AlertManager:
    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._loop = asyncio.get_running_loop()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def _broadcast(self, text: str) -> None:
        for ws in list(self._connections):
            try:
                await ws.send_text(text)
            except Exception:
                self._connections.discard(ws)

    def publish(self, message: dict) -> None:
        """Thread-safe: may be called from watcher/analysis threads."""
        if not self._connections or self._loop is None:
            return
        text = json.dumps(message, default=str)
        asyncio.run_coroutine_threadsafe(self._broadcast(text), self._loop)


manager = AlertManager()
