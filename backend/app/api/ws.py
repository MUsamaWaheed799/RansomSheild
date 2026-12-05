"""WebSocket endpoint for real-time alerts: ws://host/ws/alerts?token=<JWT>."""
from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.alerts.manager import manager
from app.core.security import decode_access_token
from app.database.session import get_db
from app.models.user import User

router = APIRouter(tags=["realtime"])


@router.websocket("/ws/alerts")
async def alerts_socket(ws: WebSocket, token: str = Query(""), db: Session = Depends(get_db)):
    payload = decode_access_token(token)
    user = db.get(User, int(payload["sub"])) if payload else None
    if user is None or not user.is_active:
        await ws.close(code=1008)  # policy violation: not authenticated
        return
    await manager.connect(ws)
    try:
        while True:
            await ws.receive_text()  # keep-alive; clients send nothing important
    except WebSocketDisconnect:
        manager.disconnect(ws)
