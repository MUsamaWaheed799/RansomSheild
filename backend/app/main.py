"""FastAPI application entry point."""
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.alerts.manager import manager
from app.api import (auth, dashboard, detections, events, health, incidents, integrity, monitoring,
                     reports, system_settings, users, ws)
from app.core.config import settings
from app.database.init_db import init_db
from app.detection.ml import detector
from app.detection.runner import analysis_runner
from app.monitoring.service import monitoring_service


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()  # tables, default settings, first admin
    detector.ensure_model()  # loads (or trains, if missing) the Isolation Forest
    monitoring_service.subscribers.append(lambda batch: manager.publish({"type": "events", "items": batch[:50]}))
    analysis_runner.start()
    yield
    analysis_runner.stop()
    monitoring_service.stop()  # never leave a watcher thread running on shutdown


app = FastAPI(
    title=f"{settings.app_name} API",
    description="Ransomware activity detection and monitoring system (defensive).",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for module in (health, auth, users, monitoring, events, detections, incidents, integrity,
               dashboard, reports, system_settings, ws):
    app.include_router(module.router)
