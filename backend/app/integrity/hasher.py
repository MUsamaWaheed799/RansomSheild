"""SHA-256 file integrity: baselines, verification, and per-event checks.

A hash mismatch means the file CONTENT changed. It is not proof of ransomware:
normal editing also changes content. The threat assessment weighs it with other signals.
"""
import hashlib
import os
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.timeutil import utcnow
from app.models import MonitoredFile
from app.models.enums import FileStatus
from app.monitoring.path_guard import resolve_authorized_dir

MAX_HASH_BYTES = 100 * 1024 * 1024  # skip very large files
MAX_FILES_PER_CHECK = 200


@dataclass
class IntegrityFinding:
    path: str
    status: str  # "modified" or "missing"
    baseline_hash: str | None
    current_hash: str | None

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str | None:
    """Return the SHA-256 hex digest, or None if the file cannot be read."""
    try:
        if os.path.getsize(path) > MAX_HASH_BYTES:
            return None
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(chunk_size), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None


def _get_or_create(db: Session, path: str) -> MonitoredFile:
    row = db.scalar(select(MonitoredFile).where(MonitoredFile.path == path))
    if row is None:
        row = MonitoredFile(path=path, extension=os.path.splitext(path)[1].lower())
        db.add(row)
    return row


def create_baseline(db: Session, directory: str) -> dict:
    """Hash every file under an authorized directory and store it as the trusted baseline."""
    root = resolve_authorized_dir(directory)
    hashed = skipped = 0
    now = utcnow()
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                skipped += 1
                continue
            digest = sha256_file(full)
            if digest is None:
                skipped += 1
                continue
            row = _get_or_create(db, full)
            row.size_bytes = os.path.getsize(full)
            row.baseline_hash = row.current_hash = digest
            row.status = FileStatus.UNCHANGED.value
            row.baseline_at = row.last_checked_at = now
            hashed += 1
    db.commit()
    return {"directory": str(root), "files_hashed": hashed, "files_skipped": skipped}


def verify_directory(db: Session, directory: str) -> dict:
    """Re-hash baselined files under a directory and compare with their baseline."""
    root = resolve_authorized_dir(directory)
    rows = db.scalars(
        select(MonitoredFile).where(
            MonitoredFile.path.startswith(str(root) + os.sep, autoescape=True),
            MonitoredFile.baseline_hash.is_not(None),
        )
    ).all()
    findings: list[IntegrityFinding] = []
    unchanged = 0
    now = utcnow()
    for row in rows:
        if not os.path.exists(row.path):
            row.status = FileStatus.MISSING.value
            findings.append(IntegrityFinding(row.path, "missing", row.baseline_hash, None))
            continue
        digest = sha256_file(row.path)
        row.current_hash, row.last_checked_at = digest, now
        if digest is not None and digest != row.baseline_hash:
            row.status = FileStatus.MODIFIED.value
            findings.append(IntegrityFinding(row.path, "modified", row.baseline_hash, digest))
        else:
            row.status = FileStatus.UNCHANGED.value
            unchanged += 1
    unbaselined = db.query(MonitoredFile).filter(
        MonitoredFile.path.startswith(str(root) + os.sep, autoescape=True),
        MonitoredFile.baseline_hash.is_(None),
        MonitoredFile.status != FileStatus.MISSING.value,
    ).count()
    db.commit()
    return {"directory": str(root), "checked": len(rows), "unchanged": unchanged,
            "without_baseline": unbaselined, "findings": findings}


def check_events(db: Session, events) -> list[IntegrityFinding]:
    """Hash files touched by modify/rename events and report content changes vs. baseline."""
    paths: list[str] = []
    for e in events:
        target = e.dest_path if e.event_type == "renamed" and e.dest_path else e.file_path
        if e.event_type in ("modified", "renamed") and target not in paths:
            paths.append(target)
    findings: list[IntegrityFinding] = []
    now = utcnow()
    for path in paths[:MAX_FILES_PER_CHECK]:
        row = db.scalar(select(MonitoredFile).where(MonitoredFile.path == path))
        if row is None or not row.baseline_hash:
            continue
        digest = sha256_file(path)
        if digest is None:
            continue
        row.current_hash, row.last_checked_at = digest, now
        if digest != row.baseline_hash:
            row.status = FileStatus.MODIFIED.value
            findings.append(IntegrityFinding(path, "modified", row.baseline_hash, digest))
        else:
            row.status = FileStatus.UNCHANGED.value
    db.flush()
    return findings
