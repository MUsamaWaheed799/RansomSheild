import hashlib

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.integrity.hasher import create_baseline, sha256_file, verify_directory
from app.models import MonitoredFile
from app.monitoring.path_guard import PathNotAuthorized


def test_sha256_matches_known_value(tmp_path):
    f = tmp_path / "x.txt"
    f.write_bytes(b"abc")
    assert sha256_file(str(f)) == hashlib.sha256(b"abc").hexdigest()
    assert sha256_file(str(tmp_path / "missing")) is None


def test_baseline_then_detect_change_and_missing(file_env):
    root, factory, _service = file_env
    (root / "demo").mkdir()
    a, b, c = (root / "demo" / n for n in ("a.txt", "b.txt", "c.txt"))
    for f in (a, b, c):
        f.write_text("original")
    with factory() as db:
        assert create_baseline(db, "demo")["files_hashed"] == 3
        clean = verify_directory(db, "demo")
        assert clean["findings"] == [] and clean["unchanged"] == 3

        a.write_text("changed content")
        b.unlink()
        report = verify_directory(db, "demo")
        kinds = {f.path.rsplit("/", 1)[-1]: f.status for f in report["findings"]}
        assert kinds == {"a.txt": "modified", "b.txt": "missing"}
        row = db.scalar(select(MonitoredFile).where(MonitoredFile.path.endswith("a.txt")))
        assert row.status == "modified" and row.baseline_hash != row.current_hash


def test_baseline_outside_authorized_root_is_rejected(file_env, tmp_path):
    _root, factory, _service = file_env
    with factory() as db, pytest.raises(PathNotAuthorized):
        create_baseline(db, str(tmp_path))
