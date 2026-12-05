import os

import pytest

from app.core.config import settings
from app.monitoring.path_guard import PathNotAuthorized, resolve_authorized_dir


@pytest.fixture()
def root(tmp_path, monkeypatch):
    r = tmp_path / "authorized"
    (r / "demo").mkdir(parents=True)
    monkeypatch.setattr(settings, "authorized_root", str(r))
    return r.resolve()


def test_relative_and_absolute_inside_root_are_allowed(root):
    assert resolve_authorized_dir("demo") == root / "demo"
    assert resolve_authorized_dir(str(root / "demo")) == root / "demo"
    assert resolve_authorized_dir(str(root)) == root


def test_parent_traversal_is_rejected(root):
    with pytest.raises(PathNotAuthorized):
        resolve_authorized_dir("../")
    with pytest.raises(PathNotAuthorized):
        resolve_authorized_dir("demo/../../")


def test_absolute_path_outside_root_is_rejected(root, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(PathNotAuthorized):
        resolve_authorized_dir(str(outside))


def test_sibling_with_same_prefix_is_rejected(root, tmp_path):
    sibling = tmp_path / "authorized_evil"
    sibling.mkdir()
    with pytest.raises(PathNotAuthorized):
        resolve_authorized_dir(str(sibling))


@pytest.mark.skipif(os.name == "nt", reason="symlinks need admin rights on Windows")
def test_symlink_escape_is_rejected(root, tmp_path):
    outside = tmp_path / "secret"
    outside.mkdir()
    (root / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(PathNotAuthorized):
        resolve_authorized_dir("link")


def test_missing_file_empty_and_null_byte_rejected(root):
    (root / "afile.txt").write_text("x")
    for bad in ["does-not-exist", "afile.txt", "", "   ", "demo\x00"]:
        with pytest.raises(PathNotAuthorized):
            resolve_authorized_dir(bad)
