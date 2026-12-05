"""Safety guard: monitoring and simulation may only touch the authorized test area.

Every path is fully resolved (".." and symlinks followed) BEFORE it is compared
with the authorized root, so traversal tricks cannot escape the sandbox.
"""
import os
from pathlib import Path

from app.core.config import settings

BACKEND_DIR = Path(__file__).resolve().parents[2]


class PathNotAuthorized(ValueError):
    """Raised when a path is missing, not a directory, or outside the authorized root."""


def authorized_root() -> Path:
    """The only directory tree RansomShield is allowed to watch (created if missing)."""
    root = Path(settings.authorized_root).expanduser()
    if not root.is_absolute():
        root = BACKEND_DIR / root  # relative values are anchored to backend/, not the cwd
    root = root.resolve()
    if root == Path(root.anchor):
        raise PathNotAuthorized("The filesystem root cannot be the authorized directory")
    root.mkdir(parents=True, exist_ok=True)
    return root


def is_within_root(path: Path) -> bool:
    root = authorized_root()
    resolved = path.resolve()
    return resolved == root or root in resolved.parents


def resolve_authorized_dir(requested: str) -> Path:
    """Return the resolved directory if (and only if) it is inside the authorized root.

    Relative values (e.g. "demo") are interpreted relative to the authorized root.
    """
    if not requested or not requested.strip():
        raise PathNotAuthorized("No directory given")
    if "\x00" in requested:
        raise PathNotAuthorized("Invalid path")

    root = authorized_root()
    root_str = os.path.realpath(str(root))
    try:
        # absolute input stays absolute; relative input is anchored to the root
        full = os.path.realpath(os.path.join(root_str, requested.strip()))
    except (OSError, RuntimeError, ValueError) as exc:
        raise PathNotAuthorized("Invalid path") from exc

    if full == root_str:
        return root
    if not full.startswith(root_str + os.sep):
        raise PathNotAuthorized("Directory is outside the authorized test area")
    if not os.path.isdir(full):
        raise PathNotAuthorized("Directory does not exist")
    return Path(full)
