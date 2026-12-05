"""Turn a window of file events into the numeric features used by the ML model."""
import os

FEATURE_NAMES = [
    "modification_count",
    "rename_count",
    "deletion_count",
    "event_frequency",     # events per second
    "extension_diversity", # distinct extensions / files touched
    "file_change_ratio",   # files touched / files monitored
]


def extract_features(events, monitored_files: int, window_seconds: float) -> dict[str, float]:
    mods = sum(1 for e in events if e.event_type == "modified")
    renames = sum(1 for e in events if e.event_type == "renamed")
    deletions = sum(1 for e in events if e.event_type == "deleted")

    touched = {(e.dest_path if e.event_type == "renamed" and e.dest_path else e.file_path) for e in events}
    extensions = {os.path.splitext(p)[1].lower() for p in touched}

    return {
        "modification_count": float(mods),
        "rename_count": float(renames),
        "deletion_count": float(deletions),
        "event_frequency": len(events) / max(window_seconds, 1.0),
        "extension_diversity": len(extensions) / len(touched) if touched else 0.0,
        "file_change_ratio": min(1.0, len(touched) / max(monitored_files, 1)),
    }
