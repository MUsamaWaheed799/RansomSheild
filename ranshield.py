#!/usr/bin/env python3
"""Monitor a directory for file-activity patterns associated with ransomware."""

import argparse
import json
import os
import sys
import time
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Deque, Dict, Iterable, Optional, Tuple


SUSPICIOUS_EXTENSIONS = {
    ".enc",
    ".encrypted",
    ".crypt",
    ".crypto",
    ".locked",
    ".ransom",
    ".wncry",
}


@dataclass(frozen=True)
class FileEvent:
    kind: str
    path: str


@dataclass(frozen=True)
class Alert:
    severity: str
    reason: str
    event_count: int
    files: Tuple[str, ...]


class RansomwareDetector:
    """Detect suspicious extensions and bursts of file changes."""

    def __init__(
        self,
        threshold: int = 5,
        window_seconds: float = 10.0,
        suspicious_extensions: Iterable[str] = SUSPICIOUS_EXTENSIONS,
    ) -> None:
        if threshold < 1:
            raise ValueError("threshold must be at least 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than 0")
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.suspicious_extensions = {
            extension.lower() for extension in suspicious_extensions
        }
        self._recent_events: Deque[Tuple[float, FileEvent]] = deque()
        self._burst_alerted = False

    def observe(
        self, events: Iterable[FileEvent], now: Optional[float] = None
    ) -> Optional[Alert]:
        current_time = time.monotonic() if now is None else now
        new_events = list(events)
        for event in new_events:
            self._recent_events.append((current_time, event))

        cutoff = current_time - self.window_seconds
        while self._recent_events and self._recent_events[0][0] < cutoff:
            self._recent_events.popleft()

        suspicious = [
            event
            for event in new_events
            if Path(event.path).suffix.lower() in self.suspicious_extensions
        ]
        if suspicious:
            return Alert(
                severity="high",
                reason="file with a suspicious extension detected",
                event_count=len(suspicious),
                files=tuple(event.path for event in suspicious),
            )

        if len(self._recent_events) >= self.threshold:
            if self._burst_alerted:
                return None
            self._burst_alerted = True
            recent = [event for _, event in self._recent_events]
            return Alert(
                severity="high",
                reason="rapid file activity exceeded the configured threshold",
                event_count=len(recent),
                files=tuple(event.path for event in recent),
            )

        self._burst_alerted = False
        return None


class FileSystemMonitor:
    """Poll a directory tree and report additions, modifications, and deletions."""

    def __init__(
        self,
        root: Path,
        detector: Optional[RansomwareDetector] = None,
    ) -> None:
        self.root = root.expanduser().resolve()
        if not self.root.is_dir():
            raise ValueError(f"monitoring path is not a directory: {self.root}")
        self.detector = detector or RansomwareDetector()
        self._snapshot: Optional[Dict[str, Tuple[int, int]]] = None

    def _take_snapshot(self) -> Dict[str, Tuple[int, int]]:
        snapshot: Dict[str, Tuple[int, int]] = {}
        for directory, subdirectories, filenames in os.walk(self.root):
            subdirectories[:] = [
                name
                for name in subdirectories
                if not (Path(directory) / name).is_symlink()
            ]
            for filename in filenames:
                path = Path(directory) / filename
                try:
                    if path.is_symlink():
                        continue
                    stat = path.stat()
                except OSError:
                    continue
                relative_path = path.relative_to(self.root).as_posix()
                snapshot[relative_path] = (stat.st_size, stat.st_mtime_ns)
        return snapshot

    def scan(self) -> Tuple[list[FileEvent], Optional[Alert]]:
        current = self._take_snapshot()
        previous = self._snapshot
        self._snapshot = current
        if previous is None:
            return [], None

        events = [
            FileEvent("created", path)
            for path in sorted(current.keys() - previous.keys())
        ]
        events.extend(
            FileEvent("modified", path)
            for path in sorted(current.keys() & previous.keys())
            if current[path] != previous[path]
        )
        events.extend(
            FileEvent("deleted", path)
            for path in sorted(previous.keys() - current.keys())
        )
        return events, self.detector.observe(events)


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("value must be greater than 0")
    return number


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("value must be at least 1")
    return number


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Monitor a directory for ransomware-like file activity."
    )
    parser.add_argument("directory", type=Path, help="directory tree to monitor")
    parser.add_argument(
        "--interval",
        type=_positive_float,
        default=1.0,
        help="seconds between scans (default: 1)",
    )
    parser.add_argument(
        "--threshold",
        type=_positive_int,
        default=5,
        help="file changes in the activity window required for an alert (default: 5)",
    )
    parser.add_argument(
        "--window",
        type=_positive_float,
        default=10.0,
        help="activity window in seconds (default: 10)",
    )
    args = parser.parse_args(argv)

    try:
        monitor = FileSystemMonitor(
            args.directory,
            RansomwareDetector(
                threshold=args.threshold,
                window_seconds=args.window,
            ),
        )
    except ValueError as error:
        parser.error(str(error))

    print(
        json.dumps(
            {"type": "monitoring_started", "directory": str(monitor.root)},
            sort_keys=True,
        ),
        flush=True,
    )
    try:
        while True:
            events, alert = monitor.scan()
            for event in events:
                print(
                    json.dumps({"type": "file_event", **asdict(event)}, sort_keys=True),
                    flush=True,
                )
            if alert is not None:
                print(
                    json.dumps({"type": "alert", **asdict(alert)}, sort_keys=True),
                    flush=True,
                )
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(json.dumps({"type": "monitoring_stopped"}), flush=True)
        return 0


if __name__ == "__main__":
    sys.exit(main())
