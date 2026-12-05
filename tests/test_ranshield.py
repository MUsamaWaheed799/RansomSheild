import tempfile
import unittest
from pathlib import Path

from ranshield import FileEvent, FileSystemMonitor, RansomwareDetector


class RansomwareDetectorTests(unittest.TestCase):
    def test_suspicious_extension_alerts_immediately(self):
        detector = RansomwareDetector(threshold=10)

        alert = detector.observe([FileEvent("created", "docs/report.locked")], now=1)

        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, "high")
        self.assertIn("suspicious extension", alert.reason)
        self.assertEqual(alert.files, ("docs/report.locked",))

    def test_activity_burst_alerts_once_until_window_expires(self):
        detector = RansomwareDetector(threshold=3, window_seconds=5)

        self.assertIsNone(
            detector.observe([FileEvent("modified", "a.txt")], now=1)
        )
        alert = detector.observe(
            [FileEvent("modified", "b.txt"), FileEvent("deleted", "c.txt")],
            now=2,
        )
        self.assertIsNotNone(alert)
        self.assertEqual(alert.event_count, 3)
        self.assertIsNone(
            detector.observe([FileEvent("modified", "d.txt")], now=3)
        )
        self.assertIsNone(
            detector.observe([FileEvent("modified", "e.txt")], now=8)
        )
        self.assertIsNone(
            detector.observe([FileEvent("modified", "f.txt")], now=9)
        )

    def test_monitor_reports_changes_after_initial_baseline(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            document = root / "document.txt"
            document.write_text("before")
            monitor = FileSystemMonitor(root)

            self.assertEqual(monitor.scan(), ([], None))
            document.write_text("after, with more data")
            events, alert = monitor.scan()

        self.assertEqual(events, [FileEvent("modified", "document.txt")])
        self.assertIsNone(alert)

    def test_monitor_detects_suspicious_new_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            monitor = FileSystemMonitor(root)
            monitor.scan()
            (root / "photo.jpg.encrypted").write_text("data")

            events, alert = monitor.scan()

        self.assertEqual(events, [FileEvent("created", "photo.jpg.encrypted")])
        self.assertIsNotNone(alert)
        self.assertIn("suspicious extension", alert.reason)


if __name__ == "__main__":
    unittest.main()
