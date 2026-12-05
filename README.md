# RansomSheild

RansomSheild is a lightweight, defensive file-activity monitor for identifying
patterns that may indicate ransomware. It polls a directory tree and emits
newline-delimited JSON events and alerts to standard output.

## Requirements

Python 3.9 or newer. The monitor uses only the Python standard library.

## Run

```sh
python3 ranshield.py /path/to/monitor
```

The initial scan establishes a baseline. Subsequent scans report created,
modified, and deleted files. Alerts are raised for known suspicious extensions
(`.enc`, `.encrypted`, `.crypt`, `.crypto`, `.locked`, `.ransom`, and `.wncry`)
or when the number of file changes reaches the configured threshold during the
activity window.

```sh
python3 ranshield.py /path/to/monitor --interval 1 --threshold 5 --window 10
```

Press Ctrl+C to stop. Use a directory that the monitoring account is authorized
to read. This is a basic behavioral indicator, not a replacement for endpoint
protection: polling can miss short-lived changes, and legitimate bulk file
operations may also trigger alerts. It reads file metadata only and does not
modify, quarantine, or delete files.

## Tests

```sh
python3 -m unittest discover -s tests -v
```