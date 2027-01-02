#!/usr/bin/env python3
"""Independent ordinary filesystem reference using host find + POSIX metadata."""
import os
from pathlib import Path
import subprocess
import tempfile

NOW = 1_700_000_000_000_000_000


def mtime(path, delta):
    os.utime(path, ns=(NOW, NOW - delta))


def own(path):
    age_ns = NOW - os.stat(path).st_mtime_ns
    return (age_ns // 1000) / 1e6 if age_ns >= 0 else None


def youngest(root):
    rows = subprocess.check_output(["find", str(root)], text=True).splitlines()
    values = [value for p in rows if (value := own(p)) is not None]
    return min(values) if values else own(root)


with tempfile.TemporaryDirectory(prefix="hl115-fod-age-") as temporary:
    root = Path(temporary)
    sub = root / "sub"
    sub.mkdir()
    file = sub / "young"
    future = sub / "future"
    file.touch()
    future.touch()
    mtime(file, 2_123_456_789)
    mtime(future, -1_000_000_000)
    mtime(sub, 5_000_000_000)
    mtime(root, 7_000_000_000)
    # Refer to the actual timestamp: filesystem timestamp granularity may differ.
    expected = ((NOW - file.stat().st_mtime_ns) // 1000) / 1e6
    if not (youngest(root) == expected):
        raise AssertionError()
    print("Tree uses newest successful recursive timestamp:", expected)
    mtime(root, 1_000_000_000)
    if not (youngest(root) == 1):
        raise AssertionError()
    print("Younger root retained:", youngest(root))
    for path in (file, sub, root):
        mtime(path, -1_000_000_000)
    if not (youngest(root) is None):
        raise AssertionError()
    print("All future timestamps rejected, including root fallback")
