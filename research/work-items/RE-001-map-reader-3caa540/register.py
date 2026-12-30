"""Retire just this packet's pre-merge registration, preserving the wave 4 window."""
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
from byte_windows_io import replace_windows
from register_census_delta import register

packet = Path(__file__).resolve().parent
register(packet)
pins = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
for name in ("bodies.bin", "census.json"):
    pins.pop(f"research/work-items/{packet.name}/{name}", None)
replace_windows(Path.cwd(), {}, evidence_sha256=pins)
