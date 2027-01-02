"""Test the Unix epoch default on the low-address state decoder."""
from pathlib import Path
import subprocess
import sys

h = Path(sys.argv[1])
subprocess.run([sys.executable, "-B", "research/work-items/RE-001-foundation-user-sets/stage.py", h], check=True)
lib = h / "l/src/lib.rs"
text = lib.read_text()
mark = "ValidatorState>, pub start_time: Time"
if not (text.count(mark) == 1):
    raise AssertionError()
lib.write_text(text.replace(mark, "ValidatorState>, #[serde(default)] pub start_time: Time"))
