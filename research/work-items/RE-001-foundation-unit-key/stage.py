"""Change the enclosing tracker key without changing the inner key or values."""
from pathlib import Path
import subprocess
import sys

h = Path(sys.argv[1])
subprocess.run([sys.executable, "research/work-items/RE-001-foundation-key-json/stage.py", h], check=True)
lib = h / "l/src/lib.rs"
s = lib.read_text()
old = "HardQuorum, Hash32, votes::VoteGlobalAction"
if not (s.count(old) == 1):
    raise AssertionError()
lib.write_text(s.replace(old, "HardQuorum, (), votes::VoteGlobalAction"))
