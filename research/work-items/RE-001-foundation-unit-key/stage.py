"""Change the enclosing tracker key without changing the inner key or values."""
from pathlib import Path
import subprocess
import sys

if len(sys.argv) != 2:
    print(f"usage: {sys.argv[0]} <arg1>", file=sys.stderr)
    raise SystemExit(2)

h = Path(sys.argv[1])
subprocess.run([sys.executable, "research/work-items/RE-001-foundation-key-json/stage.py", h], check=True)
lib = h / "l/src/lib.rs"
s = lib.read_text()
old = "HardQuorum, Hash32, votes::VoteGlobalAction"
assert s.count(old) == 1
lib.write_text(s.replace(old, "HardQuorum, (), votes::VoteGlobalAction"))
