"""Test the token wrapper depth for the ModifyAqav2 variant."""
from pathlib import Path
import subprocess
import sys

h = Path(sys.argv[1])
subprocess.run([sys.executable, "-B", "research/work-items/RE-001-foundation-firewall-entry/stage.py", h], check=True)
votes = h / "l/src/votes.rs"
src = votes.read_text()
mark = "ModifyAqav2 { token: Un<Token>"
if not (src.count(mark) == 1):
    raise AssertionError()
if "--nested" not in sys.argv:
    votes.write_text(src.replace(mark, "ModifyAqav2 { token: Un<usize>"))
