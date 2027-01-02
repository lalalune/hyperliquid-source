"""Keep the generic map arm out of line in the vote-pair harness."""
from pathlib import Path
import subprocess
import sys

h = Path(sys.argv[1])
subprocess.run([sys.executable, "-B", "research/work-items/RE-001-foundation-vote-pair/action.py",
                "--stage", h], check=True)
p = h / "l/src/lib.rs"
s = p.read_text()
mark = "            fn visit_map<A: MapAccess"
if not (s.count(mark) == 1):
    raise AssertionError()
p.write_text(s.replace(mark, "            #[inline(never)]\n" + mark))
