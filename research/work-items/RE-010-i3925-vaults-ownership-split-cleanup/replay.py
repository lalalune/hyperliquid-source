#!/usr/bin/env python3
"""MIT. No-argument offline replay of preserved split and new cleanup proof."""
from pathlib import Path
import subprocess
import sys
HERE = Path(__file__).resolve().parent
if len(sys.argv) != 1:
    raise SystemExit("Run without arguments from repository root")
for script in ("split.py", "cleanup.py"):
    subprocess.run([sys.executable, "-B", str(HERE/script)], check=True)
