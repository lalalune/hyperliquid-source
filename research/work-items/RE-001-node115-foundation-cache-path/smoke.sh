#!/usr/bin/env bash
set -eu
python3 -B - "$1/driver" <<'PY'
import os
from pathlib import Path
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as home:
    (Path(home)/'cham').mkdir()
    subprocess.run([sys.argv[1]],env=dict(os.environ,HOME=home),check=True)
    assert not (Path(home)/'cham'/'hyperliquid_data').exists()
PY
