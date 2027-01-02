#!/usr/bin/env python3
"""MIT. Check this packet in two isolated repository-shaped source copies."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT)
inputs = json.loads((HERE / 'inputs.json').read_text())
with tempfile.TemporaryDirectory(prefix='.paths-', dir=HERE) as tmp:
    for suffix in ('a', 'deep/b'):
        isolated = Path(tmp) / suffix
        for path in HERE.rglob('*'):
            rel = path.relative_to(HERE)
            if not path.is_file() or any(part.startswith('.') for part in rel.parts):
                continue
            dest = isolated / REL / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)
        for name in [*inputs, 'artifacts/node/115/hl-node']:
            dest = isolated / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, dest)
        run = subprocess.run(['python3', str(isolated / REL / 'replay.py')], cwd=isolated,
                             capture_output=True, text=True)
        if run.returncode:
            print(run.stderr.replace(str(ROOT), '@ROOT@'))
            raise SystemExit(run.returncode)
        if not (json.loads(run.stdout) == json.loads((HERE / 'expected.json').read_text())):
            raise AssertionError()
        print(suffix, 'PASS', hashlib.sha256(run.stdout.encode()).hexdigest(), flush=True)
