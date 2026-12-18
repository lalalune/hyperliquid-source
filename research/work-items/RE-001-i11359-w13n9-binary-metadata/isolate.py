# SPDX-License-Identifier: MIT
"""Optional reproducibility check; run from repository root."""
import os, shutil, subprocess, tempfile
from pathlib import Path
p=Path(__file__).resolve().parent
root=Path.cwd()
for name in ['metadata-isolated-a-', 'metadata-different-absolute-b-']:
    with tempfile.TemporaryDirectory(prefix=name, dir=root/'work') as d:
        d=Path(d)
        shutil.copytree(p,d/'packet')
        a=d/'artifacts/node/115';a.mkdir(parents=True)
        os.link(root/'artifacts/node/115/hl-node',a/'hl-node')
        print(name,flush=True)
        subprocess.run(['python3','-O',str(d/'packet/replay.py')],cwd=d,check=True)
