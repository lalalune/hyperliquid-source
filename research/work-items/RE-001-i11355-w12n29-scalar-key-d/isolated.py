#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run this packet's replay from two isolated repository-shaped absolute paths."""
from pathlib import Path
import tempfile,subprocess,os
p=Path(__file__).resolve().parent
root=next(r for r in p.parents if (r/'artifacts/node/115/hl-node').is_file())
with tempfile.TemporaryDirectory(prefix='.isolated-',dir=p) as tmp:
    for name in ('root-a','root-b'):
        r=Path(tmp)/name;q=r/'research/work-items'/p.name;q.mkdir(parents=True)
        for f in ('replay.py','wrapper.rs','driver.rs','observations.json','registry-subset.json'):
            (q/f).write_bytes((p/f).read_bytes())
        artifact=r/'artifacts/node/115/hl-node';artifact.parent.mkdir(parents=True)
        os.link(root/'artifacts/node/115/hl-node',artifact)
        print('Isolated replay root:',r,flush=True)
        subprocess.run(['python3',str(q/'replay.py')],cwd=r,check=True,
                       env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
