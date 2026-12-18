#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Required isolation replay: two roots, only packet + target + pinned parsers."""
import hashlib, json, shutil, subprocess, tempfile
from pathlib import Path
here=Path(__file__).resolve().parent
root=Path.cwd()
inputs=json.loads((here/'inputs.json').read_text())
files=[here/name for name in ['replay.py','handlers.rs','driver.rs','inputs.json','results.json','target.asm']]
with tempfile.TemporaryDirectory(prefix='isolation-',dir=here) as t:
    for name in ['first','different-depth/second']:
        dest=Path(t)/name;packet=dest/'research/work-items'/here.name
        packet.mkdir(parents=True)
        for p in files:shutil.copyfile(p,packet/p.name)
        required=['artifacts/node/115/hl-node',*inputs['tools']]
        for rel in required:
            q=dest/rel;q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(root/rel,q)
            assert hashlib.sha256(q.read_bytes()).digest()==hashlib.sha256((root/rel).read_bytes()).digest()
        print('isolated replay',name,flush=True)
        subprocess.run(['python3','-B',str(packet/'replay.py')],cwd=dest,check=True)
        for p in files:assert (packet/p.name).read_bytes()==p.read_bytes()
        print('input and packet path drift: absent',flush=True)
