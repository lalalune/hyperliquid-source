#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Two fresh absolute repository paths, only this packet and the pinned artifact."""
import hashlib, shutil, subprocess, tempfile
from pathlib import Path
p=Path(__file__).resolve().parent
files=[f for f in sorted(p.iterdir()) if f.is_file() and f.name!='isolation.log']
source={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files}
with tempfile.TemporaryDirectory(prefix='.isolated-',dir=p) as td:
    for label in ['a','different-longer-path-b']:
        root=Path(td)/label
        dest=root/'research/work-items'/p.name
        dest.mkdir(parents=True)
        for f in files:shutil.copy2(f,dest/f.name)
        artifact=root/'artifacts/node/115/hl-node';artifact.parent.mkdir(parents=True)
        shutil.copy2('artifacts/node/115/hl-node',artifact)
        for name,digest in source.items():
            if hashlib.sha256((dest/name).read_bytes()).hexdigest()!=digest:raise ValueError('copy drift')
        proc=subprocess.run(['python3','-O',str(dest/'replay.py')],cwd=root,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        print(label+':\n'+proc.stdout)
        if proc.returncode:raise ValueError('isolated replay failed')
        for name,digest in source.items():
            if hashlib.sha256((dest/name).read_bytes()).hexdigest()!=digest:raise ValueError('replay modified evidence')
print('Two isolated absolute paths: Python file hashes, fresh FUNC bytes, tests and controls agree.')
