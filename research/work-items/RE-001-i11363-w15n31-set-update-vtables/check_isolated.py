#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Replay in a different absolute root with only the necessary inputs."""
from pathlib import Path
import hashlib, tempfile, shutil, os, subprocess
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
names=['replay.py','visitor.rs','focused-records.json','observations.json']
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
before={n:digest(P/n) for n in names}
with tempfile.TemporaryDirectory(prefix='.isolated-',dir=P) as tmp:
    root=Path(tmp)/'different-root';copy=root/'research/work-items'/P.name
    copy.mkdir(parents=True)
    for n in names:shutil.copyfile(P/n,copy/n)
    artifact=root/'artifacts/node/115/hl-node';artifact.parent.mkdir(parents=True)
    os.link(ROOT/'artifacts/node/115/hl-node',artifact)
    result=subprocess.run(['python3',str(copy/'replay.py')],cwd=root,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    print(result.stdout,end='')
    if result.returncode:raise SystemExit(result.returncode)
    if not ({n:digest(copy/n) for n in names}==before):
        raise AssertionError('isolated file drift')
if not ({n:digest(P/n) for n in names}==before):
    raise AssertionError('original input drift')
print('PASS: isolated absolute root; exact fresh ELF/report parity and input SHA-256 stability')
