#!/usr/bin/env python3
"""Two isolated absolute paths, checking file and compiled-body drift separately."""
from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import tempfile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
with tempfile.TemporaryDirectory(prefix='counter-paths-',dir=ROOT/'work') as scratch:
    outputs=[]
    for name in ['a','longer-independent-root-b']:
        root=Path(scratch)/name
        dest=root/'research/work-items'/P.name
        shutil.copytree(P,dest)
        expected={f.relative_to(P):hashlib.sha256(f.read_bytes()).hexdigest() for f in P.rglob('*') if f.is_file()}
        observed={f.relative_to(dest):hashlib.sha256(f.read_bytes()).hexdigest() for f in dest.rglob('*') if f.is_file()}
        if not (observed==expected):
            raise AssertionError('packet/source path drift')
        target=root/'artifacts/node/115/hl-node'
        target.parent.mkdir(parents=True)
        os.link(ROOT/'artifacts/node/115/hl-node',target)
        result=subprocess.run(['python3',str(dest/'replay.py')],cwd=root,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        print('ISOLATED ROOT',root, 'exact packet hashes verified',flush=True)
        print(result.stdout,flush=True)
        if not (result.returncode==0):
            raise AssertionError()
        outputs.append([line for line in result.stdout.splitlines() if line.startswith(('target sha256=','candidate sha256=','normalized sha256='))])
    if not (len(outputs[0])==3 and outputs[0]==outputs[1]):
        raise AssertionError('compiled-body path drift')
    print('PASS: two distinct absolute roots; exact packet file digests and all three compiled/target body digests agree')
