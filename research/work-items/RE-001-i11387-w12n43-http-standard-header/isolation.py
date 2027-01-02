#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Two fresh, isolated packet copies; read-only authenticated target input."""
import os, shutil, subprocess, tempfile
from pathlib import Path
p=Path(__file__).resolve().parent
root=Path.cwd()
target=Path(os.environ.get('NODE115_ELF',str(root/'artifacts/node/115/hl-node'))).resolve()
env=dict(os.environ,NODE115_ELF=str(target))
scratch=p/'.scratch'; scratch.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='isolation-',dir=scratch) as tmp:
    for label, dirname in [('a','short'),('b','a-substantially-longer-absolute-path')]:
        dest=Path(tmp)/dirname/'packet'
        dest.mkdir(parents=True)
        for f in sorted(p.iterdir()):
            if f.is_file(): shutil.copy2(f,dest/f.name)
        result=subprocess.run(['python3',str(dest/'replay.py')],cwd=dest,env=env,
                              text=True,capture_output=True)
        (scratch/('isolated-'+label+'.log')).write_text(result.stdout+result.stderr)
        if result.returncode: raise SystemExit(result.returncode)
        print('PASS isolated replay',label, str(dest))
