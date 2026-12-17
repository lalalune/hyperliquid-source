#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import os, shutil, subprocess, tempfile
from pathlib import Path
P=Path(__file__).resolve().parent
scratch=P/'.scratch';scratch.mkdir(exist_ok=True)
target=Path('artifacts/node/115/hl-node').resolve()
for suffix in ('a','different-absolute-path-b'):
    with tempfile.TemporaryDirectory(prefix='isolated-'+suffix+'-',dir=scratch) as tmp:
        root=Path(tmp);packet=root/'packet'
        shutil.copytree(P,packet,ignore=shutil.ignore_patterns('.scratch','scratch','__pycache__'))
        dst=root/'artifacts/node/115/hl-node';dst.parent.mkdir(parents=True);shutil.copyfile(target,dst)
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1');env.pop('NODE115_ELF',None)
        result=subprocess.run(['python3',str(packet/'replay.py')],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        print('ISOLATION',suffix,'exit',result.returncode)
        print(result.stdout,end='')
        if result.returncode:raise SystemExit(result.returncode)
