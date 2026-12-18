#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Isolated copies under two absolute roots; only required files, no shared build cache."""
import os, shutil, subprocess
from pathlib import Path
R=Path(__file__).resolve().parents[3]
P=Path(__file__).resolve().parent
relative=P.relative_to(R)
for name in ['isolation-a','longer-isolation-root-b']:
    root=R/'work/w13n19-paths'/name
    root.mkdir(parents=True,exist_ok=True)
    shutil.copytree(P,root/relative,dirs_exist_ok=True)
    src=root/'src/exchange/src/spot_deploy.rs';src.parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(R/'src/exchange/src/spot_deploy.rs',src)
    binary=root/'artifacts/node/115/hl-node';binary.parent.mkdir(parents=True,exist_ok=True)
    if not binary.exists():os.link(R/'artifacts/node/115/hl-node',binary)
    subprocess.run(['python3',str(root/relative/'replay.py')],cwd=root,check=True)
print('PASS two isolated absolute roots, byte-for-byte measurements, no masks')
