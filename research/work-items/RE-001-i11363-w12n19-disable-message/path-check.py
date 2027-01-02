#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline portability control: two isolated copies of this packet and build inputs."""
from pathlib import Path
import os, re, shutil, subprocess, tomllib
P=Path(__file__).resolve().parent
R=P.parents[2]

def paths(value):
    if isinstance(value,dict):
        for key,child in value.items():
            if key=='path' and isinstance(child,str): yield child
            else: yield from paths(child)
    elif isinstance(value,list):
        for child in value: yield from paths(child)

pending=[R/'src/exchange']; dirs=set(); extras=set()
while pending:
    p=pending.pop().resolve()
    if p in dirs: continue
    if not (p.is_relative_to(R/'src')):
        raise AssertionError()
    dirs.add(p)
    for text in paths(tomllib.loads((p/'Cargo.toml').read_text())):
        q=(p/text).resolve()
        if (q/'Cargo.toml').is_file(): pending.append(q)
        elif q.is_file() and q.is_relative_to(R/'src'): extras.add(q)
# Rust source uses a sibling module outside the Cargo dependency graph.
# Follow explicit #[path] files too, without importing other evidence packets.
scans=list(extras)+[f for d in dirs for f in d.rglob('*.rs') if 'target' not in f.relative_to(d).parts[:-1]]
seen=set()
while scans:
    f=scans.pop()
    if f in seen: continue
    seen.add(f)
    for text in re.findall(r'#\[path\s*=\s*"([^"]+)"\]',f.read_text(errors='replace')):
        q=(f.parent/text).resolve()
        if q.is_file() and q.is_relative_to(R/'src'):
            extras.add(q); scans.append(q)

def ignore(directory,names):
    skipped={'.git','__pycache__'}
    if (Path(directory)/'Cargo.toml').exists(): skipped.add('target')
    return skipped.intersection(names)

# Included Rust modules can declare ordinary child modules. Copy their
# containing source directories, preserving that module tree.
for f in extras:
    dirs.add(f.parent)
roots=[p for p in dirs if not any(q!=p and p.is_relative_to(q) for q in dirs)]
for name in ['isolated-short','isolated-long-absolute-path']:
    base=R/'work/w12n19'/name
    for p in roots:
        shutil.copytree(p,base/p.relative_to(R),dirs_exist_ok=True,
                        ignore=ignore)
    for f in extras:
        dst=base/f.relative_to(R); dst.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(f,dst)
    artifact=base/'artifacts/node/115/hl-node'
    artifact.parent.mkdir(parents=True,exist_ok=True)
    if not artifact.exists(): os.link(R/'artifacts/node/115/hl-node',artifact)
    packet=base/P.relative_to(R)
    shutil.copytree(P,packet,dirs_exist_ok=True)
    command=['python3','-B',str(packet/'replay.py')]
    result=subprocess.run(command,cwd=base,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    (R/'work/w12n19'/f'{name}.log').write_text(result.stdout)
    print(str(base),result.returncode,result.stdout,flush=True)
    result.check_returncode()
