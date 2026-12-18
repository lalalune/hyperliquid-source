#!/usr/bin/env python3
"""Replay at two fresh absolute roots containing only packet and pinned inputs."""
import shutil,subprocess,tempfile
from pathlib import Path
P=Path(__file__).resolve().parent;R=P.parents[2];relative=P.relative_to(R)
for label in ['short','longer-independent-path']:
    root=Path(tempfile.mkdtemp(prefix='uint-'+label+'-',dir=R/'work'))
    shutil.copytree(P,root/relative)
    for line in (P/'DEPENDENCIES.sha256').read_text().splitlines():
        _,name=line.split('  ',1);dst=root/name;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(R/name,dst)
    dst=root/'artifacts/node/115/hl-node';dst.parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(R/'artifacts/node/115/hl-node',dst)
    with (root/'replay.log').open('w') as log:
        subprocess.run(['python3',str(root/relative/'replay.py')],cwd=root,stdout=log,stderr=subprocess.STDOUT,check=True)
    print(label+': isolated full replay PASS',flush=True)
