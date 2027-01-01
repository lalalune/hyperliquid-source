#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Replay from two isolated absolute roots, copying only necessary inputs."""
from pathlib import Path
import shutil,subprocess,sys,tempfile
HERE=Path(__file__).resolve().parent
ROOT=Path.cwd()
with tempfile.TemporaryDirectory(prefix='.paths-',dir=HERE) as tmp:
    for name in ['a','different-length-root']:
        root=Path(tmp)/name
        packet=root/'packet'
        packet.mkdir(parents=True)
        for p in sorted(HERE.iterdir()):
            if p.is_file():shutil.copy2(p,packet/p.name)
        for name in ['artifacts/node/115/hl-node','tools/elf_index.py','tools/fde_extents.py']:
            dst=root/name;dst.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(ROOT/name,dst)
        print('isolated root suffix:',root.name,flush=True)
        subprocess.run([sys.executable,str(packet/'replay.py')],cwd=root,check=True)
print('Both isolated no-argument replays passed; temporary roots removed.')
