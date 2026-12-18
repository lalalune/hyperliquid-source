#!/usr/bin/env python3
"""Retain only the compiler-generated object files, without linking or executing a binary."""
import os,sys,shutil
from pathlib import Path
out=Path(os.environ['CAPTURE_OBJECTS'])
out.mkdir(parents=True,exist_ok=True)
for path in map(Path,sys.argv[1:]):
    if path.name.startswith('thinlto_w3_matrix.') and path.suffix=='.o' and path.is_file():
        target=out/path.name
        if path.resolve()!=target.resolve():
            shutil.copyfile(path,target)

