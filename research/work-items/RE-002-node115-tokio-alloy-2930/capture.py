#!/usr/bin/env python3
from pathlib import Path
import shutil
import os
import sys
out = Path(os.environ["ENCODE_OBJECTS"])
for p in map(Path,sys.argv[1:]):
    if p.suffix == ".o" and p.is_file() and p.name.startswith(("encode-","encode.")):
        if ".alloy_consensus-" not in p.name and ".encode." not in p.name:
            continue
        shutil.copyfile(p,out/p.name)
os.execvp("cc",["cc",*sys.argv[1:]])
