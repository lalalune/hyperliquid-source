#!/usr/bin/env python3
from pathlib import Path
import shutil
import os
import sys
out = Path(os.environ["HASH_OBJECTS"])
for p in map(Path,sys.argv[1:]):
    names = ("run.libleft.", "run.libmiddle.", "run.libright.", "run.libsolo.",
             "run.libfirst.", "run.libsecond.",
             "run.alloy_primitives-", "run.alloy_consensus-",
             "run.alloy_rlp-", "run.keccak_asm-", "run.alloy_eip2930-")
    if p.suffix == ".o" and p.is_file() and p.name.startswith(names):
        shutil.copyfile(p,out/p.name)
os.execvp("cc",["cc",*sys.argv[1:]])
