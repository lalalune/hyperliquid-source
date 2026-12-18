#!/usr/bin/env python3
"""Retain ThinLTO code and source-location objects, then delegate to cc."""
import os
from pathlib import Path
import shutil
import sys

out = Path(os.environ["KECCAK_OBJECTS"])
for obj in map(Path, sys.argv[1:]):
    if obj.suffix != ".o" or not obj.is_file():
        continue
    if obj.name.startswith(("run.libtable.", "run.revm_interpreter-", "run.alloy_primitives-", "run.keccak_asm-")):
        shutil.copyfile(obj,out/obj.name)
os.execvp("cc", ["cc", *sys.argv[1:]])
