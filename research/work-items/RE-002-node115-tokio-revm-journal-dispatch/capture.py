#!/usr/bin/env python3
"""Preserve the compiler objects carrying the REVM dispatch table and call edges."""
import os
from pathlib import Path
import shutil
import sys

dest = Path(os.environ["REVM_OBJECTS"])
for obj in map(Path, sys.argv[1:]):
    if obj.suffix == ".o" and obj.is_file():
        raw = obj.read_bytes()
        if any(s in raw for s in (b"revm_interpreter12instructions", b".rela.data.rel.ro.TABLE",
                                   b".rodata.LAYOUT", b".rodata.EIP_OFFSET", b"journaled_state..JournalTr")):
            shutil.copyfile(obj, dest/obj.name)
os.execvp("cc", ["cc", *sys.argv[1:]])
