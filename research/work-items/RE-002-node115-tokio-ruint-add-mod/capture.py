#!/usr/bin/env python3
"""Capture the two consumer crates' original ThinLTO objects before passing them to cc."""
import os
from pathlib import Path
import shutil
import sys

out = Path(os.environ["RUINT_OBJECTS"])
for obj in map(Path, sys.argv[1:]):
    if obj.name.startswith(("run.libcalc.", "run.libbatch.")) and obj.suffix == ".o" and obj.is_file():
        assert not (out/obj.name).exists()
        shutil.copyfile(obj, out/obj.name)
os.execvp("cc", ["cc", *sys.argv[1:]])
