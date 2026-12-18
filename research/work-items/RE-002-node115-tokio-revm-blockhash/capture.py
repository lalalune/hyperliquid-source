#!/usr/bin/env python3
"""Keep ThinLTO objects for the host, source records and selected direct callees."""
from pathlib import Path
import os
import shutil
import sys

dest = Path(os.environ["REVM_OBJECTS"])
for obj in map(Path, sys.argv[1:]):
    if obj.suffix == ".o" and obj.is_file() and obj.name.startswith(("run.libtable.", "run.libprovider.", "run.revm_interpreter-")):
        shutil.copyfile(obj, dest/obj.name)
os.execvp("cc", ["cc", *sys.argv[1:]])
