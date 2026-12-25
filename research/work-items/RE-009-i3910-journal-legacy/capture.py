#!/usr/bin/env python3
"""Save rustc's ThinLTO objects while passing through the real linker arguments."""
from pathlib import Path
import os
import shutil
import sys

destination = Path(os.environ["OBJECTS"])
destination.mkdir()
for arg in sys.argv[1:]:
    path = Path(arg)
    if path.suffix == ".o" and ("revm_bytecode" in path.name or ".bytes-" in path.name):
        shutil.copyfile(path, destination / path.name)
os.execvp("cc", ["cc", *sys.argv[1:]])
