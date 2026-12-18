#!/usr/bin/env python3
"""Keep the ThinLTO object defining analyze_legacy before invoking cc unchanged."""
import os
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    files = [Path(p) for p in sys.argv[1:] if p.endswith(".o") and "revm_bytecode" in Path(p).name]
    selected, = [p for p in files if b"14analyze_legacy" in
                 subprocess.check_output(["nm", "--defined-only", p])]
    shutil.copyfile(selected, Path(os.environ["ANALYSIS_OBJECT"]))
    os.execvp("cc", ["cc", *sys.argv[1:]])


if __name__ == "__main__":
    main()
