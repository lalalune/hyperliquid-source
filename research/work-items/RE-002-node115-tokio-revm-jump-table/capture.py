#!/usr/bin/env python3
"""Keep the ThinLTO object defining analyze_legacy before invoking cc unchanged."""
import os
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    files = [Path(p) for p in sys.argv[1:] if p.endswith(".o") and any(part in Path(p).name for part in ("revm_bytecode","const_hex","legacy.legacy."))]
    selected, = [p for p in files if b"14analyze_legacy" in
                 subprocess.check_output(["nm", "--defined-only", p])]
    out = Path(os.environ["ANALYSIS_OBJECT"])
    shutil.copyfile(selected, out)
    for i, file in enumerate(files):
        shutil.copyfile(file, out.with_suffix(f".mod{i}.o"))
    os.execvp("cc", ["cc", *sys.argv[1:]])


if __name__ == "__main__":
    main()
