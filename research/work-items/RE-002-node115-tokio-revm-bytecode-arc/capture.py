#!/usr/bin/env python3
"""Save the Bytecode destructor and the defining Arc CGU before passing every argument to cc."""
import os
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    files = [Path(p) for p in sys.argv[1:] if p.endswith(".o") and
             any(name in Path(p).name for name in ("revm_bytecode", "arc_probe.arc_probe."))]
    defined = {p: subprocess.check_output(["nm", "--defined-only", p]) for p in files}
    root = Path(os.environ["ARC_CAPTURE"])
    for name, pattern in (("owner", b"drop_in_place$LT$revm_bytecode..bytecode..Bytecode$GT$"),
                          ("arc", b"9drop_slow")):
        match, = [p for p in files if pattern in defined[p]]
        shutil.copyfile(match, root/(name+".o"))
    os.execvp("cc", ["cc", *sys.argv[1:]])


if __name__ == "__main__":
    main()
