"""Census of this packet's harness against node 115.

The program is the part 13 rayon packet's census.py, run on this directory (its run(directory) entry point).
Its functions (verify, owner, select, ...) are re-exported so tests can call them on this packet.
"""
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
PROGRAM = HERE.parent / "RE-002-node115-part-vendored-crates-13-rayon/census.py"
globals().update({k: v for k, v in runpy.run_path(str(PROGRAM)).items() if not k.startswith("__")})

if __name__ == "__main__":
    run(HERE, sys.argv[1:])  # noqa: F821 (defined by PROGRAM)
