#!/usr/bin/env python3
"""The unset codegen-units test on seven more dependencies of node #115.

    python3 compare.py NAME=ROOT ...    # add build.sh roots to builds.json
    python3 compare.py [--write]        # results from builds.json and the pinned binary

Pairing and counts: RE-002-i11391-unset-codegen-units/compare.py, with other windows. The
expectation, written before any build of this harness: 0 misplaced pairs in every window when
codegen-units is unset, and more than 0 with an explicit 16 in crates that have fewer than 16
units when it is unset. A crate is judged with at least 20 pairs."""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("unset", HERE.parent / "RE-002-i11391-unset-codegen-units/compare.py")
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
R = C.R
C.HERE = HERE
# Densest run of registry names of each crate, as for the first set.
R.WINDOWS.clear()
R.WINDOWS.update({"clap": (0x162C890, 0x16760F0), "h2": (0x1778E90, 0x17AD380), "log4rs": (0x4735B30, 0x47523A0),
                  "sysinfo": (0x5CAF9D0, 0x5CD22A0), "k256": (0x2F1F5E0, 0x2F340B0), "crossbeam_epoch": (0x168AA30, 0x168BD10),
                  "blake3": (0x1609AB0, 0x160E0B0)})
MIN_PAIRS = 20

if __name__ == "__main__":
    C.main(sys.argv[1:])
