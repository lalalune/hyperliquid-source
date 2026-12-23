#!/usr/bin/env python3
"""Print Prioritize::poll_complete / pop_frame sizes and the first cmp operand of each build directory.

Usage: python3 controls.py LABEL=DEPS_DIR [...]
DEPS_DIR is a cargo target release/deps directory built with RUSTFLAGS="-C save-temps".
"""
import glob
import importlib.util
import re
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("h2pc_census", HERE / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
MD = Cs(CS_ARCH_X86, CS_MODE_64)
PAT = re.compile(r"10Prioritize(13poll_complete|9pop_frame)17h")


def rows(deps):
    for p in sorted(glob.glob(str(deps) + "/*.rcgu.o")):
        data = Path(p).read_bytes()
        for names, body, _rels in census.object_functions_xindex(data) or ():
            name = names[0]
            m = PAT.search(name)
            if not m or name.endswith("closure"):
                continue
            kind = "poll_complete" if "poll" in m.group(1) else "pop_frame"
            probe = next((i.op_str for i in MD.disasm(body[:0x80], 0) if i.mnemonic == "cmp"), "")
            yield kind, len(body), probe if kind == "poll_complete" else ""


def main(argv):
    for arg in argv:
        label, deps = arg.split("=", 1)
        for kind, size, probe in sorted(set(rows(deps))):
            print(f"{label:28} {kind:14} {size:6} {probe}")


if __name__ == "__main__":
    main(sys.argv[1:])
