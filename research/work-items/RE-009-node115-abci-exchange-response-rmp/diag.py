#!/usr/bin/env python3
"""Diagnostic only (not the recipe): build driver.rs as committed and with -Zmerge-functions=disabled
(RUSTC_BOOTSTRAP=1), and count changed lines in a normalised instruction diff of the two Inner writers against #115.
Normalisation: rip displacements, branch and call targets are masked. Reads the node, never runs it or the harness."""
import difflib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

TARGETS = [(0x4d8fcd0, 2790, "FallibleWriter"), (0x4d8ead0, 4600, "Vech")]
md = Cs(CS_ARCH_X86, CS_MODE_64)


def norm(b):
    out = []
    for i in md.disasm(b, 0):
        s = re.sub(r"rip( [+-] 0x[0-9a-f]+)?", "rip+X", i.mnemonic + " " + i.op_str)
        out.append(i.mnemonic + " T" if i.mnemonic.startswith("j") or i.mnemonic == "call" else s)
    return out


def inner(extra):
    deps = Path(os.environ.get("HL_UR_DEPS") or str(verify.ROOT / "work/user-result-deps")).resolve()
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        env = dict(os.environ, DIAG_RUSTFLAGS=extra, RUSTC_BOOTSTRAP="1")
        subprocess.run(["bash", str(HERE / "build.sh"), tmp + "/out", str(deps)], cwd=verify.ROOT, env=env, check=True,
                       capture_output=True)
        found = {}
        for path in sorted(Path(tmp, "out").glob(verify.CONF["objects"])):
            for sym, body, rels, meaning in verify.functions(path, {}):
                if "5Inner" in sym and "9Serialize9serialize" in sym:
                    found["FallibleWriter" if "FallibleWriter" in sym else "Vech"] = body
        return found


node = verify.Node()
for extra in ("", "-Zmerge-functions=disabled"):
    found = inner(extra)
    print("build with extra flags %r" % extra)
    for va, size, key in TARGETS:
        a, b = norm(node.read(va, size)), norm(found[key])
        changed = sum(1 for l in difflib.unified_diff(a, b, n=0, lineterm="") if l[:1] in "+-" and l[:3] not in ("+++", "---"))
        print("  %#x %d B / %d instructions; ours %d B / %d instructions; changed lines %d" % (va, size, len(a), len(found[key]), len(b), changed))
