#!/usr/bin/env python3
# Compile elig.rs with rustc 1.95.0 and diff the normalized disassembly of `elig` against both
# node 115 copies (0x2753840, 0x5aed270). Run from the repository root. The output is offline.log.
import difflib
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

D = Path("research/work-items/RE-007-i3920-dexreg-elig-check-partial")
BIN = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COPIES = [[0x2753840, 0x2753A6A], [0x5AED270, 0x5AED49A]]
FLAGS = ["--edition=2021", "--crate-type=bin", "--crate-name", "main", "-C", "opt-level=3",
         "-C", "overflow-checks=yes", "-C", "relocation-model=pie", "-C", "codegen-units=1", "--emit=obj"]
HEX4 = "0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f]+"
BRANCH = "^(j[a-z]+|call) +[0-9a-f]+"
SYMREF = "\x3c[^\x3e]*\x3e"
LINE = "^ *[0-9a-f]+:\t(.*)$"


def run(cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def norm(text):
    out = []
    for line in text.splitlines():
        m = re.match(LINE, line)
        if not m:
            continue
        s = re.sub(SYMREF, "", m.group(1)).split(chr(35))[0]
        s = re.sub(HEX4, "A", s).replace("[rip+0x0]", "[rip+A]")
        b = re.match(BRANCH, s)
        if b:
            s = b.group(1) + " L"
        out.append(s.rstrip())
    return out


def objdump(args):
    return run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel"] + args)


def main():
    digest = hashlib.sha256(BIN.read_bytes()).hexdigest()
    print("target sha256", digest, "OK" if digest == SHA else "MISMATCH")
    print(run(["rustc", "+1.95.0", "-V"]).strip())
    print("flags:", " ".join(FLAGS))
    with tempfile.TemporaryDirectory() as t:
        obj = str(Path(t) / "m.o")
        run(["rustc", "+1.95.0"] + FLAGS + ["-o", obj, str(D / "elig.rs")])
        sym = re.search("_ZN4main4elig[0-9A-Za-z_]+", run(["nm", obj])).group(0)
        size = [l for l in run(["nm", "-S", obj]).splitlines() if sym in l][0].split()[1]
        print("mine:", sym, "size", int(size, 16), "B")
        mine = norm(objdump(["-j", ".text." + sym, obj]))
    for a, b in COPIES:
        tgt = norm(objdump(["--start-address=" + hex(a), "--stop-address=" + hex(b), str(BIN)]))
        diff = []
        for l in difflib.unified_diff(tgt, mine, "target", "mine", n=0, lineterm=""):
            if l[:1] in "+-" and l[:3] not in ["+++", "---"]:
                diff.append(l)
        print("target", hex(a), hex(b), b - a, "B:", len(tgt), "insns; mine", len(mine), "insns;",
              len(diff), "differing normalized lines")
        for l in diff:
            print("  " + l)
    return 0


if __name__ == "__main__":
    sys.exit(main())
