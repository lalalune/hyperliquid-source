"""Build probe/ (Rust 1.95.0, ThinLTO, codegen-units=5) and compare twin() with 0x5afedf0.

Normalized comparison only: rip displacements and branch/call targets are masked. This
measures how close the source model is; it is not a byte-identity claim.
"""
import difflib
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "artifacts/node/115/hl-node"
A, END = 0x5afedf0, 0x5aff7bd


def norm(lines):
    out = []
    for line in lines:
        if "\t" not in line:
            continue
        s = line.split("\t")[-1].rstrip()
        s = re.sub(r" +#.*", "", s)
        s = re.sub(r"-?0x[0-9a-f]+\(%rip\)", "REL(%rip)", s)
        s = re.sub(r"^(call|jmp|j[a-z]+) +\*?REL\(%rip\)$", r"\1 TGT", s)
        s = re.sub(r"^(call|jmp|j[a-z]+) +[0-9a-f]+.*", r"\1 TGT", s)
        if s:
            out.append(s)
    return out


def main():
    tgt = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % A,
                          "--stop-address=%#x" % END, str(BIN)], capture_output=True, text=True,
                         check=True).stdout.splitlines()
    target = norm([l for l in tgt if re.match(r"^ +[0-9a-f]+:", l)])
    with tempfile.TemporaryDirectory() as td:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--target-dir", td,
                        "--manifest-path", str(HERE / "probe/Cargo.toml"), "--lib", "--",
                        "-C", "save-temps"], check=True, capture_output=True)
        objs = sorted(Path(td, "release/deps").glob("twin_probe*.rcgu.o"))
        obj = None
        for o in objs:
            if re.search(r" T twin$", subprocess.run(["nm", str(o)], capture_output=True,
                                                     text=True, check=True).stdout, re.M):
                obj = o
        dis = subprocess.run(["objdump", "-dr", "--no-show-raw-insn", "--section=.text.twin",
                              str(obj)], capture_output=True, text=True, check=True).stdout
    probe = norm([l for l in dis.splitlines() if re.match(r"^ +[0-9a-f]+:", l)])
    relocs = [l.split()[-1] for l in dis.splitlines() if "R_X86_64_PLT32" in l]
    sm = difflib.SequenceMatcher(None, probe, target, autojunk=False)
    same = sum(b.size for b in sm.get_matching_blocks())
    diff = sum(1 for l in difflib.unified_diff(probe, target, n=0, lineterm="")
               if l[:1] in "+-" and l[:3] not in ("+++", "---"))
    print("target insns", len(target))
    print("probe insns", len(probe))
    print("matched insns (LCS)", same)
    print("differing lines (unified diff)", diff)
    print("direct-call relocations", len(relocs))
    for r in relocs:
        print("  ", re.sub(r"17h[0-9a-f]{16}E", "", r)[:120])
    return 0


if __name__ == "__main__":
    sys.exit(main())
