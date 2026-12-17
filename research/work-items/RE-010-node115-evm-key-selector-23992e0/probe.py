"""RE-010 (issue 3924): EVM key selector 0x23992e0 (twins 0x58c1900, 0x58c1ac0), 438 B each. PARTIAL probe.

Builds ext.rs (rlib, 1 CGU) and main.rs (bin, 16 CGUs, thin LTO, --emit=obj) with rustc 1.95.0, takes the
evm_keys symbol body and compares its instruction stream with each #115 copy after masking only
relocation-dependent operands (rip displacements, call/jmp destinations). Prints sizes, instruction counts and the
unified diff. Target bytes are read only for comparison; nothing is written into the rebuilt body.
"""
import difflib
import glob
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SIZE = 438
COPIES = [0x23992E0, 0x58C1900, 0x58C1AC0]
FL = ["+1.95.0", "--target", "x86_64-unknown-linux-gnu", "-Copt-level=3", "-Coverflow-checks=yes", "--edition",
      "2021", "-Awarnings"]
MASK = re.compile(r"rip\+0x[0-9a-f]+\]|0x[0-9a-f]{5,}|[0-9a-f]{5,}|<[^>]*>|\s*#.*")
BRANCH = re.compile(r"^(call|jmp|j[a-z]+) +(0x[0-9a-f]+|X)$")


def target(va):
    with open(NODE, "rb") as h:
        e = ELFFile(h)
        for seg in e.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
                h.seek(seg["p_offset"] + va - seg["p_vaddr"])
                return h.read(SIZE)
    raise SystemExit("unmapped")


def dis(blob, folder):
    path = Path(folder) / "body.bin"
    path.write_bytes(blob)
    text = subprocess.run(["objdump", "-D", "-b", "binary", "-mi386:x86-64", "-Mintel", "--no-show-raw-insn",
                           str(path)], capture_output=True, text=True, check=True).stdout
    out = []
    for line in text.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)", line)
        if m:
            ins = re.sub(r"\s+", " ", MASK.sub("X", m.group(2)).strip())
            out.append(BRANCH.sub(lambda k: k.group(1) + " L", ins))
    return out


def build(folder):
    for name in ("main.rs", "ext.rs"):
        (Path(folder) / name).write_bytes((HERE / name).read_bytes())
    subprocess.run(["rustc", *FL, "--crate-name", "ext", "--crate-type", "rlib", "-Ccodegen-units=1",
                    "--emit=link=libext.rlib", "ext.rs"], cwd=folder, check=True)
    subprocess.run(["rustc", *FL, "--crate-name", "evm", "--crate-type", "bin", "--emit=obj", "-Ccodegen-units=16",
                    "-Clto=thin", "--extern", "ext=libext.rlib", "main.rs"], cwd=folder, check=True)
    found = []
    for fn in sorted(glob.glob(os.path.join(folder, "evm.evm.*.o"))):
        with open(fn, "rb") as h:
            e = ELFFile(h)
            for sym in e.get_section_by_name(".symtab").iter_symbols():
                if "8evm_keys" in sym.name and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                    d = e.get_section(sym["st_shndx"]).data()
                    found.append(d[sym["st_value"]: sym["st_value"] + sym["st_size"]])
    if len(found) != 1:
        raise SystemExit("FAIL: expected one evm_keys body, got %d" % len(found))
    return found[0]


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        body = build(folder)
        rebuilt = dis(body, folder)
        print("rebuilt evm_keys: %d B, %d instructions" % (len(body), len(rebuilt)))
        for va in COPIES:
            tgt = dis(target(va), folder)
            sm = difflib.SequenceMatcher(None, tgt, rebuilt, autojunk=False)
            same = sum(b.size for b in sm.get_matching_blocks())
            diff = list(difflib.unified_diff(tgt, rebuilt, "target", "rebuilt", n=0, lineterm=""))
            hunks = sum(1 for line in diff if line.startswith("@@"))
            print("%#x: target %d B, %d instructions; %d/%d instructions equal (masked); %d diff hunks"
                  % (va, SIZE, len(tgt), same, len(tgt), hunks))
            if va == COPIES[0] or "-v" in sys.argv:
                print("\n".join(diff[2:]))


if __name__ == "__main__":
    main()
