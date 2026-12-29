#!/usr/bin/env python3
# Build scan.rs, and one variant of it, with rustc 1.95.0 (rlib, 6 codegen units, linked into a
# small executable with thin LTO) and diff the normalized disassembly and the unwind record of
# scan_meta against node 115 0x2cfa3f0. Run from the repository root. The output is offline.log.
import difflib
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

D = Path("research/work-items/RE-007-i3920-l1map-scan-collect-partial")
BIN = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2CFA3F0, 0x2CFA624
FLAGS = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=6"]
HEX4 = "0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f]+"
BRANCH = "^(j[a-z]+|call) +[0-9a-f]+"
SYMREF = "\x3c[^\x3e]*\x3e"
LINE = "^ *[0-9a-f]+:\t(.*)$"
INL = "    " + chr(35) + "[inline]\n    "
PAD = "    "


def run(cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def norm(text):
    out = []
    for line in text.splitlines():
        m = re.match(LINE, line)
        if not m:
            continue
        s = re.sub(SYMREF, "", m.group(1)).split(chr(35))[0]
        s = re.sub(HEX4, "A", s)
        b = re.match(BRANCH, s)
        if b:
            s = b.group(1) + " L"
        out.append(s.rstrip())
    return out


def dis(path, a, b):
    return norm(run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel",
                     "--start-address=" + hex(a), "--stop-address=" + hex(b), str(path)]))


def build(text, show):
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "scan.rs").write_text(text, encoding="utf-8")
        (t / "m.rs").write_text("fn main() { std::process::exit(p::keep() as i32); }\n", encoding="utf-8")
        run(["rustc", "+1.95.0"] + FLAGS + ["--crate-type=rlib", "--crate-name=p",
             str(t / "scan.rs"), "-o", str(t / "libp.rlib")])
        run(["rustc", "+1.95.0"] + FLAGS + ["--crate-type=bin", "--crate-name=m", "-Clto=thin",
             "--extern", "p=" + str(t / "libp.rlib"), "-L", str(t), str(t / "m.rs"),
             "-o", str(t / "m"), "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"])
        row = [l.split() for l in run(["nm", "-S", str(t / "m")]).splitlines() if l.endswith(" scan_meta")][0]
        a, n = int(row[0], 16), int(row[1], 16)
        print("mine: scan_meta size", n, "B; target", END - START, "B")
        mine = dis(t / "m", a, a + n)
        tgt = dis(BIN, START, END)
        diff = [l for l in difflib.unified_diff(tgt, mine, "target", "mine", n=0, lineterm="")
                if l[:1] in "+-" and l[:3] not in ["+++", "---"]]
        print("target", len(tgt), "insns; mine", len(mine), "insns;", len(diff), "differing normalized lines")
        for l in diff[:show]:
            print("  " + l)
        if len(diff) > show:
            print("  ...", len(diff) - show, "more")
        print("unwind record (tools/unwind_compare_115.py):")
        r = subprocess.run([sys.executable, "tools/unwind_compare_115.py", str(t / "m"), "scan_meta", hex(START)],
                           capture_output=True, text=True)
        for l in r.stdout.splitlines():
            print("  " + l)


def main():
    digest = hashlib.sha256(BIN.read_bytes()).hexdigest()
    print("target sha256", digest, "OK" if digest == SHA else "MISMATCH")
    print(run(["rustc", "+1.95.0", "-V"]).strip())
    print("flags:", " ".join(FLAGS), "(rlib p) + bin m -Clto=thin")
    base = (D / "scan.rs").read_text(encoding="utf-8")
    variant = (base.replace(INL + "fn size_hint", PAD + "fn size_hint")
               .replace(PAD + "pub fn iter(&self)", INL + "pub fn iter(&self)"))
    assert variant != base and variant.count(chr(35) + "[inline]") == base.count(chr(35) + "[inline]")
    print("== source: scan.rs")
    build(base, 100)
    print("== source: scan.rs with inline on L1Map::iter and no attribute on Iter::size_hint")
    build(variant, 80)
    return 0


if __name__ == "__main__":
    sys.exit(main())
