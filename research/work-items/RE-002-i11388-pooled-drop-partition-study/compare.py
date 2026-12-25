#!/usr/bin/env python3
"""Compare rebuilt drop_in_place::<Pooled<PoolClient<Body>>> copies with node #115 0x2a9a390.

compare.py <target/release/deps>   report every post-LTO copy in the harness objects
compare.py --self-test              negative controls (no build needed)

Static only. The #115 ELF is read and disassembled with GNU objdump; it is never executed.
Instructions are compared after masking direct branch/call targets, other bare hex numbers
of 3+ digits and RIP displacements; stack offsets, registers and mnemonics are kept.
"""
import argparse
import difflib
import glob
import hashlib
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/fde_extents.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2a9a390, 0x2a9a9d0
GLUE = r"\.text\._ZN4core3ptr120drop_in_place\$LT\$hyper\.\.client\.\.pool\.\.Pooled\$LT\$hyper\.\.client\.\.client\.\.PoolClient\$LT\$hyper\.\.body\.\.body\.\.Body\$GT\$\$GT\$\$GT\$\S*"
OTHERS = {
    "Drop::drop": r"\.text\._ZN78_\$LT\$hyper\.\.client\.\.pool\.\.Pooled\$LT\$T\$GT\$\$u20\$as\$u20\$core\.\.ops\.\.drop\.\.Drop\$GT\$4drop\S*",
    "PoolInner::put": r"\.text\._ZN5hyper6client4pool18PoolInner\$LT\$T\$GT\$3put\S*",
    "key clone shim": r"\.text\._ZN4core5clone5Clone5clone17\S*",
}


def norm(line):
    line = line.split("#")[0].split("<")[0]
    line = re.sub(r"^((?:j[a-z]+|call)\s+)([0-9a-f]+)\s*$", r"\1A", line.strip())
    line = re.sub(r"\b[0-9a-f]{3,}\b", "A", line)
    return re.sub(r"-?0x[0-9a-f]+\(%rip\)", "X(%rip)", line).strip()


def instructions(text):
    return [l.split("\t", 1)[1] for l in text.splitlines() if re.match(r"^ +[0-9a-f]+:\t", l)]


def target_instructions(data):
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise SystemExit("target SHA-256 mismatch")
    fdes = dict((f["start"], f["end"]) for f in fde_extents(data)[1] if f["section"] == ".text")
    if fdes.get(START) != END:
        raise SystemExit("0x%x..0x%x is not an exact .eh_frame FDE" % (START, END))
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % START,
                          "--stop-address=%#x" % END, str(TARGET)], capture_output=True, text=True, check=True).stdout
    return [norm(i) for i in instructions(out)]


def sections(obj):
    out = subprocess.run(["readelf", "-SW", obj], capture_output=True, text=True).stdout
    rows = []
    for line in out.splitlines():
        m = re.search(r"\]\s+(\S+)\s+PROGBITS\s+[0-9a-f]+\s+[0-9a-f]+\s+([0-9a-f]+)", line)
        if m:
            rows.append((m.group(1), int(m.group(2), 16)))
    return rows


def body(obj, sec):
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-j", sec, obj], capture_output=True, text=True,
                         check=True).stdout
    return [norm(i) for i in instructions(out)]


def diff(t, h):
    sm = difflib.SequenceMatcher(None, t, h, autojunk=False)
    return sm, [op for op in sm.get_opcodes() if op[0] != "equal"]


def report(deps):
    t = target_instructions(TARGET.read_bytes())
    objs = [o for o in sorted(glob.glob(str(deps) + "/hl_hf_probe-*.rcgu.o")) if open(o, "rb").read(4) == b"\x7fELF"]
    copies = 0
    for o in objs:
        mod = Path(o).name.split(".")[1][:12] if ".pc-" not in o else Path(o).name.split(".")[2][:12]
        for sec, size in sections(o):
            for label, pat in OTHERS.items():
                if re.fullmatch(pat, sec):
                    print("  %-15s %5d B  module %s" % (label, size, mod))
            if re.fullmatch(GLUE, sec):
                copies += 1
                h = body(o, sec)
                sm, ops = diff(t, h)
                eq = sum(b.size for b in sm.get_matching_blocks())
                print("  glue copy       %5d B  module %s  instructions %d (target %d)  equal %d  ratio %.4f  "
                      "normalized-identical %s  differing regions %d" % (size, mod, len(h), len(t), eq, sm.ratio(),
                                                                   not ops, len(ops)))
                for op, a, b, c, d in ops:
                    print("     %s t[%d:%d] %s | h[%d:%d] %s" % (op, a, b, t[a:b][:3], c, d, h[c:d][:3]))
    print("  copies of the drop glue: %d" % copies)


def self_test():
    global START
    data = bytearray(TARGET.read_bytes())
    t = target_instructions(bytes(data))
    sm, ops = diff(t, t)
    assert not ops and len(t) == 362, "self comparison"
    bad = bytearray(data)
    bad[0x1000] ^= 1  # any changed byte must fail authentication
    try:
        target_instructions(bytes(bad))
        raise AssertionError("tampered target accepted")
    except SystemExit:
        pass
    keep, START = START, START + 0x10
    try:
        target_instructions(bytes(data))
        raise AssertionError("non-FDE start accepted")
    except SystemExit:
        pass
    finally:
        START = keep
    for i in (0, 100, 361):  # one changed or missing instruction must be reported
        h = list(t)
        h[i] = "ud2"
        assert diff(t, h)[1], i
        assert diff(t, t[:i] + t[i + 1:])[1], i
    print("self-test: 362 target instructions; tampered target, shifted start, 3 substitutions and 3 deletions rejected")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("deps", nargs="?", type=Path)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test or not a.deps:
        self_test()
    else:
        report(a.deps)
