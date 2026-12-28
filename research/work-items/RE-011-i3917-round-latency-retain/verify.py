#!/usr/bin/env python3
"""Compare the retain probe with #115 0x514ef40: the called functions in order, and how far the bodies are apart.

This is not a match and registers nothing. Run from the repository root:
  python3 -B research/work-items/RE-011-i3917-round-latency-retain/verify.py [target directory]
"""
from pathlib import Path
import difflib
import hashlib
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = ["tools", str(HERE.parent / "RE-002-node115-data-objects")]
from byte_progress import load_registry  # noqa: E402
import scan  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = "artifacts/node/115/hl-node"
START, END = 0x514EF40, 0x51506D0
# Callees in the order of the node's instructions; None is a drop call through the vtable of a row.
SAME = {
    "NaiveTime22overflowing_add_signed": 0x162A9A0, "NaiveDate8add_days": 0x16290D0,
    "clone13clone_subtree": 0x521B4D0, "NaiveDateTime21signed_duration_since": 0x162A290, "memcmp": None,
    "VecDeque$LT$T$C$A$GT$16binary_search_by": 0x57F8090, "L1Map$LT$K$C$V$GT$5entry": 0x4DCB0D0,
    "rounds9log_entry": 0x4DA6AB0, "rounds3Log5write": 0x4E3B880, "TimedEma7observe": 0x5A72580,
}


def body(path, *args):
    out = subprocess.run(["objdump", "-dr", "--no-show-raw-insn", *args, str(path)], capture_output=True, text=True, check=True).stdout
    return [m[2] for m in re.finditer(r"^\s*([0-9a-f]+):\s(.*)$", out, re.M)]


def calls(lines, node=None):
    found = []
    for i, line in enumerate(lines):
        if not re.match(r"call\s", line):
            continue
        if node is None:
            m = re.match(r"\s*R_X86_64_\w+\s+(\S+)-0x4", lines[i + 1]) if i + 1 < len(lines) else None
            found.append(m[1] if m else "")
        else:
            m = re.search(r"# ([0-9a-f]+)", line)
            f = re.match(r"call\s+([0-9a-f]+)", line)
            found.append(node[int(m[1], 16)][2] if m and int(m[1], 16) in node else int(f[1], 16) if f else 0)
    return found


def shape(lines):
    out = []
    for line in lines:
        if re.match(r"\s*R_X86", line):
            continue
        t = re.sub(r"\s*(#|<).*", "", line)
        t = re.sub(r"-?0x[0-9a-f]+\(%rip\)", "X(%rip)", t)
        out.append(re.sub(r"\s+", " ", re.sub(r"^((?:j\w+|call)\s+)[0-9a-f]+$", r"\1L", t.strip())))
    return [t for t in out if not re.match(r"(data16 |cs )*(nop|xchg %ax,%ax)", t)]


def main():
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "work/round-latency-retain")
    assert hashlib.sha256(Path(NODE).read_bytes()).hexdigest() == SHA
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release", "--bin", "round-scan",
                    "--manifest-path", str(HERE / "Cargo.toml"), "--target-dir", str(target), "--", "-Csave-temps",
                    "-Cllvm-args=-import-instr-limit=100", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"],
                   check=True, stderr=subprocess.DEVNULL)
    hit = []
    for obj in (target / "release/deps").glob("round_scan*.rcgu.o"):
        for line in subprocess.run(["readelf", "-sW", obj], capture_output=True, text=True, check=True).stdout.splitlines():
            f = line.split()
            if len(f) > 7 and f[3] == "FUNC" and re.search(r"btree\.\.map\.\.ExtractIf.*4next17h", f[7]):
                hit.append((obj, f[7], int(f[2])))
    (obj, symbol, size), = hit
    mine = body(obj, "--disassemble=" + symbol)
    node = body(NODE, f"--start-address={START}", f"--stop-address={END}")
    rel = scan.Node().relocations()
    a, b = calls(mine), calls(node, rel)
    head = next(i for i, x in enumerate(b) if x == SAME["rounds3Log5write"]) + 2
    assert len(a[:head]) == len(b[:head]) == head
    for i, (x, y) in enumerate(zip(a[:head], b[:head])):
        key = [k for k in SAME if k in x]
        if x == "":
            assert y == 0, (i, x, y)       # through a register
        else:
            assert len(key) == 1 and (SAME[key[0]] in (None, y)), (i, x, y and hex(y))
    print(f"the first {head} calls agree in order and target")
    count = lambda names, part: sum(part in n for n in names)
    print("calls of the two binary searches, observe:", count(a, "binary_search_by"), b.count(0x57F8090),
          count(a, "TimedEma7observe"), b.count(0x5A72580))
    assert count(a, "binary_search_by") == b.count(0x57F8090) == 2 and count(a, "TimedEma7observe") == b.count(0x5A72580) == 2
    p, q = shape(mine), shape(node)
    same = sum(m.size for m in difflib.SequenceMatcher(None, p, q, autojunk=False).get_matching_blocks())
    print(f"size {size} against {END - START}; {len(p)} and {len(q)} instructions without padding, {same} in common")
    assert size != END - START, "the sizes agree now: compare the bytes and register a window"
    open_ = [w for w in load_registry(Path("."))["windows"] if w["target"] == "node115" and w["start"] == START]
    print("window at 0x514ef40:", open_[0]["id"] if open_ else "none, the function stays open")


if __name__ == "__main__":
    main()
