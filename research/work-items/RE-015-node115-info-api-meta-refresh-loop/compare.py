#!/usr/bin/env python3
"""Compare one node #115 FDE with one rebuilt symbol, instruction by instruction.

Operands that hold RIP-relative displacements and direct call or jump targets are
masked, everything else (opcodes, registers, stack offsets, immediates) is compared.
Prints: <symbol> <node instructions> <rebuilt instructions> diff=<changed lines>.
Usage: compare.py <start> <end> <rebuilt binary> <symbol substring> [diff output]
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
NODE = ROOT / "artifacts/node/115/hl-node"


def dis(path, start=None, stop=None, sym=None):
    args = ["objdump", "-d", "--no-show-raw-insn", "-M", "intel"]
    if sym:
        args.append("--disassemble=" + sym)
    else:
        args += ["--start-address=" + start, "--stop-address=" + stop]
    out = subprocess.run(args + [str(path)], capture_output=True, text=True, check=True).stdout
    lines = []
    for ln in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)", ln)
        if not m:
            continue
        ins = re.sub(r"\s+<.*", "", m.group(2))
        ins = re.sub(r"rip\+0x[0-9a-f]+", "rip+X", ins)
        ins = re.sub(r"\s*# .*", "", ins)
        ins = re.sub(r"^(call|j[a-z]+)\s+[0-9a-f]+$", r"\1 T", ins)
        lines.append(ins.strip())
    return lines


def main():
    start, stop, binary, sub = sys.argv[1:5]
    names = subprocess.run(["nm", binary], capture_output=True, text=True, check=True).stdout
    syms = [l.split()[2] for l in names.splitlines() if sub in l and " t " in l.lower() and "drop_in_place" not in l]
    if len(syms) != 1:
        sys.exit("expected one symbol matching %s, got %r" % (sub, syms))
    a = dis(NODE, start, stop)
    b = dis(binary, sym=syms[0])
    with tempfile.TemporaryDirectory() as tmp:
        pa, pb = Path(tmp, "node.txt"), Path(tmp, "rebuilt.txt")
        pa.write_text("\n".join(a) + "\n", encoding="utf-8")
        pb.write_text("\n".join(b) + "\n", encoding="utf-8")
        diff = subprocess.run(["diff", str(pa), str(pb)], capture_output=True, text=True).stdout
    changed = sum(1 for l in diff.splitlines() if l[:1] in "<>")
    print("%s %d %d diff=%d" % (syms[0], len(a), len(b), changed))
    if len(sys.argv) > 5:
        Path(sys.argv[5]).write_text(diff, encoding="utf-8")


if __name__ == "__main__":
    main()
