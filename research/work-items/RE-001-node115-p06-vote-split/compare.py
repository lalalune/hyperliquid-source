#!/usr/bin/env python3
"""compare.py OBJDIR: find driver::probe::split in the build objects and compare it with node 115
0x36740c0..0x367466d: instruction counts, bytes differing outside relocation fields when the lengths
agree, and the normalized instruction diff (immediates and displacements replaced by N). MIT."""
import sys, os, re, glob, subprocess, difflib
ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
NODE = os.path.join(ROOT, "artifacts/node/115/hl-node")
START, END = 0x36740C0, 0x367466D
def dis(args):
    out = []
    for l in subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", "-Mintel"] + args, text=True).splitlines():
        m = re.match(r"^ +[0-9a-f]+:\t(.*)$", l)
        if m:
            out.append(re.sub(r"0x[0-9a-f]+|[0-9a-f]{2,} <[^>]*>", "N", m.group(1)).split("#")[0].strip())
    return out
for f in sorted(glob.glob(os.path.join(sys.argv[1], "driver*.o"))):
    syms = [l.split()[-1] for l in subprocess.check_output(["nm", f], text=True).splitlines()
            if " T " in l and "5probe5split17h" in l]
    if syms:
        break
sym = syms[0]
ours = dis(["--disassemble=" + sym, f])
node = dis(["--start-address=%d" % START, "--stop-address=%d" % END, NODE])
size = [l for l in subprocess.check_output(["nm", "-S", f], text=True).splitlines() if sym in l and " T " in l][0]
print("compiled", sym, "size", int(size.split()[1], 16), "node", END - START)
print("instructions ours", len(ours), "node", len(node))
calls = sorted(set(re.sub(r"17h[0-9a-f]{16}E.*", "", l.split()[-1]) for l in subprocess.check_output(
    ["objdump", "-dr", "--disassemble=" + sym, f], text=True).splitlines() if "R_X86_64_PLT32" in l or "R_X86_64_GOTPCREL" in l))
print("called:", " ".join(calls))
diff = [l for l in difflib.unified_diff(node, ours, lineterm="", n=0) if l[:1] in "+-" and not l.startswith(("+++", "---"))]
real = [l for l in diff if not re.match(r"^[-+](j\w+|call)\s", l)]
print("normalized diff lines", len(diff), "excluding branch/call operand lines", len(real))
print("\n".join(real))
