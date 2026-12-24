"""insdiff.py DEPSDIR [--diff]: instruction-sequence comparison of the rebuilt vault_address with #115 0x46dba10..0x46dbb9f.

Intel syntax via GNU objdump; branch/call targets and RIP-relative displacements are masked. Reads the
post-ThinLTO objects (those with a thin-lto-after-pm.bc beside them). Run from the repository root.
"""
import difflib, glob, os, re, subprocess, sys
START, SIZE, SYM = 0x46DBA10, 399, "i3925ca13vault_address"
def norm(lines):
    out = []
    for l in lines:
        m = re.match(r"\s*[0-9a-f]+:\s+(.*)", l)
        if not m or re.match(r"R_X86_64", m.group(1)):
            continue
        s = re.sub(r"#.*|<[^>]*>", "", m.group(1))
        s = re.sub(r"\b(call|j\w+)\s+[0-9a-f]+", r"\1 X", s)
        out.append(re.sub(r"rip\+0x[0-9a-f]+", "rip+X", s).strip())
    return out
dis = lambda *a: subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", *a], capture_output=True, text=True, check=True).stdout
t = norm(dis("--start-address=%#x" % START, "--stop-address=%#x" % (START + SIZE), "artifacts/node/115/hl-node").splitlines())
mine = []
for o in sorted(glob.glob(sys.argv[1] + "/*.rcgu.o")):
    if not os.path.exists(o[:-1] + "thin-lto-after-pm.bc"):
        continue
    for name, body in re.findall(r"\n[0-9a-f]+ <([^>]*)>:\n(.*?)(?=\n\n|\Z)", dis(o), re.S):
        if SYM in name:
            mine = norm(body.splitlines())
if not mine:
    sys.exit("rebuilt function not found")
sm = difflib.SequenceMatcher(None, t, mine, autojunk=False)
print("target %d instructions; rebuild %d; equal in sequence %d" % (len(t), len(mine), sum(b.size for b in sm.get_matching_blocks())))
if "--diff" in sys.argv:
    print("\n".join(difflib.unified_diff(t, mine, "target", "rebuild", lineterm="", n=1)))
