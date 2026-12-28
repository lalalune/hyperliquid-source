import re, subprocess, sys
NODE = "artifacts/node/115/hl-node"
def dis(path, start=None, stop=None, sym=None):
    args = ["objdump", "-d", "--no-show-raw-insn", "-M", "intel", ]
    if sym:
        args += ["--disassemble=" + sym]
    else:
        args += ["--start-address=" + start, "--stop-address=" + stop]
    out = subprocess.run(args + [path], capture_output=True, text=True, check=True).stdout
    lines = []
    for ln in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)", ln)
        if not m:
            continue
        ins = re.sub(r"\s+<.*", "", m.group(2))
        ins = re.sub(r"rip\+0x[0-9a-f]+", "rip+X", ins)
        ins = re.sub(r"\s*\# .*", "", ins)
        ins = re.sub(r"^(call|j[a-z]+)\s+[0-9a-f]+$", r"\1 T", ins)
        lines.append(ins.strip())
    return lines
def find_sym(binp, sub):
    out = subprocess.run(["nm", binp], capture_output=True, text=True, check=True).stdout
    c = [l.split()[2] for l in out.splitlines() if sub in l and " t " in l.lower()]
    return c
if __name__ == "__main__":
    a = dis(NODE, sys.argv[1], sys.argv[2])
    syms = find_sym(sys.argv[3], sys.argv[4])
    b = dis(sys.argv[3], sym=syms[0])
    open("/tmp/a.txt","w").write("\n".join(a)+"\n"); open("/tmp/b.txt","w").write("\n".join(b)+"\n")
    print(syms[0], len(a), len(b))
    subprocess.run(["diff", "/tmp/a.txt", "/tmp/b.txt"])
