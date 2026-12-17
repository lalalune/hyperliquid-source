"""Callee list of 0x38b4700 and a scan of all 824-byte FDEs (run from this directory)."""
import re, struct, subprocess, capstone, rebuild as r
d = r.BINARY_PATH.read_bytes(); va, off = r.read_target_text_info(d); F = r.load_fde_map()
t = lambda a, n: d[off + a - va: off + a - va + n]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rel = {}
for line in subprocess.check_output(["readelf", "-rW", str(r.BINARY_PATH)], text=True).splitlines():
    p = line.split()
    if len(p) >= 4 and p[2] in ("R_X86_64_RELATIVE", "R_X86_64_GLOB_DAT"):
        rel[int(p[0], 16)] = p[3] if p[2] == "R_X86_64_RELATIVE" else p[4]
for w in (0x38b4700,):
    out = []
    for i in md.disasm(t(w, 824), w):
        if i.mnemonic == "call":
            if "rip" in i.op_str:
                g = i.address + i.size + int(i.op_str.split("rip ")[1].rstrip("]").replace(" ", ""), 16)
                out.append("GOT:" + rel.get(g, "?"))
            else:
                out.append(i.op_str)
    print(hex(w), "calls", out)
base = t(0x38b4700, 824)
hits = [(hex(a), sum(x == y for x, y in zip(base, t(a, 824)))) for a, e in sorted(F.items()) if e - a == 824]
print("FDEs of 824 B:", len(hits), "with > 400 equal bytes vs 0x38b4700:", [h for h in hits if h[1] > 400])
