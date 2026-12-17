"""Callee list of 0x2c02dd0 and its copy 0x54f2b10, and a scan of all 691-byte FDEs (run from this directory)."""
import re, struct, subprocess, capstone, rebuild as r
d = r.BINARY_PATH.read_bytes(); va, off = r.read_target_text_info(d); F = r.load_fde_map()
t = lambda a, n: d[off + a - va: off + a - va + n]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rel = {}
for line in subprocess.check_output(["readelf", "-rW", str(r.BINARY_PATH)], text=True).splitlines():
    p = line.split()
    if len(p) >= 4 and p[2] in ("R_X86_64_RELATIVE", "R_X86_64_GLOB_DAT"):
        rel[int(p[0], 16)] = p[3] if p[2] == "R_X86_64_RELATIVE" else p[4]
for w in (0x2c02dd0, 0x54f2b10):
    out = []
    for i in md.disasm(t(w, 691), w):
        if i.mnemonic == "call":
            if "rip" in i.op_str:
                g = i.address + i.size + int(i.op_str.split("rip ")[1].rstrip("]").replace(" ", ""), 16)
                out.append("GOT:" + rel.get(g, "?"))
            else:
                out.append(i.op_str)
    print(hex(w), "calls", out)
base = t(0x2c02dd0, 691)
hits = [(hex(a), sum(x == y for x, y in zip(base, t(a, 691)))) for a, e in sorted(F.items()) if e - a == 691]
print("FDEs of 691 B:", len(hits), "with > 500 equal bytes vs 0x2c02dd0:", [h for h in hits if h[1] > 500])
