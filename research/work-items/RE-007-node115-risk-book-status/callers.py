"""List rel32 call/jmp sites (FDE-attributed) and RELATIVE data pointers that reach each address in node #115."""
import sys, subprocess, re, bisect
BIN = "artifacts/node/115/hl-node"
tx = [l for l in subprocess.run(["readelf", "-SW", BIN], capture_output=True, text=True, check=True).stdout.splitlines() if " .text " in l][0].split()
i = tx.index(".text"); va, off, size = int(tx[i+2], 16), int(tx[i+3], 16), int(tx[i+4], 16)
data = open(BIN, "rb").read()[off:off+size]
RELA = [l for l in subprocess.run(["readelf", "-rW", BIN], capture_output=True, text=True, check=True).stdout.splitlines() if "RELATIVE" in l]
fdes = []
for l in open("work/index/node-115-fde.tsv"):
    p = l.split("\t")
    if p[0].startswith("0x"):
        fdes.append((int(p[0], 16), int(p[1], 16)))
fdes.sort(); starts = [a for a, b in fdes]
for tgt in [int(x, 16) for x in sys.argv[1:]]:
    hits = []
    for m in re.finditer(b"[\xe8\xe9]", data):
        k = m.start()
        if k + 5 > len(data): break
        d = int.from_bytes(data[k+1:k+5], "little", signed=True)
        if va + k + 5 + d == tgt:
            j = bisect.bisect_right(starts, va + k) - 1
            hits.append((hex(va + k), hex(fdes[j][0]), fdes[j][1] - fdes[j][0]))
    print(hex(tgt), "call/jmp rel32 sites", len(hits), hits[:40])
    refs = [l.split()[0] for l in RELA if l.split()[-1] == f"{tgt:x}"]
    print(hex(tgt), "R_X86_64_RELATIVE pointers", len(refs), refs[:20])
    for slot in [int(r, 16) for r in refs]:
        ind = []
        for m in re.finditer(b"\xff[\x15\x25]", data):
            k = m.start()
            d = int.from_bytes(data[k+2:k+6], "little", signed=True)
            if va + k + 6 + d == slot:
                j = bisect.bisect_right(starts, va + k) - 1
                ind.append((hex(va + k), hex(fdes[j][0]), fdes[j][1] - fdes[j][0]))
        print(hex(tgt), f"indirect call/jmp [rip] via {slot:#x}", len(ind), ind[:40])
