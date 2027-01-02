import json, sys, bisect, numpy as np
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


f = open("artifacts/node/115/hl-node", "rb"); elf = ELFFile(f)
t = elf.get_section_by_name(".text"); va0 = t["sh_addr"]; f.seek(t["sh_offset"]); buf = np.frombuffer(f.read(t["sh_size"]), dtype=np.uint8)
d = buf[:len(buf) // 4 * 4]
v = np.zeros(len(buf) - 3, dtype=np.int64)
v = (buf[:-3].astype(np.int64) | (buf[1:-2].astype(np.int64) << 8) | (buf[2:-1].astype(np.int64) << 16) | (buf[3:].astype(np.int64) << 24))
v = np.where(v >= 2**31, v - 2**32, v)
tgt = va0 + np.arange(len(v)) + 4 + v
cands = [int(l.split()[0], 16) for l in open(sys.argv[1]) if l.startswith("0x")]
cat = json.load(open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_265_0004)
ws = sorted((w["start"], w["end"], w["component"], w.get("dependency") or "", w["id"]) for w in list(cat["windows"]) + list(cat["extent_mismatches"]))
st = [w[0] for w in ws]
def win(a):
    i = bisect.bisect_right(st, a) - 1
    return ws[i] if i >= 0 and ws[i][0] <= a < ws[i][1] else None
for c in cands:
    hits = np.nonzero(tgt == c)[0]
    rs = []
    for h in hits:
        a = va0 + int(h); w = win(a)
        rs.append("%x:%s" % (a, (w[2] + ("/" + w[3] if w[3] else "")) if w else "unreg"))
    print("0x%x\t%d\t%s" % (c, len(rs), " ".join(rs)))
