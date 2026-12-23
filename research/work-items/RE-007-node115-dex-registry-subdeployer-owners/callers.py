import re, struct, glob, json
from elftools.elf.elffile import ELFFile
e = ELFFile(open("artifacts/node/115/hl-node", "rb")); t = e.get_section_by_name(".text"); T0 = t["sh_addr"]; TB = t.data()
W = [w for fn in sorted(glob.glob("research/byte-windows/*.json")) for w in json.load(open(fn)).get("windows", []) if w.get("target") == "node115"]
T = {0x2d1b8c0, 0x2f15640, 0x5362880}
for m in re.finditer(rb"[\xe8\xe9]", TB[:-4]):
    i = m.start(); x = T0 + i + 5 + struct.unpack_from("<i", TB, i + 1)[0]
    if x in T:
        a = T0 + i
        h = [w for w in W if w["start"] <= a < w["end"]]
        print("%#x <- %#x in %s" % (x, a, "; ".join("%#x %s/%s %s" % (w["start"], w["component"], w.get("dependency", ""), w["label"][:60]) for w in h) or "unregistered"))
