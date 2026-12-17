"""Find registered EVM-lane windows that share one compiled body but call differently named functions of other sizes."""
import functools, json, re, struct, sys
from collections import defaultdict
from tables import ROOT, Image, registry


def short(row):
    s = re.sub(r" ?\(0x[0-9a-f]+\)|\[[0-9a-f]{16}\]", "", str(row.get("label")))
    return re.sub(r"17h[0-9a-f]{16}E.*", "", s[s.find("_ZN"):]) if "_ZN" in s else s


@functools.lru_cache(None)
def load(path):
    return json.loads((ROOT / path).read_text())


def targets(img, row):
    """(field offset, function reached) for each PC-relative field whose value is a function start."""
    r = row.get("relocations")
    if isinstance(r, dict):
        x = load(r["path"])
        for k in r["pointer"]:
            x = x[k]
        r = x
    out = []
    for f in r or []:
        if isinstance(f, dict) and f.get("type") in (2, 4, 9, 41, 42):
            at = row["start"] + f["offset"]
            v = at + struct.unpack_from("<i", img.b, img.offset(at))[0] - f.get("addend", -4)
            v = img.rel.get(v, v) if f["type"] >= 9 else v
            if v in img.fde:
                out.append((f["offset"], v))
    return out


def conflicts(img, reg):
    groups = defaultdict(list)
    for row in reg.values():
        lane = row.get("component") == "evm" or re.search("revm|alloy|ruint", str(row.get("label")))
        body = (row.get("source") or {}).get("body_sha256")
        if lane and body:
            groups[body].append(row)
    shared, out = [g for g in groups.values() if len(g) > 1], []
    for rows in shared:
        fields = defaultdict(list)
        for row in rows:
            for off, v in targets(img, row):
                fields[off].append((row["start"], v))
        for off, hits in fields.items():
            names = set(short(reg[v]) for _, v in hits if v in reg)
            if len(names) > 1 and len(set(img.fde[v] - v for _, v in hits)) > 1:
                out.append((off, [(hex(a), hex(v), img.fde[v] - v, short(reg[v])[-70:] if v in reg else "-") for a, v in hits]))
    return len(shared), out


if __name__ == "__main__":
    n, found = conflicts(Image(), registry())
    print("shared bodies", n, "with conflicting callees", len(found))
    for off, hits in found:
        print("field +%d" % off)
        for h in hits:
            print("   ", *h)
