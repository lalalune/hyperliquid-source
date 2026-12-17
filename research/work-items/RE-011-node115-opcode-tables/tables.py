"""Name every handler in the five revm opcode tables of node 115 (ELF read only; no disassembly needed)."""
import glob, hashlib, json, struct, sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLES = (0x6441210, 0x6441F00, 0x6485EF8, 0x6486C60, 0x649EEA0)


class Image:
    def __init__(self, path=NODE):
        self.b = b = Path(path).read_bytes()
        if hashlib.sha256(b).hexdigest() != SHA:
            raise ValueError("not node 115")
        off = struct.unpack_from("<Q", b, 40)[0]
        n, si = struct.unpack_from("<HH", b, 60)
        raw = [struct.unpack_from("<IIQQQQIIQQ", b, off + 64 * i) for i in range(n)]
        sec = dict((b[raw[si][4] + s[0]:b.index(b"\0", raw[si][4] + s[0])].decode(), (s[3], s[4], s[5])) for s in raw)
        self.sec = sec
        _, off, size = sec[".rela.dyn"]
        self.rel = dict()
        for i in range(off, off + size, 24):
            a, info, add = struct.unpack_from("<QQq", b, i)
            if info & 0xFFFFFFFF == 8:
                self.rel[a] = add
        va, off, size = sec[".eh_frame"]
        p, self.fde = off, dict()
        while p < off + size:
            ln, cid = struct.unpack_from("<II", b, p)
            if ln and cid:
                pc = struct.unpack_from("<i", b, p + 8)[0] + va + p + 8 - off
                self.fde[pc] = pc + struct.unpack_from("<I", b, p + 12)[0]
            p += 4 + ln

    def offset(self, va):
        for start, off, size in self.sec.values():
            if start and start <= va < start + size:
                return va - start + off
        raise KeyError(hex(va))


def opcodes(path=PACKET / "opcodes.tsv"):
    out = dict()
    for line in path.read_text().splitlines()[1:]:
        op, name, handler = line.split("\t")
        out[int(op, 16)] = (name, handler)
    return out


def check(img, base, ops):
    """The table facts that tie a run of 256 pointers to the source table."""
    slots = [img.rel.get(base + 8 * i) for i in range(256)]
    default, count = Counter(slots).most_common(1)[0]
    undefined = set(i for i in range(256) if slots[i] == default)
    defined = [slots[i] for i in sorted(ops)]
    return dict(table=hex(base), default=hex(default or 0), default_slots=count,
                undefined_slots_equal_source=undefined == set(range(256)) - set(ops),
                distinct_defined=len(set(defined)), complete_functions=sum(s in img.fde for s in set(slots)),
                distinct=len(set(slots)), slots=slots)


def handlers(img, ops):
    """(opcode, name, source handler, address, end) once per distinct handler."""
    out = dict()
    for base in TABLES:
        for op, (name, handler) in ops.items():
            a = img.rel[base + 8 * op]
            out.setdefault(a, (op, name, handler, a, img.fde[a]))
    return sorted(out.values())


def registry():
    w = []
    for p in [ROOT / "research/byte-windows.json"] + [Path(p) for p in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json")))]:
        w += [x for x in json.loads(p.read_text()).get("windows", []) if x.get("target") == "node115"]
    return dict((x["start"], x) for x in w)


def label_check(rows, reg, ops):
    """Registered labels with a mangled name of the source module: how many agree, and which do not."""
    by_module = dict()
    for _, h in ops.values():
        m, _, f = h.partition("::")
        by_module.setdefault(m, set()).add(f.split("::")[0].split("<")[0])
    agree, bad = 0, []
    for op, name, h, a, _ in rows:
        m, _, f = h.partition("::")
        f = f.split("::")[0].split("<")[0]
        label = str(reg[a].get("label")) if a in reg else ""
        tail = label.rsplit("%d%s" % (len(m), m), 1)
        if len(tail) == 2 and " slot" not in label:
            named = [x for x in by_module[m] if tail[1].startswith("%d%s17h" % (len(x), x))]
            agree += named == [f]
            if named and named != [f]:
                bad.append((hex(a), name, named[0]))
    return agree, bad


def main():
    img, ops = Image(), opcodes()
    for base in TABLES:
        r = check(img, base, ops)
        r.pop("slots")
        print(" ".join("%s=%s" % x for x in r.items()))
    rows = handlers(img, ops)
    print("distinct handlers", len(rows), "bytes", sum(r[4] - r[3] for r in rows))
    if "--registry" in sys.argv:
        reg = registry()
        left = [r for r in rows if r[3] not in reg]
        print("compared", len(rows) - len(left), "not compared", len(left), "bytes", sum(r[4] - r[3] for r in left))
        print("registered mangled labels: agree %d, differ %s" % label_check(rows, reg, ops))
        for op, name, h, a, e in left:
            print("  0x%02x %-14s %-34s %#x..%#x %5d" % (op, name, h, a, e, e - a))


if __name__ == "__main__":
    sys.exit(main())
