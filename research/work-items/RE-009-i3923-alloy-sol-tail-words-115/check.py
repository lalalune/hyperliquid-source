"""Register the #115 alloy-sol-types 1.6.1 tuple tail_words count at 0x37be710..0x37be78e (issue #3923).

Static only: the pinned ELF is read as data. The compiled body is the probe::count section that
research/work-items/RE-002-node115-dep-vendored-crates-alloy-sol-types-proof/build.sh builds with rustc 1.95.0
(stored there as rebuilt.hex). With --object PATH the fresh object is read too, and its section bytes and
relocations must equal rebuilt.hex and records.json. --write rewrites records.json from --object.
"""
import hashlib, json, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PROOF = "research/work-items/RE-002-node115-dep-vendored-crates-alloy-sol-types-proof/rebuilt.hex"
START, END = 0x37be710, 0x37be78e
KIND = {"R_X86_64_PC32": 2, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 9}
GOT_SLOT, ADD_OVERFLOW = 0x64df520, 0x1681da0
EXPECT = [(0x5a, 2, ("src/abi/token.rs", 702, 1)), (0x60, 9, "panic_const_add_overflow"),
          (0x67, 2, ("src/utils.rs", 28, 5)), (0x6d, 9, "panic_const_add_overflow"),
          (0x74, 2, ("src/abi/token.rs", 90, 9)), (0x7a, 9, "panic_const_add_overflow")]
PREFIX = b"/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-sol-types/"


class Image:
    def __init__(self):
        self.data = ELF.read_bytes()
        if hashlib.sha256(self.data).hexdigest() != SHA:
            raise ValueError("pinned ELF digest")
        self.segs = []
        for l in subprocess.check_output(["readelf", "-lW", str(ELF)], text=True).splitlines():
            p = l.split()
            if p and p[0] == "LOAD":
                self.segs.append((int(p[2], 16), int(p[4], 16), int(p[1], 16)))
        self.relative = {}
        for l in subprocess.check_output(["readelf", "-rW", str(ELF)], text=True).splitlines():
            if "R_X86_64_RELATIVE" in l:
                p = l.split()
                self.relative[int(p[0], 16)] = int(p[-1], 16)

    def read(self, va, n):
        for v, fs, o in self.segs:
            if v <= va and va + n <= v + fs:
                return self.data[va - v + o:va - v + o + n]
        raise ValueError("unmapped %#x" % va)


def measure(image, doc, body):
    """Check one record against #115; return totals. Raises ValueError on any mismatch."""
    (r,) = doc["records"]
    if (r["start"], r["end"]) != (START, END) or len(body) != END - START:
        raise ValueError("extent")
    if hashlib.sha256(body).hexdigest() != r["source_body_sha256"]:
        raise ValueError("source digest")
    t = image.read(START, END - START)
    if hashlib.sha256(t).hexdigest() != r["target_body_sha256"]:
        raise ValueError("target digest")
    rel = r["relocations"]
    if [(x["offset"], x["type"]) for x in rel] != [(o, k) for o, k, _ in EXPECT]:
        raise ValueError("relocation offsets or kinds")
    mask = set()
    for x, (off, kind, want) in zip(rel, EXPECT):
        if x["width"] != 4 or x["addend"] != -4:
            raise ValueError("relocation width or addend")
        mask |= set(range(off, off + 4))
        dest = START + off + 4 + struct.unpack("<i", t[off:off + 4])[0]
        if kind == 9:
            if dest != GOT_SLOT or image.relative.get(GOT_SLOT) != ADD_OVERFLOW:
                raise ValueError("GOT slot")
            continue
        ptr, ln, line, col = struct.unpack("<QQII", image.read(dest, 24))
        path = image.read(image.relative[dest], ln)
        if not path.startswith(PREFIX) or (path[len(PREFIX):].decode(), line, col) != tuple(want) \
                or tuple(x["location"]) != tuple(want):
            raise ValueError("panic location %#x" % off)
    bad = [i for i in range(len(t)) if t[i] != body[i] and i not in mask]
    if bad:
        raise ValueError("bytes differ outside relocations at %s" % bad[:4])
    raw = sum(1 for i in range(len(t)) if t[i] == body[i])
    tot = dict(bytes=len(t), raw_equal_bytes=raw, relocation_bytes=len(mask), non_relocation_bytes=len(t) - len(mask),
               equal_non_relocation_bytes=len(t) - len(mask))
    for k, v in tot.items():
        if r[k] != v:
            raise ValueError("stored %s" % k)
    return tot


def obj_location(obj, sec):
    """(path suffix, line, col) of a core::panic::Location record in object section sec."""
    data = subprocess.check_output(["objcopy", "-O", "binary", "--only-section=" + sec, obj, "/dev/stdout"])
    ln, line, col = struct.unpack("<QII", data[8:24])
    rows, cur = [], None
    for l in subprocess.check_output(["readelf", "-rW", obj], text=True).splitlines():
        if l.startswith("Relocation section"):
            cur = l.split("'")[1]
        elif cur == ".rela" + sec and re.match(r"^[0-9a-f]{16} ", l):
            p = l.split()
            rows.append((int(p[0], 16), p[4], int(p[-1], 16)))
    ((off, ssec, add),) = rows
    assert off == 0
    path = subprocess.check_output(["objcopy", "-O", "binary", "--only-section=" + ssec, obj, "/dev/stdout"])[add:add + ln].decode()
    return path.split("alloy-sol-types-1.6.1/", 1)[1], line, col


def from_object(obj):
    text = subprocess.check_output(["objdump", "-t", obj], text=True)
    (sym,) = re.findall(r" F (\.text\.\S*5probe5count\S*)\s+([0-9a-f]{16}) ", text)
    sec = sym[0]
    raw = subprocess.check_output(["objcopy", "-O", "binary", "--only-section=" + sec, obj, "/dev/stdout"])
    rows, cur = [], None
    for l in subprocess.check_output(["readelf", "-rW", obj], text=True).splitlines():
        if l.startswith("Relocation section"):
            cur = l.split("'")[1]
        elif cur == ".rela" + sec and re.match(r"^[0-9a-f]{16} ", l):
            p = l.split()
            rows.append(dict(offset=int(p[0], 16), width=4, type=KIND[p[2]], addend=-int(p[-1], 16) if p[-2] == "-" else int(p[-1], 16), symbol=p[4]))
    return sec, raw, rows


def main():
    image = Image()
    body = bytes.fromhex((ROOT / PROOF).read_text(encoding="utf-8").strip())
    print(SHA, "rustc", subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).split()[1])
    print("source", PROOF, len(body), "bytes sha256", hashlib.sha256(body).hexdigest())
    if "--object" in sys.argv:
        obj = sys.argv[sys.argv.index("--object") + 1]
        sec, raw, rows = from_object(obj)
        print("object section", sec, len(raw), "bytes; equals rebuilt.hex:", raw == body)
        assert raw == body
        for x in rows:
            loc = obj_location(obj, x["symbol"]) if x["type"] == 2 else None
            print("  reloc +%#x kind %d addend %d %s%s" % (x["offset"], x["type"], x["addend"], x["symbol"][:90], " -> candidate %s:%d:%d" % loc if loc else ""))
        assert [obj_location(obj, x["symbol"]) if x["type"] == 2 else "panic_const_add_overflow" in x["symbol"] for x in rows] == \
            [w if k == 2 else True for _, k, w in EXPECT]
        print("candidate locations and callee names equal the expected #115 references")
        if "--write" in sys.argv:
            t = image.read(START, END - START)
            recs = [dict(offset=x["offset"], width=4, type=x["type"], addend=x["addend"], symbol=x["symbol"],
                         **({"location": list(w)} if k == 2 else {})) for x, (_, k, w) in zip(rows, EXPECT)]
            mask = {i for x in recs for i in range(x["offset"], x["offset"] + 4)}
            raw_eq = sum(1 for i in range(len(t)) if t[i] == body[i])
            doc = dict(target="artifacts/node/115/hl-node", sha256=SHA, source=PROOF, records=[dict(
                start=START, end=END, va="%#x" % START, source_offset=0, symbol=sec[len(".text."):],
                source_body_sha256=hashlib.sha256(body).hexdigest(), target_body_sha256=hashlib.sha256(t).hexdigest(),
                relocations=recs, bytes=len(t), raw_equal_bytes=raw_eq, relocation_bytes=len(mask),
                non_relocation_bytes=len(t) - len(mask), equal_non_relocation_bytes=len(t) - len(mask))])
            (HERE / "records.json").write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")
        else:
            doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
            assert [(x["offset"], x["type"], x["addend"]) for x in rows] == \
                [(x["offset"], x["type"], x["addend"]) for x in doc["records"][0]["relocations"]]
            print("object relocations equal records.json")
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    tot = measure(image, doc, body)
    for x in doc["records"][0]["relocations"]:
        print("  +%#x kind %d -> %s" % (x["offset"], x["type"], x.get("location") or "GOT %#x -> %#x (add overflow)" % (GOT_SLOT, ADD_OVERFLOW)))
    print("%#x..%#x" % (START, END), json.dumps(tot, sort_keys=True))


if __name__ == "__main__":
    main()
