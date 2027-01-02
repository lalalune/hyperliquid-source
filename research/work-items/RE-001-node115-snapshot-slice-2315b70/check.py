"""RE-001 #3906, node #115 address map slice cleanup. No captured execution."""
import json
from pathlib import Path
import runpy
import struct
import sys

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path("research/work-items/RE-001-node115-twap-collector-2dafe60")
m = runpy.run_path(str(BASE/"check.py"))
h, last, bp, u = (m[k] for k in ("h", "last", "bp", "u"))
VA = 0x2315b70
SRC, EV = str(P/"slice.bin"), str(P/"comparison.json")
FREE, PANIC = 0x64df4a0, 0x64df4c0
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab}
ROLES = {FREE: "_rjem_sdallocx", PANIC: "panic_in_cleanup", 0x2474870: "BTreeMap",
         0x230e5c0: "Hybrid", 0x2312e20: "main..Value", 0x63f0a50: "_Unwind_Resume"}
DEST = [FREE, 0x2474870, FREE, FREE, 0x230e5c0, FREE, 0x2312e20, 0x63f0a50, PANIC, PANIC]


def callers(image):
    out = []
    for va, site, callee in [(0x2daff70, 0x2daffda, 0x23b5a10), (0x23b5a10, 0x23b5b16, VA),
                             (0x2e4bdc0, 0x2e4be34, VA), (0x2df1660, 0x2df16c4, VA)]:
        body = image.body(va, image.frame(va)["range"])
        ins = list(m["capstone"].Cs(3, 8).disasm(body, va))
        if not (ins[-1].address + ins[-1].size == va + len(body)):
            raise AssertionError()
        if not ([i.address for i in ins if i.mnemonic == "call" and i.op_str == hex(callee)] == [site]):
            raise AssertionError()
        out.append(dict(start=va, end=va+len(body), sha256=h.sha(body), site=site,
                        bytes=image.body(site, 5).hex(), callee=callee))
    return out


def inspect(directory, image, node):
    items = last.functions(directory/"positive")
    (f, obj), = [pair for name, group in items.items() if "drop_in_place$LT$$u5b$$LP$" in name
                 and "main..Value" in name for pair in group]
    (control, _), = last.functions(directory/"default")[f.name]
    if not (len(control.body) == 412):
        raise AssertionError()
    frame = image.frame(VA)
    actual = image.body(VA, frame["range"])
    if not (len(f.body) == len(actual) == 379):
        raise AssertionError()
    if not (not u.differences(obj.frame(f.index, 0), frame)):
        raise AssertionError()
    helpers, fields = [], []
    for r, x, dest in zip(f.relocations, f.fields, DEST, strict=True):
        name = x["symbol"]
        if not name:
            name, = [g.name for group in items.values() for g, o in group
                     if o is obj and g.index == x["section"]]
        if not (x["value"] == 0 and ROLES[dest] in name and r["addend"] == -4):
            raise AssertionError()
        if not (r["kind"] == (9 if dest in SLOTS else 4)):
            raise AssertionError()
        fields.append(dict(r, symbol=name, destination=dest, resolved=SLOTS.get(dest, dest)))
        if dest in SLOTS:
            if not (node.pointers[dest] == SLOTS[dest]):
                raise AssertionError()
        elif dest != 0x63f0a50:
            (g, owner), = items[name]
            tf = image.frame(dest)
            t = image.body(dest, tf["range"])
            if not (len(t) == len(g.body)):
                raise AssertionError()
            helpers.append(dict(start=dest, symbol=name, target_sha256=h.sha(t),
                                source_sha256=h.sha(g.body), relocations=g.relocations,
                                source_hex=g.body.hex(), target_hex=t.hex(),
                                comparison=bp.compare(g.body, t, g.relocations),
                                unwind=u.cause(owner.frame(g.index, 0), tf)))

    def accepts(code):
        return (len(code) == len(f.body) and bp.compare(f.body, code, fields)["relocation_qualified"]
                and all(VA+x["offset"]+4+struct.unpack_from("<i", code, x["offset"])[0]
                        == x["destination"] for x in fields))

    if not (accepts(actual) and not accepts(control.body)):
        raise AssertionError()
    if not (not accepts(actual[:-1]) and not accepts(actual+b"\0")):
        raise AssertionError()
    for delta in (-1, 1):
        if not (not accepts(image.body(VA+delta, len(actual)))):
            raise AssertionError()
    for i in range(len(actual)):
        bad = bytearray(actual)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    same = [a for a, row in image.fdes.items() if row["end"]-a == len(actual)]
    hits = [a for a in same
            if bp.compare(f.body, image.body(a, len(actual)), fields)["relocation_qualified"]]
    if not (hits == [VA] and len(same) == 122 and len(image.fdes) == 135313):
        raise AssertionError()
    return f.body, dict(target_sha256=h.SHA256, start=VA, end=VA+len(actual),
                        callers=callers(image), symbol=f.name, target_hex=actual.hex(),
                        target_body_sha256=h.sha(actual), source_body_sha256=h.sha(f.body),
                        comparison=bp.compare(f.body, actual, fields), relocations=fields,
                        helpers=helpers, fde=frame["fde"], cie=frame["cie"].hex(),
                        cfa=frame["cfa"].hex(), lsda=frame["lsda"].hex(), lsda_va=frame["lsda_va"],
                        fdes=len(image.fdes), same_size=len(same),
                        control=dict(body=control.body.hex(), fields=control.relocations,
                                     symbols=[x["symbol"] for x in control.fields]))

def register(doc):
    key = "node115-snapshot-slice-2315b70"
    for w in m["load"]()["windows"]:
        if w["target"] == "node115" and w["start"] < doc["end"] and w["end"] > VA:
            if not (w["id"] == key):
                raise AssertionError()
    row = dict(id=key, target="node115", component="foundation", dependency="rust-core", start=VA, end=doc["end"],
               evidence=EV, source_kind="Rust 1.95.0 ThinLTO slice drop glue",
               label="Slice drop for 80-byte address map entries (0x2315b70)",
               boundary_basis="FDE, complete STT_FUNC, map and list callers, destinations and landing pads",
               source=dict(path=SRC, encoding="binary", offset=0, length=doc["end"]-VA,
                           body_sha256=doc["source_body_sha256"]),
               target_body_sha256=doc["target_body_sha256"],
               relocations=dict(path=EV, pointer=["relocations"]))
    m["upsert_windows"]([row], shard="research/byte-windows/dep-rust-core-02.json",
                   evidence={p: h.sha(Path(p).read_bytes()) for p in (SRC, EV)})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    if not (Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()):
        raise AssertionError()
    node = h.Node()
    if not (all(node.pointers[k] == v for k, v in SLOTS.items())):
        raise AssertionError()
    image = u.Image(node.data, u.TARGET_NAMES)
    body, doc = inspect(Path(sys.argv[1]), image, node)
    if not ((body, doc) == inspect(Path(sys.argv[2]), image, node)):
        raise AssertionError()
    print("Linux x86-64 #115", h.SHA256)
    for name, data in [(SRC, body), (EV, (json.dumps(doc, indent=1)+"\n").encode())]:
        if "--write" in sys.argv:
            Path(name).write_bytes(data)
        if not (Path(name).read_bytes() == data):
            raise AssertionError()
        print(name, h.sha(data))
    c = doc["comparison"]
    print(hex(VA), len(body), c["raw_equal_bytes"], c["equal_non_relocation_bytes"], doc["lsda"])
    print(doc["fdes"], "FDEs,", doc["same_size"], "same length, sole qualified match", hex(VA))
    for x in doc["helpers"]:
        print(hex(x["start"]), x["comparison"]["bytes"], x["comparison"]["raw_equal_bytes"],
              x.get("comparison", {}).get("relocation_qualified"), x.get("unwind"))
    print("Two builds agree. Shift, end, bit, 412-byte default hoisting controls passed.")
    if "--register" in sys.argv:
        register(doc)
