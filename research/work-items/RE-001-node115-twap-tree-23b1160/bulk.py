"""RE-001 #3906. Verify the TWAP collector's BTreeMap bulk fill, including panic data."""
import json
from pathlib import Path
import runpy
import struct
import sys

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
tree = runpy.run_path(str(P/"check.py"))
m = tree["m"]
h, last, bp, u = (m[k] for k in ("h", "last", "bp", "u"))
SRC, EV = str(P/"bulk.bin"), str(P/"bulk.json")
VA = 0x1d1e010
SLOTS = {0x64df508: ("memcpy", "memcpy"), 0x64df568: ("memmove", "memmove"),
         0x64df480: ("_rjem_malloc", 0x6355830), 0x64df4a0: ("_rjem_sdallocx", 0x635de30),
         0x64df490: ("handle_alloc_error", 0x141e251), 0x64df730: ("panicking5panic", 0x1680e60),
         0x64df830: ("unwrap_failed", 0x1680c10)}
DEST = [0x64df508, 0x64df4a0, 0x64df480, 0x64df480, 0x64df480, 0x64df4a0, 0x64df4a0,
        0x64df568, 0x64df568, 0x64df508, 0x64df568, 0x64df508, 0x5cd6a8, 0x641fa70,
        0x64df730, 0x64df490, 0x5cd888, 0x641fbd8, 0x64df730, 0x64df490, 0x4585c0,
        0x641fae8, 0x64df730, 0x64df490, 0x641fb00, 0x64df830, 0x64df4a0, 0x64df4a0,
        0x1c57510, 0x63f0a50]


def inspect(directory, image, node):
    tree_body, caller = tree["inspect"](directory, image)
    if not (tree_body == Path(tree["SRC"]).read_bytes()):
        raise AssertionError()
    helper, = [x for x in caller["helpers"] if x["start"] == VA]
    if not (image.body(0x23b122b, 5) == b"\xe8" + struct.pack("<i", VA-0x23b1230)):
        raise AssertionError()
    items = last.functions(directory/"shared")
    (f, obj), = items[helper["symbol"]]
    frame = image.frame(VA)
    actual = image.body(VA, frame["range"])
    if not ("9bulk_push" in f.name and len(f.body) == len(actual) == 3134):
        raise AssertionError()
    if not (u.differences(obj.frame(f.index, 0), frame) == []):
        raise AssertionError()
    fields, data = [], []
    for r, x, dest in zip(f.relocations, f.fields, DEST, strict=True):
        name = x["symbol"]
        if not (r["addend"] == -4 and x["value"] == 0):
            raise AssertionError()
        if dest in SLOTS:
            role, value = SLOTS[dest]
            if not (role in name and r["kind"] == 9 and node.pointers[dest] == value):
                raise AssertionError()
        elif dest == 0x1c57510:
            if not (not name and r["kind"] == 4):
                raise AssertionError()
            (g, owner), = [(g, o) for group in items.values() for g, o in group
                           if o is obj and g.index == x["section"]]
            name = g.name
            if not ("DedupSortedIter" in name and "drop_in_place" in name):
                raise AssertionError()
            tf = image.frame(dest)
            if not (len(g.body) == tf["range"] == 157):
                raise AssertionError()
            drop = bp.compare(g.body, image.body(dest, tf["range"]), g.relocations)
            if not (drop["relocation_qualified"] and u.cause(owner.frame(g.index, 0), tf) == "equal"):
                raise AssertionError()
            value = dest
        elif dest == 0x63f0a50:
            if not (name == "_Unwind_Resume" and r["kind"] == 4):
                raise AssertionError()
            value = dest
        else:
            if not (r["kind"] == 2):
                raise AssertionError()
            idx = x["section"]
            name = obj.section_name(idx)
            raw = obj.section(idx)
            if not (raw and raw == node.read(dest, len(raw))):
                raise AssertionError()
            item = dict(start=dest, body=raw.hex())
            if dest in (0x641fa70, 0x641fbd8, 0x641fae8, 0x641fb00):
                if not (len(raw) == 24 and node.pointers[dest] == 0x4344f8):
                    raise AssertionError()
                size, line, col = struct.unpack_from("<QII", raw, 8)
                rel = obj.relocations(idx)
                if not (list(rel) == [0]):
                    raise AssertionError()
                kind, sym, add = rel[0]
                _, _, section, off, _ = obj.syms[sym]
                if not ((kind, add, off, size) == (1, 0, 0, 91)):
                    raise AssertionError()
                path = obj.section(section)
                if not (path == node.read(0x4344f8, size+1) and path.endswith(b"btree/node.rs\0")):
                    raise AssertionError()
                item.update(path=path[:-1].decode(), pointer=0x4344f8, line=line, column=col)
            else:
                if not (not obj.relocations(idx) and raw.startswith(b"assertion failed: ")):
                    raise AssertionError()
            data.append(item)
            value = dest
        fields.append(dict(r, symbol=name, destination=dest, resolved=value))

    def accepts(code):
        return (len(code) == len(actual) and bp.compare(f.body, code, fields)["relocation_qualified"]
                and all(VA+x["offset"]+4+struct.unpack_from("<i", code, x["offset"])[0]
                        == x["destination"] for x in fields))

    if not (accepts(actual) and not accepts(actual[:-1]) and not accepts(actual+b"\x00")):
        raise AssertionError()
    for delta in (-1, 1):
        if not (not accepts(image.body(VA+delta, len(actual)))):
            raise AssertionError()
    for i in range(len(actual)):
        bad = bytearray(actual)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    return f.body, dict(target_sha256=h.SHA256, start=VA, end=VA+len(actual),
                        caller=caller["start"], caller_sha256=caller["target_body_sha256"], site=0x23b122b,
                        symbol=f.name, target_hex=actual.hex(), target_body_sha256=h.sha(actual),
                        source_body_sha256=h.sha(f.body), comparison=bp.compare(f.body, actual, fields),
                        relocations=fields, data=data, iterator_cleanup=drop, fde=frame["fde"],
                        cie=frame["cie"].hex(), cfa=frame["cfa"].hex(), lsda=frame["lsda"].hex(),
                        lsda_va=frame["lsda_va"])


def register(doc):
    key = "node115-twap-bulk-1d1e010"
    for w in m["load"]()["windows"]:
        if w["target"] == "node115" and w["start"] < doc["end"] and w["end"] > VA:
            if not (w["id"] == key):
                raise AssertionError()
    row = dict(id=key, target="node115", component="foundation", dependency="rust-alloc", start=VA, end=doc["end"],
               evidence=EV, source_kind="Rust 1.95.0 ThinLTO BTreeMap bulk_push",
               label="BTreeMap bulk_push for 128-byte TWAP rows (0x1d1e010)",
               boundary_basis="FDE, complete STT_FUNC, TWAP caller, destinations and landing pads",
               source=dict(path=SRC, encoding="binary", offset=0, length=doc["end"]-VA,
                           body_sha256=doc["source_body_sha256"]),
               target_body_sha256=doc["target_body_sha256"],
               relocations=dict(path=EV, pointer=["relocations"]))
    m["upsert_windows"]([row], shard="research/byte-windows/dep-rust-alloc-02.json",
                   evidence={p: h.sha(Path(p).read_bytes()) for p in (SRC, EV)})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    if not (Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()):
        raise AssertionError()
    node = h.Node()
    image = u.Image(node.data, u.TARGET_NAMES)
    body, doc = inspect(Path(sys.argv[1]), image, node)
    if not ((body, doc) == inspect(Path(sys.argv[2]), image, node)):
        raise AssertionError()
    print("Linux x86-64 #115", h.SHA256)
    tree["check_twins"](image, doc, body, 1)
    for name, data in [(SRC, body), (EV, (json.dumps(doc, indent=1)+"\n").encode())]:
        if "--write" in sys.argv:
            Path(name).write_bytes(data)
        if not (Path(name).read_bytes() == data):
            raise AssertionError()
        print(name, h.sha(data))
    c = doc["comparison"]
    print(hex(VA), len(body), c["raw_equal_bytes"], c["equal_non_relocation_bytes"], doc["lsda"])
    print(len(doc["relocations"]), "operands,", len(doc["data"]), "data targets. Both builds agree.")
    if "--register" in sys.argv:
        register(doc)
