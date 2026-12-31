"""Rebuild or replay the two #115 owning L1Map merges and their unwind controls."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-readers") / "replay.py"))
uc, require = shared["uc"], shared["require"]
MERGE, SIBLING = 0x2CF8F20, 0x4D52B60
ROOTS = {MERGE: 3328, SIBLING: 3195}
# Order of distinct direct helpers, then the bounds string and Location.
DESTS = {
    MERGE: (0x244C1F0, 0x237E140, 0x2483990, 0x24CC260, 0x239EFF0, 0x24BC590,
            0x24ABCA0, 0x26DCB60, 0x2DE2350, 0x5EE15F, 0x642FAF0),
    SIBLING: (0x51E18E0, 0x5B91C20, 0x5255190, 0x57F9DC0, 0x51559A0, 0x57EE210,
              0x57D8DE0, 0x51EEA50, 0x4DED240, 0x9171A2, 0x649CC08),
}
MATCHED = {0x244C1F0: 938, 0x237E140: 617, 0x2483990: 231, 0x24CC260: 848,
           0x24ABCA0: 186, 0x26DCB60: 556, 0x2DE2350: 218}
SHORT = {0x239EFF0: 468, 0x24BC590: 311}
NEW = {**ROOTS, 0x26DCB60: 556, 0x2DE2350: 218}
COMMON = (0x64DF4A0, 0x64DFB50, 0x64DF770, 0x63F0A50, 0x64DF4C0)
TOKENS = ("dying_next", "SpecFromIter", "4Drop4drop", "binary_search_by", "FromIterator",
          "insert_mut", "drop_in_placeST", "insert_entry", "l1_map8IntoIter",
          "anon.", "anon.", "_rjem_sdallocx", "memcmp", "expect_failed", "_Unwind_Resume", "panic_in_cleanup")
ORDER = (0, 1, 2, 3, 4, 5, 2, 6, 6, 11, 12, 7, 6, 6, 11, 2, 9, 10, 13, 9, 10, 13,
         6, 11, 14, 15, 6, 11, 15, 15, 15, 15, 8, 14, 15)
PATH = b"base/src/l1_map/entry.rs"
MESSAGE = b"Out of bounds access"


def extract(folder, start):
    objects = [uc.Object(f.read_bytes()) for f in sorted(folder.glob("*.rcgu.o"))]
    functions = {}
    symbols = {}
    for obj in objects:
        for names, section, offset, n in obj.functions():
            for name in names:
                functions.setdefault(name, []).append((obj, section, offset, n))
        for j, (_, _, sec, off, _) in enumerate(obj.syms):
            if 0 < sec < len(obj.sh) and "anon." in obj.symbol(j):
                symbols.setdefault(obj.symbol(j), []).append((obj, sec, off))

    def data(obj, index):
        _, _, sec, off, _ = obj.syms[index]
        if not sec:
            (obj, sec, off), = symbols[obj.symbol(index)]
        return obj, sec, obj.section(sec)[off:]

    def record(name, address):
        (obj, sec, off, n), = functions[name]
        raw, spans = obj.body(sec, off, n)
        frame = obj.frame(sec, off)
        entries = [(i - off, k, idx, ad) for i, (k, idx, ad) in sorted(obj.relocations(sec).items())
                   if off <= i < off + n]
        require(tuple((i, 4) for i, *_ in entries) == spans, "object field spans")
        fields = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k in uc.FIELDS}
        row = dict(start=address, packet=HERE.name, symbol=name, body=raw.hex(),
                   relocations=[[i, k] for i, k, _, _ in entries], frame=fields,
                   record=shared["ledger"].frame_digest(frame))
        if address in ROOTS:
            row["names"] = [obj.symbol(j) for _, _, j, _ in entries]
            row["addends"] = [ad for _, _, _, ad in entries]
            row["data"] = []
            for _, kind, idx, _ in entries:
                if kind != 2:
                    continue
                source, section, blob = data(obj, idx)
                links = source.relocations(section)
                item = [blob.hex()]
                if links:
                    (at, (ty, sym, add)), = links.items()
                    _, _, file = data(source, sym)
                    item.extend([at, ty, add, file.hex()])
                row["data"].append(item)
        return row

    name, = [s for s in functions if "5L1Map" in s and "6absorb" in s]
    root = record(name, start)
    if start == SIBLING:
        return root
    helpers = []
    for role, address in enumerate(DESTS[start][:9]):
        symbol = root["names"][ORDER.index(role)]
        helpers.append(record(symbol, address))
    return root, helpers


def rebuild(folder):
    root, helpers = extract(folder / "rows", MERGE)
    return dict(target_sha256=uc.SHA256, rows=root, helpers=helpers,
                retained=extract(folder / "retained", SIBLING), direct=extract(folder / "direct", SIBLING))


def imports(image):
    for slot, expected in ((COMMON[0], 0x635DE30), (COMMON[2], 0x1680BD0), (COMMON[4], 0x1680CAB)):
        require(image.slots.get(slot) == hex(expected), "GOT destination")
    stub = image._offset(".plt", COMMON[3])
    require(image.data[stub:stub+2] == b"\xff\x25", "resume stub")
    jump = COMMON[3] + 6 + struct.unpack_from("<i", image.data, stub + 2)[0]
    require(jump == 0x64EE178, "resume slot")
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    for sec, addr, ty, label in ((".rela.dyn", COMMON[1], 6, "memcmp"), (".rela.plt", jump, 7, "_Unwind_Resume")):
        hdr = image.secs[sec]
        pos = hdr["offset"]
        rels = struct.iter_unpack("<QQq", image.data[pos:pos+hdr["size"]])
        (info, add), = [(info, add) for a, info, add in rels if a == addr]
        require((info & 0xffffffff, add, symbols[info >> 32][0]) == (ty, 0, label), "dynamic binding")


def place(row, image, start):
    require(row["start"] == start and row["packet"] == HERE.name and "6absorb" in row["symbol"], "root")
    targets = DESTS[start] + COMMON
    location = struct.pack("<QQII", 0, len(PATH), 64, 17)
    expected = [[MESSAGE.hex()], [location.hex(), 0, 1, 0, (PATH + b"\0").hex()]]
    require(row["data"] == expected * 2, "object bounds data")
    require(image.slots.get(targets[10]) == "0x4402cd", "linked path address")
    for sec, a, value in ((".rodata", targets[9], MESSAGE), (".data.rel.ro", targets[10], location),
                          (".rodata", 0x4402CD, PATH)):
        pos = image._offset(sec, a)
        require(image.data[pos:pos+len(value)] == value, "linked bounds data")
    raw = bytearray.fromhex(row["body"])
    require(len(raw) == ROOTS[start], "extent")
    end = 0
    for role, (i, kind), name, add in zip(ORDER, row["relocations"], row["names"], row["addends"], strict=True):
        ty = 4 if role < 9 or role == 14 else 2 if role in (9, 10) else 9
        prefix = {9: b"\x48\x8d\x3d", 10: b"\x48\x8d\x15"}.get(role, b"\xe8" if ty == 4 else b"\xff\x15")
        require(kind == ty and add == -4 and TOKENS[role] in name, "field binding")
        require(row["names"][ORDER.index(role)] == name, "repeated symbol")
        require(i - len(prefix) >= end and raw[i-len(prefix):i] == prefix and raw[i:i+4] == bytes(4), "instruction")
        struct.pack_into("<i", raw, i, targets[role] + add - (start + i))
        end = i + 4
    require(raw == image.body(start, ROOTS[start]), "placed bytes")
    return bytes(raw)


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    require(image.frame(0x29A6B90)["range"] == 12999, "caller extent")
    for pc in (0x29A7E97, 0x29A8B23):
        call = image.body(pc, 5)
        require(call[0] == 0xE8 and pc + 5 + struct.unpack_from("<i", call, 1)[0] == MERGE, "caller")
    imports(image)
    rows, retained, direct = doc["rows"], doc["retained"], doc["direct"]
    placed = place(rows, image, MERGE)
    other = place(retained, image, SIBLING)
    require(place(direct, image, SIBLING) == other and direct["body"] == retained["body"], "control body")
    padded = dict(retained["frame"], cfa=retained["frame"]["cfa"] + "00000000")
    require(direct["frame"] == padded and direct["record"] == shared["ledger"].frame_digest(shared["decode"](padded)),
            "control padding")
    records = [rows, retained]
    for i, h in enumerate(doc["helpers"]):
        require(i < 9 and h["start"] == DESTS[MERGE][i] and h["symbol"] == rows["names"][ORDER.index(i)],
                "helper binding")
        if h["start"] in SHORT:
            n = SHORT[h["start"]]
            require(len(bytes.fromhex(h["body"])) == h["frame"]["range"] == n and
                    image.frame(h["start"])["range"] == n + 1, "short helper")
            require(h["record"] == shared["ledger"].frame_digest(shared["decode"](h["frame"])), "helper digest")
        else:
            records.append(h)
    require(len(doc["helpers"]) == 9, "helper count")
    records.sort(key=lambda r: r["start"])
    shared["check"](records, image, {**ROOTS, **MATCHED})
    ledger = shared["check"]([r for r in records if r["start"] in NEW], image, NEW)
    return placed, ledger


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires a rebuild")
    records = HERE / "records.json"
    doc = rebuild(args.objects) if args.objects else json.loads(records.read_bytes())
    placed, ledger = compare(doc, uc.load_target())
    for path, data in ((records, (json.dumps(doc, indent=2) + "\n").encode()),
                       (HERE / "placed.bin", placed), (HERE / "results.tsv", ledger.encode())):
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
    print("Linux x86-64 node #115", uc.SHA256, flush=True)
    print("0x2cf8f20..0x2cf9c20 and 0x4d52b60..0x4d537db match after placement, 35 fields each", flush=True)
    print("Seven helper bodies agree outside relocation fields. Two helpers remain one byte short each.", flush=True)
    print("Nine exact unwind comparisons, four new ledger entries. Direct control has four extra CFA bytes.", flush=True)
    print("0x2cf8f20 placed SHA-256", sha256(placed).hexdigest(), flush=True)


if __name__ == "__main__":
    main()
