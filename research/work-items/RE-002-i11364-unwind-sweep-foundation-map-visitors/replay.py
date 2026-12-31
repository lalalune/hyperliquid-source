"""RE-001 #3906 / RE-002 #11364. Place the four complete MessagePack map visitors."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-readers") / "replay.py"))
uc, require = shared["uc"], shared["require"]
VAULT = 0x596C600
# Length, key and value hypotheses, caller, value decoder, grow slot, grow target, constructor.
SPECS = {
    VAULT: (1269, "User", "VaultUserState", 0x4BFFC10, 0x4973DC0, 0x64E66C8, 0x43BC2F0, 0x4DBDC20),
    0x5970900: (1268, "CValidator", "PublisherVisorVersionReport", 0x4B250D0, 0x4B6A360, 0x64E65A0, 0x43BD400, 0x4DAEF10),
    0x5973D20: (1349, "User", "EvmUserState", 0x4AB9EF0, 0x4BA2CE0, 0x64E6638, 0x43BBE90, 0x4DBCD40),
    0x59835F0: (1369, "CValidator", "CValidatorState", 0x4BF76C0, 0x48ACEC0, 0x64E6710, 0x43BCB40, 0x4DB38C0),
}
EXACT = {a: spec[0] for a, spec in SPECS.items() if a != VAULT}
LABELS = {"User": 0x45A0EC, "CValidator": 0x92548A}
KINDS = (9, 9, 2, 4, 4, 9, 4, 9, 2, 4, 9, 4)
SPILLS = [[0xCB, 22, 21], [0xDD, 21, 22], [0x1C9, 21, 22], [0x1DB, 22, 21]]


def visitor(name, key, value):
    return all(token in name for token in ("4Rows", key, value, "9visit_map", "9MapAccess", "13ReadRefReader"))


def extract(folder):
    objects = [uc.Object(p.read_bytes()) for p in sorted(folder.glob("*.rcgu.o"))]
    data, rows = {}, {}
    for obj in objects:
        for j, (_, _, section, at, size) in enumerate(obj.syms):
            if section and section < len(obj.sh) and size and "anon." in obj.symbol(j):
                data.setdefault(obj.symbol(j), []).append(obj.section(section)[at:at+size])
    for obj in objects:
        for names, sec, start, n in obj.functions():
            for va, (_, key, value, *_) in SPECS.items():
                if not any(visitor(name, key, value) for name in names):
                    continue
                name, = names
                require(va not in rows, "duplicate visitor")
                body, spans = obj.body(sec, start, n)
                frame = obj.frame(sec, start)
                fields = {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in uc.FIELDS}
                row = dict(start=va, packet=HERE.name, symbol=name, body=body.hex(), frame=fields,
                           record=shared["ledger"].frame_digest(frame), relocations=[], names=[], addends=[], literals=[])
                for at, (kind, sym, add) in sorted(obj.relocations(sec).items()):
                    if start <= at < start + n:
                        row["relocations"].append([at-start, kind])
                        row["names"].append(obj.symbol(sym))
                        row["addends"].append(add)
                        if kind == 2:
                            _, _, section, offset, size = obj.syms[sym]
                            if section:
                                blob = obj.section(section)[offset:offset+size]
                            else:
                                blob, = data[obj.symbol(sym)]
                            row["literals"].append(blob.decode("ascii"))
                require(tuple((i, 4) for i, _ in row["relocations"]) == spans, "relocation widths")
                rows[va] = row
    return [rows[a] for a in SPECS]


def resume(image):
    pc = 0x63F0A50
    pos = image._offset(".plt", pc)
    stub = image.data[pos:pos+6]
    require(stub[:2] == b"\xff\x25", "resume jump")
    slot = pc + 6 + struct.unpack_from("<i", stub, 2)[0]
    hdr = image.secs[".rela.plt"]
    start = hdr["offset"]
    entries = struct.iter_unpack("<QQq", image.data[start:start+hdr["size"]])
    (info, add), = [(i, d) for a, i, d in entries if a == slot]
    dyn = list(image._symtab(".dynsym", ".dynstr"))
    require((slot, info & 0xffffffff, add, dyn[info >> 32][0]) ==
            (0x64EE178, 7, 0, "_Unwind_Resume"), "resume import")
    return pc


def place(row, va, image, unwind):
    n, key, value, caller, decode, slot, grow, make = SPECS[va]
    require(row["start"] == va and row["packet"] == HERE.name and visitor(row["symbol"], key, value), "visitor")
    pc = caller + 0x135
    call = image.body(pc, 5)
    require(image.frame(caller)["range"] == 2073 and call[0] == 0xE8 and
            pc + 5 + struct.unpack_from("<i", call, 1)[0] == va, "caller")
    dests = (0x64DF480, 0x64DF498, LABELS[key], 0x479CCE0, decode, slot, make,
             0x64DF4A0, 0x9385EC, 0x4891B10, 0x64DF4A0, unwind)
    for address, target in ((dests[0], 0x6355830), (dests[1], 0x141E264), (slot, grow), (dests[7], 0x635DE30)):
        require(image.slots.get(address) == hex(target), "GOT target")
    require(row["literals"] == [key, "duplicate key"], "object literals")
    for literal, addr in zip(row["literals"], (dests[2], dests[8]), strict=True):
        at = image._offset(".rodata", addr)
        require(image.data[at:at+len(literal)] == literal.encode(), "target literal")
    roles = ("_rjem_malloc", "12handle_error", "anon.", "deserialize_newtype_struct",
             "9any_inner", "8grow_one", "16from_unique_rows", "_rjem_sdallocx",
             "anon.", "6custom", "_rjem_sdallocx", "_Unwind_Resume")
    raw = bytearray.fromhex(row["body"])
    require(len(raw) == n == image.frame(va)["range"], "extent")
    end = 0
    for j, (kind, dest, role, (i, ty), sym, add) in enumerate(zip(
            KINDS, dests, roles, row["relocations"], row["names"], row["addends"], strict=True)):
        require(ty == kind and add == -4 and role in sym, "binding")
        if j in (3, 5, 6):
            require(key in sym, "key binding")
        if j in (4, 5, 6):
            require(value in sym, "value binding")
        prefix = {2: b"\x48\x8d\x15", 8: b"\x48\x8d\x35"}.get(j, b"\xe8" if kind == 4 else b"\xff\x15")
        require(i-len(prefix) >= end and raw[i-len(prefix):i] == prefix and raw[i:i+4] == bytes(4), "field")
        struct.pack_into("<i", raw, i, dest + add - (va + i))
        end = i+4
    delta = [[i, x, y] for i, (x, y) in enumerate(zip(raw, image.body(va, n), strict=True)) if x != y]
    require(delta == (SPILLS if va == VAULT else []), "placed differences")
    return bytes(raw), delta


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    unwind = resume(image)
    placed, report = bytearray(), {}
    controls = {VAULT: (1278, None, ["range", "cfa", "lsda"]), 0x5970900: (1268, 21, []),
                0x5973D20: (1349, 19, []), 0x59835F0: (1369, 475, ["lsda"])}
    for va, row, direct in zip(SPECS, doc["staged"], doc["direct"], strict=True):
        raw, delta = place(row, va, image, unwind)
        target = image.frame(va)
        for obj in (row, direct):
            frame = shared["decode"](obj["frame"])
            require(shared["ledger"].frame_digest(frame) == obj["record"], "frame digest")
            require(obj["frame"]["range"] == len(bytes.fromhex(obj["body"])), "frame extent")
        require(not uc.differences(shared["decode"](row["frame"]), target), "unwind")
        obj = bytes.fromhex(direct["body"])
        require(direct["start"] == va and direct["packet"] == HERE.name and
                direct["symbol"] == row["symbol"] and direct["literals"] == row["literals"], "control identity")
        require(tuple(k for i, k in direct["relocations"]) == KINDS and direct["addends"] == [-4]*12,
                "control fields")
        masked = {j for off, _ in direct["relocations"] for j in range(off, off+4)}
        require(len(masked) == 48 and all(0 <= i < len(obj) and obj[i] == 0 for i in masked), "control spans")
        diff = None
        if len(obj) == len(raw):
            code = image.body(va, len(obj))
            diff = [i for i in range(len(obj)) if i not in masked and obj[i] != code[i]]
        frames = uc.differences(shared["decode"](direct["frame"]), target)
        require((len(obj), None if diff is None else len(diff), frames) == controls[va], "direct control")
        report[hex(va)] = dict(placed_sha256=sha256(raw).hexdigest(), differences=delta,
                               direct_offsets=diff, direct_unwind_differences=frames)
        if va in EXACT:
            placed.extend(raw)
    ledger = shared["check"]([r for r in doc["staged"] if r["start"] in EXACT], image, EXACT)
    return bytes(placed), report, ledger


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "write requires fresh objects")
    records = HERE / "records.json"
    doc = json.loads(records.read_bytes()) if not args.objects else dict(
        target_sha256=uc.SHA256, staged=extract(args.objects/"staged"), direct=extract(args.objects/"direct"))
    placed, report, ledger = compare(doc, uc.load_target())
    for path, content in ((records, (json.dumps(doc, indent=2)+"\n").encode()),
                          (HERE/"differences.json", (json.dumps(report, indent=2)+"\n").encode()),
                          (HERE/"placed.bin", placed), (HERE/"results.tsv", ledger.encode())):
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name)
    print("Linux x86-64 node #115", uc.SHA256, flush=True)
    print("Fresh objects" if args.objects else "Saved records", "match the packet.", flush=True)
    for addr, item in report.items():
        print(addr, SPECS[int(addr, 16)][0], "bytes, 12 placements, unwind equal,",
              len(item["differences"]), "differences,", item["placed_sha256"], flush=True)
    print(len(EXACT), "exact functions,", len(placed), "bytes. Vault spill differences excluded.", flush=True)


if __name__ == "__main__":
    main()
