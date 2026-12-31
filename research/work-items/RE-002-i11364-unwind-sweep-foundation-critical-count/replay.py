"""Static #115 comparison of the per-site critical-message counter and a one-byte control."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-readers") / "replay.py"))
uc, require = shared["uc"], shared["require"]
START, SIZE = 0x1545390, 1377
LITERAL = 0x450790
RESUME = 0x63F0A50
BCMP = 0x64DF9F8
# Offset of the relocation, kind, addend, symbol fragment, and observed destination.
FIELDS = (
    (0x074, 9, -4, "calendar_hour", 0x64E0F58),
    (0x229, 9, -4, "bcmp", BCMP),
    (0x40A, 2, -5, ".LCPI", LITERAL),
    (0x4A8, 9, -4, "8RawMutex9lock_slow", 0x64E01F8),
    (0x4CC, 9, -4, "8RawMutex11unlock_slow", 0x64E0F38),
    (0x50F, 9, -4, "reserve_rehash", 0x64E0F60),
    (0x54A, 4, -4, "_Unwind_Resume", RESUME),
    (0x555, 9, -4, "8RawMutex11unlock_slow", 0x64E0F38),
    (0x55D, 9, -4, "panic_in_cleanup", 0x64DF4C0),
)
SLOTS = {0x64E0F58: 0x1567AD0, 0x64E01F8: 0x5BB59D0, 0x64E0F38: 0x5BB5650,
         0x64E0F60: 0x15585C0, 0x64DF4C0: 0x1680CAB}


def extract(path):
    obj = uc.Object(path.read_bytes())
    (names, sec, pos, size), = [f for f in obj.functions() if f[0][0].startswith("_ZN6driver5count17h")]
    require(size == SIZE, "compiler extent")
    raw, spans = obj.body(sec, pos, size)
    frame = obj.frame(sec, pos)
    fields, labels, addends, literal = [], [], [], None
    for at, (kind, symbol, add) in sorted(obj.relocations(sec).items()):
        if not pos <= at < pos + size:
            continue
        fields.append([at - pos, kind])
        labels.append(obj.symbol(symbol))
        addends.append(add)
        if kind == 2:
            _, _, section, offset, _ = obj.syms[symbol]
            require(obj.section_name(section) == ".rodata.cst16", "compiler constant section")
            literal = obj.section(section)[offset:offset+16].hex()
    require(tuple((i, 4) for i, _ in fields) == spans, "compiler fields")
    encoded = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k in uc.FIELDS}
    return dict(start=START, packet=HERE.name, symbol=names[0], body=raw.hex(),
                relocations=fields, addends=addends, names=labels, literal=literal,
                frame=encoded, record=shared["ledger"].frame_digest(frame))


def imports(image):
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    stub = image._offset(".plt", RESUME)
    require(image.data[stub:stub+2] == b"\xff\x25", "resume PLT instruction")
    slot = RESUME + 6 + struct.unpack_from("<i", image.data, stub + 2)[0]
    require(slot == 0x64EE178, "resume jump slot")
    for section, address, kind, name in ((".rela.dyn", BCMP, 6, "bcmp"),
                                         (".rela.plt", slot, 7, "_Unwind_Resume")):
        hdr = image.secs[section]
        off = hdr["offset"]
        rows = struct.iter_unpack("<QQq", image.data[off:off+hdr["size"]])
        (info, add), = [(info, add) for a, info, add in rows if a == address]
        require((info & 0xffffffff, add, symbols[info >> 32][0]) == (kind, 0, name), "dynamic import")


def place(row, slots, literal):
    require(row["start"] == START and row["packet"] == HERE.name and
            row["symbol"].startswith("_ZN6driver5count17h"), "counter identity")
    require(bytes.fromhex(row["literal"]) == literal == bytes(8) + b"\xff"*8, "SIMD constant")
    body = bytearray.fromhex(row["body"])
    require(len(body) == SIZE, "code extent")
    for ref, field, add, label in zip(FIELDS, row["relocations"], row["addends"], row["names"], strict=True):
        i, kind, expected, name, dest = ref
        require(field == [i, kind] and add == expected and name in label, "relocation identity")
        prefix = {BCMP: b"\x48\x8b\x1d", LITERAL: b"\x66\x0f\xc6\x0d", RESUME: b"\xe8"}.get(dest, b"\xff\x15")
        require(body[i-len(prefix):i] == prefix and body[i:i+4] == bytes(4), "instruction or field")
        if dest == LITERAL:
            require(body[i+4] == 2, "shufpd selector")
        if dest in SLOTS:
            require(slots.get(dest) == hex(SLOTS[dest]), "GOT target")
        struct.pack_into("<i", body, i, dest + add - (START + i))
    return bytes(body)


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "input digest")
    require(image.frame(0x154C0C0)["range"] == 501, "tracking wrapper")
    for pc in (0x154C247, 0x154C261):
        code = image.body(pc, 5)
        require(code[0] == 0xE8 and pc + 5 + struct.unpack_from("<i", code, 1)[0] == START, "caller")
    imports(image)
    offset = image._offset(".rodata", LITERAL)
    literal = image.data[offset:offset+16]
    row, control = doc["2.1.0"], doc["2.1.1"]
    placed = place(row, image.slots, literal)
    alternate = place(control, image.slots, literal)
    require(placed == image.body(START, SIZE), "placed body")
    require([i for i in range(SIZE) if placed[i] != alternate[i]] == [0x1f2] and
            placed[0x1ef:0x1f3] == bytes.fromhex("49c1c614") and alternate[0x1f2] == 26,
            "rotation control")
    require(row["frame"] == control["frame"] and row["record"] == control["record"], "control frame")
    return placed, shared["check"]([row], image, {START: SIZE})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires both object files")
    path = HERE / "records.json"
    if args.objects:
        doc = {"target_sha256": uc.SHA256, **{v: extract(args.objects / (v + ".o")) for v in ("2.1.0", "2.1.1")}}
    else:
        doc = json.loads(path.read_bytes())
    placed, ledger = compare(doc, uc.load_target())
    for file, data in [(path, (json.dumps(doc, indent=2)+"\n").encode()),
                       (HERE / "placed.bin", placed), (HERE / "results.tsv", ledger.encode())]:
        if args.write:
            file.write_bytes(data)
        require(file.read_bytes() == data, file.name)
    print("Linux x86-64 node #115", uc.SHA256, flush=True)
    print("0x1545390..0x15458f1, 1,377 equal bytes after placement, 9 fields, exact unwind", flush=True)
    print("rustc-hash 2.1.1 differs only at +0x1f2, rotate left 26 instead of 20", flush=True)
    print("Placed SHA-256", sha256(placed).hexdigest(), flush=True)


if __name__ == "__main__":
    main()
