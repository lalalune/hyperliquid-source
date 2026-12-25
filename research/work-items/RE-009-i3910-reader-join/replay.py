"""RE-009 #3910. Predict ReaderError's Join callback and five DB unwind streams."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MARKERS = HERE.with_name("RE-009-i3910-db-markers")
sys.path.insert(0, str(MARKERS))
from image import (CREATE, HUB, MARKER, READER, SHA, SHARD, Image, apply, body, dispatch)
from objects import field, i32, one, require


NODE = ROOT / "artifacts/node/115/hl-node"
JOIN, FORMAT, DEBUG, TABLE = 0x1695CD0, 0x1457040, 0x14566A0, 0x47B390
# Only extent starts and sizes are used for erasure, never as the prediction.
HIDDEN = {
    ".text": [(JOIN, 12)],
    ".eh_frame": [(0x10699B4, 84), (0xCC4A40, 48), (0x1069ED0, 60),
                  (0xCC4DD4, 20), (0x106A190, 56)],
    ".gcc_except_table": [(0x18CDCC, 80), (0x18CFE4, 16), (0x18D100, 20)],
    ".rodata": [(TABLE, 20)],
}
# The next independent FDE with an LSDA supplies the end of this one's table.
ROLES = {HUB: ("hub", 0x1692FF0), READER: ("reader", None),
         MARKER: ("marker", 0x1696B90), SHARD: ("shard", None),
         CREATE: ("create", 0x1698DC0)}


def digest(raw):
    return sha256(raw).hexdigest()


def erase(image):
    # Image has already cleared all nine db-markers code windows.
    captured = {}
    for name, spans in HIDDEN.items():
        start, raw = image.parts[name]
        clean = bytearray(raw)
        for address, count in spans:
            captured[address] = image.read(address, count, name)
            clean[address-start:address-start+count] = bytes(count)
        image.parts[name] = start, bytes(clean)
    return captured


def callback(image, objects):
    caller, join = objects["reader"], objects["join"]
    require(field(caller, 150) == [150, 2, -4, join["symbol"].removeprefix(".text.")],
            "Join callback symbol")
    off, kind, add, name = one(join["fields"])
    require([off, kind, add] == [8, 9, -4] and "anyhow" in name and "5debug" in name,
            "unexpected Debug reference")
    anchors = json.loads((MARKERS / "anchors.json").read_bytes())
    for start, tag in [(FORMAT, "Debug"), (DEBUG, "5debug")]:
        row = anchors[hex(start)]
        require(row["start"] == start and tag in row["label"]
                and digest(image.text(start)) == row["target_body_sha256"], "Debug witness")
    slot = image.ref(FORMAT, 3)
    require(image.got(DEBUG) == slot and image.dyn[slot] == DEBUG,
            "formatter and unique dynamic binding disagree")
    require(body(join) == (MARKERS.with_name("RE-009-i3910-storage-residual-rebuilds")
                           / "bodies.bin").read_bytes()[:12], "earlier compiler body")
    require(i32(image.fde(JOIN)[1], 12) == len(body(join)), "callback extent")
    require(len(body(objects["old_join"])) == 9 and "Display" in objects["old_join"]["symbol"]
            and body(objects["earlier"]) == body(caller), "old Display control")
    placed = apply(join, JOIN, [slot])
    require(placed != apply(join, JOIN, [slot + 8]) and placed != apply(join, JOIN + 1, [slot]),
            "wrong slot and shifted binding")
    return placed, slot, name


def unwind(image, pc, obj, following):
    fde = bytearray.fromhex(obj["fde"])
    table = bytes.fromhex(obj["lsda"])
    cie = bytearray.fromhex(obj["cie"])
    require(bool(table) == bool(following) and fde[16] == (4 if table else 0),
            "FDE augmentation")
    require(i32(fde, 8) == 0 and i32(fde, 12) == len(body(obj)), "compiler text range")
    # These two CIE classes have independent witnesses. Do not claim the shared CIEs.
    peer, other = image.fde(following or 0x1697060)
    c = peer + 4 - i32(other, 4)
    start = image.index[pc]
    lsda = 0
    if following:
        require(other[16] == 4 and i32(fde, 17) == 0, "adjacent table anchor")
        lsda = peer + 17 + i32(other, 17) - len(table)
        personality = one(k for k, v in image.dyn.items() if v == 0x5CAD7B0)
        struct.pack_into("<i", cie, 19, personality - c - 19)
        struct.pack_into("<i", fde, 17, lsda - start - 17)
    require(cie == image.read(c, len(cie), ".eh_frame"), "CIE class")
    # Rust's last object record has an extra four-byte alignment nop for shard.
    size = (max(17 + fde[16], len(fde.rstrip(b"\x00"))) + 3) & ~3
    require(len(fde) - size == (4 if pc == SHARD else 0), "padding extent")
    del fde[size:]
    struct.pack_into("<iii", fde, 0, size - 4, start + 4 - c, pc - start - 8)
    require(i32(fde, 8) + start + 8 == pc and start + 4 - i32(fde, 4) == c,
            "placed PC or CIE")
    rows = [(start, ".eh_frame", bytes(fde))]
    if table:
        require(start + 17 + i32(fde, 17) == lsda, "LSDA base")
        rows.append((lsda, ".gcc_except_table", table))
    return rows


def predict(image, objects):
    placed, slot, symbol = callback(image, objects)
    cases = dispatch(objects["reader"], 14, READER, TABLE)
    branch = i32(cases, 8) + TABLE
    require(branch == READER + 0x87, "tag 2 handler")
    rows = [(JOIN, JOIN, ".text", placed)]
    for pc, (role, following) in ROLES.items():
        rows += [(pc, *r) for r in unwind(image, pc, objects[role], following)]
    return rows, cases, dict(slot=hex(slot), addend=hex(image.dyn[slot]),
                             symbol=symbol, reference=image.edges,
                             table=hex(TABLE), handler=hex(branch))


def check(write):
    objects = json.loads((MARKERS / "objects.json").read_bytes())
    with NODE.open("rb") as f:
        image = Image(f)
    captured = erase(image)
    rows, cases, proof = predict(image, objects)
    require(set(captured) == {address for _, address, _, _ in rows} | {TABLE},
            "unpredicted target")
    require(cases == captured[TABLE], "reader dispatch table")
    # Post-prediction only. The caller is not used to select the GOT slot.
    with NODE.open("rb") as f:
        from elftools.elf.elffile import ELFFile
        section = ELFFile(f).get_section_by_name(".text")
        f.seek(section["sh_offset"] + READER - section["sh_addr"])
        raw = f.read(297)
    require(raw[147:150] == b"\x48\x8d\x05"
            and READER + 154 + i32(raw, 150) == JOIN
            and READER + 18 + i32(raw, 14) == TABLE, "live dispatch edges")
    out, records = bytearray(), []
    for pc, address, section, placed in rows:
        expected = captured[address]
        require(expected == placed, "comparison at " + hex(address))
        for index in range(len(placed)):
            changed = bytearray(placed)
            changed[index] ^= 1
            require(changed != expected, "undetected byte change")
        records.append(dict(owner=pc, address=address, section=section,
                            size=len(placed), source_offset=len(out),
                            sha256=digest(placed), flips=len(placed)))
        out += placed
        print(hex(pc), section, hex(address), len(placed), digest(placed))
    result = dict(target_sha256=SHA, objects_sha256=digest((MARKERS / "objects.json").read_bytes()),
                  join=proof, records=records)
    for name, data in [("placed.bin", out),
                       ("records.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())]:
        if write:
            (HERE / name).write_bytes(data)
        require(data == (HERE / name).read_bytes(), "stale " + name)
    print("PASS", len(out), "bytes and byte changes,", len(cases),
          "dispatch bytes checked separately. No CIE credit.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    check(parser.parse_args().write)
