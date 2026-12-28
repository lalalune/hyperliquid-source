"""RE-012 #3927. Check the shared row destructor without running either binary."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import unwind_compare_115 as unwind
from unwind_compare_115 import require

FRAME_FIELDS = unwind.FIELDS + ("sites", "filters")
START, SIZE, TABLE = 0x230BC90, 775, 0x5EA2F0
CALLER, RESUME = 0x2C83B40, 0x63F0A50
GOT = {0x64E4CB8: 0x5A8E7C0, 0x64E4F98: 0x5A8D7C0, 0x64E4FA0: 0x5A8B3E0,
       0x64DF4A0: 0x635DE30, 0x64DF4C0: 0x1680CAB}
# Offsets refer to the first byte of a compiler RELA field. Placements are
# specific to this image, including the order of the three tree iterators.
SITES = {
    0x31: (".rodata.", TABLE), 0x4B: ("probe..Separate", 0x2313280),
    0x96: ("9drop_slow", 0x64E4CB8), 0xAA: ("9drop_slow", 0x64E4F98),
    0xCE: ("9drop_slow", 0x64E4FA0), 0xE3: ("probe..Separate", 0x230ACE0),
    0x100: ("probe..Separate", 0x2310BE0), 0x1B7: ("10dying_next", 0x2448AA0),
    0x1F7: ("10dying_next", 0x2447F90), 0x22A: ("_rjem_sdallocx", 0x64DF4A0),
    0x297: ("10dying_next", 0x2445350), 0x2BC: ("probe11release_set", 0x246E3A0),
    0x2C4: ("panic_in_cleanup", 0x64DF4C0), 0x2DE: ("9drop_slow", 0x64E4FA0),
    0x2E6: ("panic_in_cleanup", 0x64DF4C0), 0x2F5: ("messages..L1Map", 0x22FE120),
    0x2FD: ("_Unwind_Resume", RESUME), 0x303: ("panic_in_cleanup", 0x64DF4C0),
}


def digest(data):
    return sha256(data).hexdigest()


def dump(value):
    return json.dumps(value, indent=2, default=bytes.hex) + "\n"


def extract(folder):
    path, = folder.glob("probe.probe.*.rcgu.o")
    obj = unwind.Object(path.read_bytes())
    (names, sec, off, size), = [r for r in obj.functions()
                                if any("drop_in_place$LT$probe..Item$GT$17h" in n for n in r[0])]
    name, = names
    raw, fields = obj.body(sec, off, size)
    require(off == 0 and size == SIZE and raw == obj.section(sec), "complete function")
    require(fields == tuple((p, 4) for p in SITES), "compiler field set")
    rows = []
    for p, (kind, sym, addend) in sorted(obj.relocations(sec).items()):
        row = dict(offset=p, width=4, type=kind, symbol=obj.symbol(sym), addend=addend)
        if kind == 4 and row["symbol"] != "_Unwind_Resume":
            row["compiled_section_bytes"] = len(obj.section(obj.syms[sym][2]))
        rows.append(row)
    table_sec = obj.syms[obj.relocations(sec)[0x31][1]][2]
    require(obj.section_name(table_sec) == ".rodata." + name and
            obj.section(table_sec) == bytes(32), "compiler switch section")
    switch = []
    for p, rel in sorted(obj.relocations(table_sec).items()):
        ref, add = obj.place(rel)
        require(ref == sec and p == 4*len(switch) and 0 <= add-p < SIZE, "switch RELA")
        switch.append(add-p)
    frame = obj.frame(sec, off)
    return json.loads(dump(dict(symbol=name, body=raw.hex(), fields=rows, switch=switch,
                                frame={k: frame[k] for k in FRAME_FIELDS})))


def place(compiled):
    data = bytearray.fromhex(compiled["body"])
    rows = compiled["fields"]
    require(len(data) == SIZE and [r["offset"] for r in rows] == list(SITES), "extent or fields")
    bindings = {}
    for r in rows:
        p, symbol = r["offset"], r["symbol"]
        role, endpoint = SITES[p]
        kind = 9 if endpoint in GOT else 2 if endpoint == TABLE else 4
        require(r["type"] == kind and r["width"] == 4 and r["addend"] == -4 and
                role in symbol and data[p:p+4] == bytes(4), f"RELA {p:#x}")
        require(bindings.setdefault(symbol, endpoint) == endpoint, "inconsistent symbol")
        if kind == 2:
            require(symbol == ".rodata." + compiled["symbol"], "switch symbol")
        struct.pack_into("<i", data, p, endpoint - (START + p + 4))
    require(len(set(bindings.values())) == len(bindings), "unexpected aliases")
    return bytes(data)


def context(image):
    for slot, dest in GOT.items():
        require(image.slots[slot] == hex(dest), f"GOT {slot:#x}")
    at = image._offset(".plt", RESUME)
    require(image.data[at:at+2] == b"\xff\x25", "PLT jump")
    slot = RESUME + 6 + struct.unpack_from("<i", image.data, at+2)[0]
    rel = image.secs[".rela.plt"]
    entries = image.data[rel["offset"]:rel["offset"]+rel["size"]]
    info, = [i for a, i, add in struct.iter_unpack("<QQq", entries) if a == slot and not add]
    syms = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and syms[info >> 32][0] == "_Unwind_Resume", "PLT import")
    # Same ordinary and unwind calls in the runtime caller and its two consensus copies.
    for base in (CALLER, 0x2A95520, 0x2DD8F00):
        require(image.fdes[base]["end"] == base+1604, "caller FDE")
        body = image.body(base, 1604)
        for p in (0x100, 0x4EF):
            require(body[p] == 0xe8 and base+p+5+struct.unpack_from("<i", body, p+1)[0]
                    == START, f"caller {base+p:#x}")
    runtime = image.body(CALLER, 1604)
    require(runtime[0xf6:0xfd] == bytes.fromhex("4c8dbf78010000") and
            runtime[0x4e5:0x4ec] == bytes.fromhex("498daf78010000"), "row strides")
    sites = image.frame(CALLER)["sites"]
    require((256, 5, 1242, 0) in sites and (1253, 15, 1592, 1) in sites, "caller LSDA")
    return slot


def compare(compiled, image):
    placed = place(compiled)
    target = image.body(START, SIZE)
    require(image.fdes[START]["end"] == START+SIZE and placed == target, "placed body")
    stats = byte_progress.compare(bytes.fromhex(compiled["body"]), target, compiled["fields"])
    require(stats["relocation_qualified"], "raw comparison")
    frame = image.frame(START)
    expected = json.loads(dump({k: frame[k] for k in FRAME_FIELDS}))
    require(compiled["frame"] == expected, "unwind")
    table = compiled["switch"]
    pos = image._offset(".rodata", TABLE)
    require(len(table) == 8 and struct.pack("<8i", *(START+x-TABLE for x in table))
            == image.data[pos:pos+32], "switch targets")
    helpers = {hex(dest): image.fdes[dest]["end"]-dest for _, dest in SITES.values()
               if dest not in GOT and dest not in (RESUME, TABLE)}
    return placed, dict(target=unwind.SHA256, start=START, end=START+SIZE, compiled=compiled,
                        raw_comparison=stats, placed_sha256=digest(placed), target_helpers=helpers,
                        endpoints={hex(p): hex(v) for p, (_, v) in SITES.items()},
                        got={hex(k): hex(v) for k, v in GOT.items()}, resume_slot=hex(context(image)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("builds", type=Path, nargs="?")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    path = HERE / "records.json"
    if args.builds:
        first, second = (extract(args.builds / name) for name in ("first", "second"))
        require(first == second, "repeat build")
        print("Two matching compiler extractions including switch, RELA and unwind records")
    else:
        require(not args.write, "writing requires two compiler builds")
        first = json.loads(path.read_bytes())["compiled"]
    placed, record = compare(first, unwind.load_target())
    print("RE-012 #3927 Linux x86-64 node #115", unwind.SHA256)
    print("Caller 0x2c83b40, ordinary 0x2c83c40, unwind 0x2c8402f, stride 376")
    print("FDE [0x230bc90,0x230bf97)", record["raw_comparison"])
    print("Switch", [hex(START+x) for x in first["switch"]])
    print("Unwind", first["frame"]["personality"], first["frame"]["sites"])
    for row in first["fields"]:
        p = row["offset"]
        dest = SITES[p][1]
        print(hex(p), row["type"], row["symbol"], hex(dest),
              row.get("compiled_section_bytes", "-"), record["target_helpers"].get(hex(dest), "-"))
    print("Placed", len(placed), digest(placed))
    if args.write:
        path.write_text(dump(record))
        (HERE / "placed.bin").write_bytes(placed)
    require(path.read_text() == dump(record) and (HERE / "placed.bin").read_bytes() == placed,
            "saved comparison")


if __name__ == "__main__":
    main()
