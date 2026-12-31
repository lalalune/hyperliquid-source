"""RE-001 #3906. Bind three complete #115 functions using the filed ELF operands."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records  # noqa: E402

AUDIT = runpy.run_path(str(HERE.parent / "RE-001-node115-agy-foundation-relocation-fields/verify.py"))
check = AUDIT["check"]
SIZES = {0x1573090: 6061, 0x2d9b800: 9346, 0x3cc0bb0: 9346}


def fill(start, body, fields):
    out = bytearray(body)
    last = 0
    tables = []
    for f in fields:
        pos, kind = f["offset"], f["kind"]
        check(pos >= last and body[pos:pos+4] == bytes(4), "nonzero or overlapping field")
        check(kind in (2, 4, 9) and ("slot" in f) == (kind == 9), "operand kind")
        dest = int(f.get("slot", f["target"]), 16)
        # These packets report effective addresses, including offsets within a section.
        if "table" in f:
            check(kind == 2 and start != 0x1573090, "unexpected table")
            tables.append((dest, f["addend"], len(f["table"])))
        else:
            check(f["addend"] == -4, "unexpected addend")
        struct.pack_into("<i", out, pos, dest - start - pos - 4)
        last = pos+4
    if start != 0x1573090:
        check(len(tables) == 3, "expected three jump tables")
        base = tables[0][0]
        check(tables == [(base, -4, 113), (base+452, 448, 18), (base+524, 520, 6)],
              "table section offsets")
    return bytes(out)


def table_bytes(start, base, entries):
    check(all(0 <= off < SIZES[start] for off in entries), "jump leaves FDE")
    return b"".join(struct.pack("<i", start+off-base) for off in entries)


def compare(original):
    img = AUDIT["NodeImage"]()
    ro = img.secs[".rodata"]
    ends = {r["start"]: r["end"] for r in eh_frame_records(img.raw)[1]}
    check([w["start"] for w in original] == list(SIZES), "input order or set")
    blob, tables = bytearray(), bytearray()
    for w in original:
        start = w["start"]
        size = SIZES[start]
        check(w["component"] == "foundation" and w["target"] == "node115", "component or target")
        check(ends[start] == start+size == w["end"], "incomplete FDE")
        body = AUDIT["load_source_bytes"](dict(w, size=size))
        fields = AUDIT["load_relocations"](w)
        placed = fill(start, body, fields)
        # The first read of this target function follows encoding of all its operands.
        target = img.read_text(start, size)
        check(sha256(target).hexdigest() == w["target_body_sha256"] and placed == target,
              f"placed text {start:#x}")
        count = 0
        for f in fields:
            checked, extra = AUDIT["validate_operand_and_dest"](img, start, body, target, f)
            address = int(f.get("slot", f["target"]), 16)
            check(not extra and int(checked["destination"], 16)+f["addend"]+4 == address, "destination")
            if "table" in f:
                raw = table_bytes(start, address, f["table"])
                off = address-ro["address"]
                check(0 <= off <= ro["size"]-len(raw), "table bounds")
                offset = ro["offset"]+off
                check(img.raw[offset:offset+len(raw)] == raw, "jump table displacement")
                tables.extend(raw)
                count += len(f["table"])
        print(hex(start), sum(x == y for x, y in zip(body, target)), "->", size,
              "fields", len(fields), "jump slots", count, sha256(placed).hexdigest(), flush=True)
        blob.extend(placed)
    return bytes(blob), bytes(tables)


if __name__ == "__main__":
    print("node #115", AUDIT["TARGET_SHA256"], flush=True)
    inputs = json.loads((HERE / "inputs.json").read_bytes())
    check(inputs["target_sha256"] == AUDIT["TARGET_SHA256"], "input digest")
    code, data = compare(inputs["windows"])
    check(code == (HERE / "placed.bin").read_bytes(), "placed output")
    check(data == (HERE / "jumps.bin").read_bytes(), "table output")
    print("PASS", len(code), "code bytes and", len(data), "jump table bytes", flush=True)
