"""RE-001 #3906. Re-encode the outstanding Foundation operands from ELF destinations."""
from collections import Counter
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

BASE = HERE.parent / "RE-001-node115-agy-foundation-relocation-fields/verify.py"
audit = runpy.run_path(str(BASE))
require = audit["check"]
FIRST_PARTY = {0x2327610, 0x23fdb60, 0x3fc1c70, 0x4fc1660}
STARTS = FIRST_PARTY | {
    0x15d2ed0, 0x15d3400, 0x15d3a10, 0x15d40f0, 0x15d46d0, 0x15d8450, 0x15d8530,
    0x2b1d460, 0x2b27960, 0x2b2b3f0, 0x2cf08b0, 0x476a390, 0x596f010, 0x598b6c0,
    0x598fa00, 0x59acf10, 0x59adf80,
}


def digest(data):
    return sha256(data).hexdigest()


def relax(prefix):
    """Encode the register-preserving GOTTPOFF MOV/ADD relaxations seen in this set."""
    rex, op, modrm = prefix
    require(rex in (0x48, 0x4c) and modrm & 0xc7 == 5, "RIP TLS operand")
    reg = (modrm >> 3) & 7
    if op == 0x8b:
        return bytes((0x49 if rex == 0x4c else 0x48, 0xc7, 0xc0 | reg))
    require(op == 3 and reg != 4, "TLS ADD register")
    return bytes((0x4d if rex == 0x4c else 0x48, 0x8d, 0x80 | reg << 3 | reg))


def place(start, raw, fields):
    result = bytearray(raw)
    last = 0
    for field in fields:
        pos = field["offset"]
        kind = field["kind"]
        dest = int(field["destination"], 16)
        begin = pos-3 if kind == 22 else pos
        require(last <= begin and raw[pos:pos+4] == bytes(4), "nonzero or overlapping field")
        if kind == 22:
            require(field["relaxation"] == "gottpoff-ie-le", "TLS relaxation")
            result[begin:pos] = relax(raw[begin:pos])
            value = dest
        elif kind == 23:
            value = field["tls_offset"] + field["addend"]
            require(value == dest, "TLS offset plus addend")
        else:
            if field["addend"] == 20:
                require(start == 0x4fc1660 and pos in (657, 1256) and kind == 2 and
                        dest == 0x64f01c0 and field["section"] == ".data", "REPORT field")
            else:
                require(kind in (2, 4, 9) and field["addend"] == -4, "PC-relative field")
            value = dest + field["addend"] - (start + pos)
        struct.pack_into("<i", result, pos, value)
        last = pos + 4
    return bytes(result)


def measure(original):
    image = audit["NodeImage"]()
    ends = {f["start"]: f["end"] for f in eh_frame_records(image.raw)[1]}
    require(len(original) == len(STARTS) and {w["start"] for w in original} == STARTS, "listed set")
    records, blob = [], bytearray()
    counts = Counter()
    for w in sorted(original, key=lambda w: w["start"]):
        start = w["start"]
        size = w["end"] - start
        require(ends[start] == w["end"] and w["target"] == "node115", "extent or target")
        require(w["component"] == "foundation" and bool(w.get("dependency")) == (start not in FIRST_PARTY), "dependency attribution")
        raw = audit["load_source_bytes"](dict(w, size=size))
        target = image.read_text(start, size)
        require(digest(target) == w["target_body_sha256"] and raw != target, "target or already placed")
        fields = []
        for rel in sorted(audit["load_relocations"](w), key=lambda r: r["offset"]):
            f, extra = audit["validate_operand_and_dest"](image, start, raw, target, rel)
            require(len(extra) == (3 if f["kind"] == 22 else 0), "relaxation extent")
            if f["kind"] == 23:
                f["tls_offset"] = rel["tls_offset"]
            fields.append(f)
            counts[f["kind"]] += 1
        body = place(start, raw, fields)
        require(body == target, f"placed mismatch {start:#x}")
        equal = sum(x == y for x, y in zip(raw, target))
        print(hex(start), w.get("dependency", "first-party"), equal, "/", size, "fields", len(fields), digest(body), flush=True)
        records.append(dict(id=w["id"], start=start, end=w["end"], offset=len(blob),
                            raw_equal_bytes=equal, fields=fields, prior_candidate=w))
        blob.extend(body)
    print("types", sorted(counts.items()), flush=True)
    print("bodies", len(records), "raw before", sum(r["raw_equal_bytes"] for r in records),
          "after", len(blob), "fields", sum(counts.values()), flush=True)
    return bytes(blob), dict(target_sha256=audit["TARGET_SHA256"], records=records)


def main():
    doc = HERE / "records.json"
    placed = HERE / "placed.bin"
    original = [r["prior_candidate"] for r in json.loads(doc.read_bytes())["records"]]
    print("node #115", audit["TARGET_SHA256"], flush=True)
    blob, result = measure(original)
    encoded = (json.dumps(result, indent=1)+"\n").encode()
    require(placed.read_bytes() == blob and doc.read_bytes() == encoded, "replay drift")


if __name__ == "__main__":
    main()
