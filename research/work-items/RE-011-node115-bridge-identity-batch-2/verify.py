"""Resolve all withdrawal wrapper relocations using disjoint node #115 evidence."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name("RE-011-node115-bridge-identity-batch-1")
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x44d83f0, 0x44d8583


def resolve(image):
    secs = {s["name"]: s for s in sections(image)}
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    require(fdes[START] == END, "withdraw FDE")

    def read(name, va=None, size=None):
        s = secs[name]
        off = 0 if va is None else va - s["address"]
        length = s["size"] if size is None else size
        require(0 <= off <= s["size"] - length, "outside " + name)
        start = s["offset"] + off
        return image[start:start + length]

    def reference(va, opcode):
        prefix = bytes.fromhex(opcode)
        insn = read(".text", va, len(prefix) + 4)
        require(insn.startswith(prefix), f"witness opcode {va:#x}")
        return va + len(insn) + struct.unpack_from("<i", insn, len(prefix))[0]

    def unique_literal(value):
        pool = read(".rodata")
        require(pool.count(value) == 1, "literal multiplicity")
        return secs[".rodata"]["address"] + pool.index(value)

    rels = {va: dest for va, kind, dest in struct.iter_unpack("<QQq", read(".rela.dyn"))
            if kind == 8}
    path = unique_literal(b"l1/src/bridge2.rs")

    def location(line, col):
        candidates = [va for va, dest in rels.items() if dest == path and
                      read(".data.rel.ro", va + 8, 16) == struct.pack("<QII", 17, line, col)]
        va, = candidates
        return va

    # Select the singleton mutation helper by its two distinct return tags.
    candidates = []
    for va, end in fdes.items():
        if end - va != 562:
            continue
        code = read(".text", va, 562)
        if bytes.fromhex("66 b8 9e 00") in code and bytes.fromhex("66 b8 a2 01") in code:
            candidates.append(va)
    insert, = candidates
    require(reference(insert + 0x1e, "e8") == 0x3ccc690, "outer entry")
    require(reference(insert + 0xb7, "e8") == 0x37079a0, "nested singleton")
    expect = reference(insert + 0x213, "ff 15")

    # A separate 433-byte caller has the same Result failure, vtable and unwind.
    require(fdes[0x4527670] == 0x4527821, "failure witness")
    unwrap_message = reference(0x45277df, "48 8d 3d")
    require(read(".rodata", unwrap_message, 43) ==
            b"called `Result::unwrap()` on an `Err` value", "unwrap diagnostic")
    error_vtable = reference(0x45277e6, "48 8d 0d")
    drop = reference(0x452780e, "e8")
    require(rels[error_vtable] == drop and
            read(".data.rel.ro", error_vtable + 8, 16) == struct.pack("<QQ", 112, 16),
            "error layout/drop")
    unwind = reference(0x4527816, "e8")
    cleanup = reference(0x452781b, "ff 15")
    require(reference(insert + 0x227, "e8") == unwind and
            reference(insert + 0x22c, "ff 15") == cleanup, "cleanup disagreement")

    # Previous bridge FDE uses the same LazyLock. Its state is at cell +24.
    require(fdes[0x44d7f10] == 0x44d83e2, "mode witness")
    cell = reference(0x44d8341, "48 8d 05")
    require(cell + 24 == reference(0x44d835d, "48 8d 3d") and
            rels[cell] == 0x1568de0, "build mode cell")
    return dict(insert=insert, mode=cell, unwrap_message=unwrap_message,
                error_vtable=error_vtable, unwrap_location=location(145, 95),
                unwrap_failed=reference(0x45277fe, "ff 15"),
                balance_message=unique_literal(b"bridge2 withdrawal balance bug"),
                balance_location=location(147, 68), expect_failed=expect,
                once_vtable=reference(0x44d8364, "48 8d 0d"),
                once_location=reference(0x44d836b, "4c 8d 05"),
                once_call=reference(0x44d837c, "ff 15"),
                drop=drop, unwind=unwind, cleanup=cleanup)


# In .rela.text.withdraw order. GOTPCREL bindings denote slots, not callees.
BINDINGS = [
    (4, "insert"), (2, "mode"), (2, "unwrap_message"), (2, "error_vtable"),
    (2, "unwrap_location"), (9, "unwrap_failed"), (2, "balance_message"),
    (2, "balance_location"), (9, "expect_failed"), (2, "mode"), (2, "mode"),
    (2, "once_vtable"), (2, "once_location"), (9, "once_call"),
    (4, "drop"), (4, "unwind"), (9, "cleanup"),
]


def place(body, rows, symbols):
    output = bytearray(body)
    for (kind, name), row in zip(BINDINGS, rows, strict=True):
        off = row["offset"]
        require(row["type"] == kind and row["width"] == 4 and
                output[off:off + 4] == bytes(4), "unexpected RELA field")
        displacement = symbols[name] + row["addend"] - (START + off)
        struct.pack_into("<i", output, off, displacement)
    return bytes(output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = bytearray((ROOT / "artifacts/node/115/hl-node").read_bytes())
    require(digest(image) == SHA, "node digest")
    text, = [s for s in sections(image) if s["name"] == ".text"]
    off = START - text["address"] + text["offset"]
    target = bytes(image[off:off + END - START])
    image[off:off + len(target)] = bytes(len(target))
    symbols = resolve(image)
    body = (BASE / "body.bin").read_bytes()
    # Discard the captured addresses recorded in batch 1 before placement.
    rows = [{k: r[k] for k in ("offset", "width", "type", "addend")}
            for r in json.loads((BASE / "records.json").read_text())["relocations"]]
    linked = place(body, rows, symbols)
    result = compare(linked, target, [])
    require(result["raw_equal"], "link mismatch")
    for idx in range(len(rows)):
        shifted = rows.copy()
        shifted[idx] = dict(rows[idx], addend=rows[idx]["addend"] + 8)
        require(place(body, shifted, symbols) != target, "shift undetected")
    restored = bytearray(linked)
    for row in rows:
        restored[row["offset"]:row["offset"] + 4] = bytes(4)
    require(restored == body, "non-RELA edit")
    for i, (_, name) in enumerate(BINDINGS):
        rows[i]["binding"] = name
    report = dict(target_sha256=SHA, start=START, end=END, input_sha256=digest(body),
                  placed_sha256=digest(linked), bindings={k: hex(v) for k, v in symbols.items()},
                  placements=rows, comparison=result, shifts_rejected=len(rows),
                  restoration_sha256=digest(restored))
    for name, value in [("placed.bin", linked),
                        ("records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, name + " drift")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
