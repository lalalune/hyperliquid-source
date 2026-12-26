"""Replay the nine state setup relocations from the unlinked Rust body (MIT)."""
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / "RE-009-i3910-storage-dec25-state-setup"
spec = importlib.util.spec_from_file_location("state_setup", ORIGINAL / "verify.py")
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)
START = 0x548CE30
DROP = "_ZN4core3ptr78drop_in_place$LT$base..State$LT$base..Part$LT$base..K4$C$365_usize$GT$$GT$$GT$E"


def got_slots(image):
    """Index the node's GOT by relative addend or imported symbol, without reading call sites."""
    got = image.sec[".got"]
    symbols = image.sec[".dynsym"]
    strings = image.rows[symbols[6]][4]
    slots = {}
    for address, info, addend in image.rela(".rela.dyn"):
        if not got[3] <= address < got[3] + got[5]:
            continue
        if info == 8:  # R_X86_64_RELATIVE
            key = addend
        elif info & 0xffffffff == 6:  # R_X86_64_GLOB_DAT
            pos = symbols[4] + (info >> 32) * symbols[9]
            name, = struct.unpack_from("<I", image.b, pos)
            key = image.name(strings + name)
        else:
            continue
        slots.setdefault(key, []).append(address)
    return slots


def resolve(record, slots):
    # The old KNOWN key spells the drop symbol with length 73. The emitted
    # object uses 78. Bind that exact name to the recorded drop destination.
    addresses = {**source.KNOWN, DROP: 0x563E6B0}
    fields = []
    for field, site in zip(record["relocations"], record["sites"], strict=True):
        offset, symbol = field["offset"], site["symbol"]
        expected = int(site["destination"], 16)
        if offset != site["offset"] or field["width"] != 4 or field["addend"] != -4:
            raise ValueError("unexpected relocation geometry")
        if symbol == "memcpy":
            slot, = slots[symbol]
            if field["kind"] != 9 or slot != expected:
                raise ValueError("wrong memcpy slot")
        else:
            if expected != addresses[symbol]:
                raise ValueError("wrong recorded destination")
            if field["kind"] == 9:
                slot, = slots[expected]
            elif field["kind"] == 4:
                slot = expected
            else:
                raise ValueError("unsupported relocation")
        fields.append(dict(offset=offset, symbol=symbol, kind=field["kind"], address=slot))
    if len(fields) != 9:
        raise ValueError("incomplete placement")
    return fields


def place(body, fields):
    result = bytearray(body)
    end = 0
    for field in fields:
        offset = field["offset"]
        if offset < end or body[offset:offset + 4] != bytes(4):
            raise ValueError("overlapping or nonempty relocation")
        struct.pack_into("<i", result, offset, field["address"] - (START + offset + 4))
        end = offset + 4
    return bytes(result)


def replay(image):
    doc, bodies = source.committed()
    record, = doc["records"]
    body = bodies["with"][0]
    if source.sha(image.b) != source.TARGET_SHA256 or source.sha(body) != record["source_body_sha256"]:
        raise ValueError("unexpected input")
    fields = resolve(record, got_slots(image))
    placed = place(body, fields)
    # Only now compare with the target instructions and replay the original proof.
    target = image.read(START, len(body))
    if placed != target or source.analyse(bodies, image)[1] != [record]:
        raise ValueError("placement or original comparison differs")
    result = dict(id=record["id"], start=START, end=START + len(body), length=len(body),
                  source_offset=0, object_sha256=source.sha(body), source_body_sha256=source.sha(placed),
                  target_body_sha256=source.sha(target), relocations=[], placements=fields,
                  raw_equal_before=sum(a == b for a, b in zip(body, target)), raw_equal_after=len(body))
    return placed, dict(target_sha256=source.TARGET_SHA256, records=[result])


if __name__ == "__main__":
    placed, report = replay(source.Elf(source.TARGET))
    if placed != (HERE / "placed.bin").read_bytes() or report != json.loads((HERE / "comparison.json").read_bytes()):
        raise SystemExit("stale placement")
    print("0x548ce30: 2667 -> 2701 raw-equal bytes, 9 placements, 0 masks")
