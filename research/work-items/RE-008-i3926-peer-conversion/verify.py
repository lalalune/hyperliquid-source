"""Compare the entire decoded peer response converter, including unwinding."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import unwind_compare_115 as uc

spec = importlib.util.spec_from_file_location("peer_build", HERE / "build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

START = 0x4fae2f0
# Compiler groups are ordered by first reference to a distinct full symbol.
# The two Vec drops share the same readable name but differ in specialization.
ROLES = (
    ("Vec$LT$T$C$A$GT", 0x5b50990),
    ("memcpy", 0x64df508),
    ("8identify", 0x57e8d40),
    ("Hasher$GT$6update", 0x64e0148),
    ("Hasher$GT$8finalize", 0x64e0150),
    ("SpecFromIterNested", 0x5acc6d0),
    ("8grow_one", 0x64ebb88),
    ("9drop_slow", 0x64e4cb8),
    ("_rjem_sdallocx", 0x64df4a0),
    ("types..Justification", 0x4f34080),
    ("into_iter..IntoIter", 0x59ce170),
    ("Vec$LT$T$C$A$GT", 0x5b4db60),
    ("drop_in_place$LT$types..VerifiedPayload", 0x4f335c0),
    ("panic_in_cleanup", 0x64df4c0),
    ("_Unwind_Resume", 0x63f0a50),
    ("Vec$LT$alloc..sync..Arc", 0x4f34540),
    ("drop_in_place$LT$types..Signed", 0x4f2ea30),
    ("Vec$LT$types..VerifiedPayload", 0x4f34be0),
)
# Object offset, relocation kind, symbol group.
SITES = (
    (60, 4, 0), (235, 9, 1), (325, 9, 1), (428, 4, 2), (811, 9, 3),
    (836, 9, 1), (858, 9, 4), (1066, 4, 5), (1178, 9, 1), (1269, 9, 6),
    (1340, 9, 7), (1413, 9, 8), (1446, 9, 8), (1459, 4, 9), (1469, 4, 10),
    (1479, 4, 11), (1509, 9, 8), (1568, 4, 10), (1626, 4, 12), (1637, 9, 13),
    (1718, 9, 8), (1726, 4, 14), (1788, 9, 8), (1836, 9, 13), (1869, 4, 15),
    (1882, 4, 16), (1892, 4, 10), (1902, 4, 17), (1910, 4, 14), (1916, 9, 13),
)


def need(ok, why):
    if not ok:
        raise ValueError(why)


def place(body, meta):
    need(len(body) == 1920, "object extent")
    code = bytearray(body)
    seen = {}
    for (offset, kind, group), field, (symbol, number) in zip(
            SITES, meta["fields"], meta["symbols"], strict=True):
        role, dest = ROLES[group]
        need(field == dict(offset=offset, kind=kind, addend=-4), "compiler field")
        need(group == number and role in symbol and seen.setdefault(group, symbol) == symbol, "symbol group")
        need(body[offset:offset+4] == bytes(4), "placeholder")
        struct.pack_into("<i", code, offset, dest - START - offset - 4)
    need(len(seen) == len(ROLES), "role coverage")
    return bytes(code)


def check(image, body, meta):
    code = place(body, meta)
    need(image.fdes[START]["end"] == START+len(code), "node extent")
    target = image.body(START, len(code))
    need(target == code, "placed function")
    need(sum(x == y for x, y in zip(body, target, strict=True)) == 1807, "raw count")
    frame = json.loads(json.dumps(image.frame(START), default=bytes.hex))
    need(all(meta["frame"][k] == frame[k] for k in (*uc.FIELDS, "sites", "filters")), "unwind")
    call = image.body(0x59f89ca, 6)
    need(image.fdes[0x59f73d0]["end"] == 0x59f73d0 + 9403 and call[:2] == b"\xff\x15" and
         0x59f89d0 + struct.unpack_from("<i", call, 2)[0] == 0x64ebb80, "caller")
    for slot, dest in ((0x64ebb80, START), (0x64e0148, 0x5cda910), (0x64e0150, 0x5cdad40),
                       (0x64ebb88, 0x59635e0), (0x64e4cb8, 0x5a8e7c0),
                       (0x64df4a0, 0x635de30), (0x64df4c0, 0x1680cab)):
        need(image.slots[slot] == hex(dest), "slot")
    for addr, length in ((0x5b50990, 183), (0x57e8d40, 831), (0x5acc6d0, 483), (0x4f34080, 443),
                         (0x59ce170, 194), (0x5b4db60, 183), (0x4f335c0, 336), (0x4f34540, 240),
                         (0x4f2ea30, 44), (0x4f34be0, 92), (0x59635e0, 100), (0x5a8e7c0, 57)):
        need(image.fdes[addr]["end"] == addr+length, "helper extent")
    return code


def field_order(body, changed):
    need(len(changed) == len(body), "control length")
    diff = [i for i, (x, y) in enumerate(zip(body, changed, strict=True)) if x != y]
    need(len(diff) == 48 and diff[0] == 1182 and diff[-1] == 1240, "field order control")
    return diff


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--test-model", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    body = (HERE / "object.bin").read_bytes()
    meta = json.loads((HERE / "compiler.json").read_text())
    code = check(image, body, meta)
    need(code == (HERE / "linked.bin").read_bytes(), "stored body")
    if args.rebuild:
        (raw, compiler), (control, alt) = builder.objects(uc)
        need(raw == body and check(image, raw, compiler) == code, "rebuild")
        need(compiler["fields"] == alt["fields"] and compiler["frame"] == alt["frame"], "control layout")
        field_order(raw, control)
    if args.test_model:
        builder.test_model()
    print("Peer conversion: 1807 raw, 1800/1800 outside fields, 1920/1920 placed, unwind equal")


if __name__ == "__main__":
    main()
