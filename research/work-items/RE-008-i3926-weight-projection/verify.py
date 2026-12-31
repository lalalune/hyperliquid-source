"""Verify the owned stake-row projection in the consensus validator-set caller."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import unwind_compare_115 as uc

spec = importlib.util.spec_from_file_location("weights_build", HERE / "build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

START = 0x5acae30
# Source field, kind, compiler symbol fragment, observed binding in node #115.
SITES = (
    (134, 4, "10dying_next", 0x51dcbd0),
    (254, 9, "memcmp", 0x64dfb50),
    (559, 9, "12handle_error", 0x64df498),
    (570, 9, "_rjem_malloc", 0x64df480),
    (923, 4, "10dying_next", 0x51dcbd0),
    (1109, 9, "memcmp", 0x64dfb50),
    (1359, 4, "21do_reserve_and_handle", 0x5963a10),
    (1469, 9, "_rjem_sdallocx", 0x64df4a0),
    (1509, 9, "_rjem_sdallocx", 0x64df4a0),
    (1527, 4, "10dying_next", 0x51dcbd0),
    (1559, 4, "10dying_next", 0x51dcbd0),
    (1656, 4, "probe..adjust..", 0x5b1a6c0),
    (1683, 9, "_rjem_sdallocx", 0x64df4a0),
    (1691, 4, "_Unwind_Resume", 0x63f0a50),
    (1697, 9, "panic_in_cleanup", 0x64df4c0),
    (1708, 4, "probe..adjust..", 0x5b1a6c0),
    (1716, 4, "_Unwind_Resume", 0x63f0a50),
    (1722, 9, "panic_in_cleanup", 0x64df4c0),
)


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def place(raw, meta):
    need(len(raw) == 1726, "extent")
    out = bytearray(raw)
    seen = {}
    for (i, kind, role, addr), field, symbol in zip(
            SITES, meta["fields"], meta["symbols"], strict=True):
        need(field == dict(offset=i, kind=kind, addend=-4), "compiler field")
        need(role in symbol and symbol == seen.setdefault(addr, symbol), "symbol role")
        need(raw[i:i+4] == bytes(4), "placeholder")
        struct.pack_into("<i", out, i, addr - START - i - 4)
    return bytes(out)


def caller(image):
    need(image.fdes[0x595cb30]["end"] == 0x595cb30 + 6792, "caller extent")
    pos = 0x595d669
    op = image.body(pos, 5)
    need(op[0] == 0xe8 and pos + 5 + struct.unpack_from("<i", op, 1)[0] == START, "caller destination")
    # Stack-relative operands of the stores and LEAs immediately before the call.
    args = image.body(pos - 40, 40)
    prefixes = ("4c89ac24", "488d8424", "48898424", "488dbc24", "488db424")
    need(all(args[i:i+4].hex() == p for i, p in zip(range(0, 40, 8), prefixes, strict=True)), "caller opcodes")
    members, amount, amount_ref, out, iterator = (struct.unpack_from("<I", args, i)[0] for i in range(4, 40, 8))
    need((members - iterator, amount_ref - iterator) == (72, 80) and amount + 8 == out, "captures")
    need(image.body(pos + 24, 4) == bytes.fromhex("48c1e005"), "row size")


def check(image, raw, meta):
    caller(image)
    code = place(raw, meta)
    need(image.fdes[START]["end"] == START + len(code), "node extent")
    target = image.body(START, len(code))
    need(target == code, "placed code")
    need(sum(x == y for x, y in zip(raw, target, strict=True)) == 1667, "raw count")
    frame = json.loads(json.dumps(image.frame(START), default=bytes.hex))
    need(all(frame[k] == meta["frame"][k] for k in (*uc.FIELDS, "sites", "filters")), "unwind")
    for addr, size in ((0x51dcbd0, 938), (0x5963a10, 142), (0x5b1a6c0, 90)):
        need(image.fdes[addr]["end"] == addr+size, "helper extent")
    for slot, address in ((0x64df498, 0x141e264), (0x64df480, 0x6355830),
                          (0x64df4a0, 0x635de30), (0x64df4c0, 0x1680cab)):
        need(image.slots[slot] == hex(address), "helper slot")
    return code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--test-model", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    raw = (HERE / "object.bin").read_bytes()
    meta = json.loads((HERE / "compiler.json").read_text())
    code = check(image, raw, meta)
    need(code == (HERE / "linked.bin").read_bytes(), "stored placement")
    if args.rebuild:
        obj, compiler = builder.build(uc)
        need(obj == raw and check(image, obj, compiler) == code, "rebuild")
        control, _ = builder.build(uc, control=True)
        need(len(control) == 1710, "multiplier control")
    if args.test_model:
        builder.test_model()
    print("Weight projection: 1667 raw, 1654/1654 outside fields, 1726/1726 placed, unwind equal")


if __name__ == "__main__":
    main()
