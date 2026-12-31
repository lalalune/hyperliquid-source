"""Verify the complete owned cooldown filter and the shape of its state caller."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import unwind_compare_115 as uc

spec = importlib.util.spec_from_file_location("cooldown_build", HERE / "build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

START = 0x237c6f0
# Source field, kind, compiler symbol fragment, observed binding in node #115.
SITES = (
    (183, 4, "10dying_next", 0x2445700),
    (337, 4, "eligible", 0x2dd3fb0),
    (421, 9, "_rjem_malloc", 0x64df480),
    (860, 4, "10dying_next", 0x2445700),
    (997, 4, "eligible", 0x2dd3fb0),
    (1166, 4, "21do_reserve_and_handle", 0x231e050),
    (1273, 9, "_rjem_sdallocx", 0x64df4a0),
    (1331, 9, "_rjem_sdallocx", 0x64df4a0),
    (1367, 4, "10dying_next", 0x2445700),
    (1415, 4, "10dying_next", 0x2445700),
    (1478, 9, "12handle_error", 0x64df498),
    (1500, 4, "probe..Eligible", 0x2308050),
    (1508, 9, "panic_in_cleanup", 0x64df4c0),
    (1524, 4, "probe..Eligible", 0x2308050),
    (1555, 9, "_rjem_sdallocx", 0x64df4a0),
    (1563, 4, "_Unwind_Resume", 0x63f0a50),
    (1569, 9, "panic_in_cleanup", 0x64df4c0),
)


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def place(raw, meta):
    need(len(raw) == 1573, "extent")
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
    need(image.fdes[0x2e098e0]["end"] == 0x2e098e0 + 30816, "caller extent")
    pos = 0x2e0afe9
    op = image.body(pos, 5)
    need(op[0] == 0xe8 and pos + 5 + struct.unpack_from("<i", op, 1)[0] == START, "caller destination")
    # The caller writes two references at +72 and +80 in the iterator.
    args = image.body(pos - 37, 37)
    prefixes = ("4c898c24", "488d9c24", "48899c24", "488dbc24")
    need(all(args[i:i+4].hex() == p for i, p in zip(range(0, 32, 8), prefixes, strict=True)), "caller opcodes")
    state, now, sample, output = (struct.unpack_from("<I", args, i)[0] for i in range(4, 32, 8))
    need(args[32:36].hex() == "488d7424", "iterator argument")
    need((state-args[36], sample-args[36], now, output) == (72, 80, 0x3a0, 0x4b0), "captures")
    # Address of the final row boundary is pointer + (length * 5) * 8.
    end = image.body(0x2e0b045, 16)
    need(end[:4].hex() == "488b8424" and struct.unpack_from("<I", end, 4)[0] == output+8 and
         end[8:].hex() == "4b8d0cb6488d0cc8", "row size")
    need(image.body(0x2dd3fbe, 6).hex() == "488b07488b10", "predicate indirection")


def check(image, raw, meta):
    caller(image)
    code = place(raw, meta)
    need(image.fdes[START]["end"] == START + len(code), "node extent")
    target = image.body(START, len(code))
    need(target == code, "placed code")
    need(sum(x == y for x, y in zip(raw, target, strict=True)) == 1511, "raw count")
    frame = json.loads(json.dumps(image.frame(START), default=bytes.hex))
    need(all(frame[k] == meta["frame"][k] for k in (*uc.FIELDS, "sites", "filters")), "unwind")
    for addr, size in ((0x2445700, 938), (0x2dd3fb0, 864), (0x231e050, 142), (0x2308050, 90)):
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
        need(len(control) == 1358, "address width control")
    if args.test_model:
        builder.test_model()
    print("Cooldown filter: 1511 raw, 1505/1505 outside fields, 1573/1573 placed, unwind equal")


if __name__ == "__main__":
    main()
