"""Check the complete #115 task launch, using observed call and data addresses."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import unwind_compare_115 as uc

spec = importlib.util.spec_from_file_location("updater_build", HERE / "build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
need = builder.need
START = 0x5a7e360
# Offsets and kinds come from the compiler. Destination addresses are node inputs.
SITES = (
    (89, 4, "clone_subtree", 0x521b4d0),
    (205, 9, "_rjem_malloc", 0x64df480),
    (232, 9, "memcpy", 0x64df508),
    (238, 2, "4INIT", 0x64f03d8),
    (249, 2, "anon.", 0x93b78b),
    (256, 2, "anon.", 0x64b8fa0),
    (274, 4, "6submit", 0x15d6730),
    (303, 9, "handle_alloc_error", 0x64df490),
    (327, 2, "4INIT", 0x64f03d8),
    (334, 2, "anon.", 0x6401200),
    (341, 2, "anon.", 0x6401480),
    (354, 9, "Once4call", 0x64df9f0),
    (363, 2, "anon.", 0x64a3eb8),
    (369, 9, "unwrap_failed", 0x64df830),
    (381, 2, "anon.", 0x64b8fa0),
    (389, 4, "drop_in_place", 0x15dacd0),
    (397, 9, "panic_in_cleanup", 0x64df4c0),
    (417, 9, "drop_slow", 0x64e6f20),
    (434, 9, "drop_slow", 0x64e72c0),
    (442, 9, "panic_in_cleanup", 0x64df4c0),
    (455, 4, "node_ip_updater", 0x5a3be70),
    (463, 4, "_Unwind_Resume", 0x63f0a50),
    (469, 9, "panic_in_cleanup", 0x64df4c0),
)


def place(raw, compiler):
    need(len(raw) == 473, "compiler extent")
    out = bytearray(raw)
    for (offset, kind, role, addr), field, symbol in zip(
            SITES, compiler["fields"], compiler["symbols"], strict=True):
        need(field == dict(offset=offset, kind=kind, addend=-4), "field")
        need(role in symbol, "symbol")
        need(raw[offset:offset+4] == bytes(4), "placeholder")
        struct.pack_into("<i", out, offset, addr - START - offset - 4)
    return bytes(out)


def check(image, raw, compiler):
    code = place(raw, compiler)
    need(image.fdes[START]["end"] == START + len(code), "node extent")
    target = image.body(START, len(code))
    need(code == target, "placed code")
    need(sum(a == b for a, b in zip(raw, target, strict=True)) == 399, "raw count")
    node = json.loads(json.dumps(image.frame(START), default=bytes.hex))
    frame = compiler["frame"]
    need(all(frame[k] == node[k] for k in (*uc.FIELDS, "sites", "filters")), "unwind")
    off = image._offset(".rodata", 0x93b78b)
    need(image.data[off:off+15] == b"node_ip_updater", "task name")
    off = image._offset(".data.rel.ro", 0x64b8fa0)
    need(struct.unpack_from("<QQ", image.data, off+8) == (320, 8), "task layout")
    for slot, dest in ((0x64b8fa0, 0x5a3be70), (0x64b8fb8, 0x5a7e540),
                       (0x64e6f20, 0x5a8ca60), (0x64e72c0, 0x5a8c530),
                       (0x6401480, 0x4326c1), (0x64a3eb8, 0x4449e9)):
        need(image.slots[slot] == hex(dest), "node relocation")
    for addr, size in ((0x5a3be70, 1075), (0x5a7e540, 3669), (0x521b4d0, 968),
                       (0x15d6730, 1733), (0x15dacd0, 99)):
        need(image.fdes[addr]["end"] == addr+size, "helper extent")
    for addr, expected in ((0x6401480, (14, 215, 36)), (0x64a3eb8, (90, 306, 46))):
        off = image._offset(".data.rel.ro", addr)
        need(struct.unpack_from("<QII", image.data, off+8) == expected, "location")
    return code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    raw = (HERE / "object.bin").read_bytes()
    compiler = json.loads((HERE / "compiler.json").read_text())
    image = uc.load_target()
    code = check(image, raw, compiler)
    need(code == (HERE / "linked.bin").read_bytes(), "stored placement")
    if args.rebuild:
        rebuilt, meta = builder.build(uc)
        need(rebuilt == raw and meta["fields"] == compiler["fields"], "rebuild")
        need(check(image, rebuilt, meta) == code, "rebuilt roles and unwind")
        control, control_meta = builder.build(uc, control=True)
        need(control_meta["fields"] == meta["fields"] and len(control) == len(raw), "control layout")
        need(sum(x != y for x, y in zip(control, raw, strict=True)) == 66, "capture order")
    print("Task launch: 399 raw, 381/381 outside fields, 473/473 placed, unwind equal")


if __name__ == "__main__":
    main()
