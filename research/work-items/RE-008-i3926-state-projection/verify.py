"""Separate static behavior and unequal-length evidence for state row projection."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import unwind_compare_115 as uc


def local(name):
    spec = importlib.util.spec_from_file_location("projection_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = local("build")
replay = local("replay")
START = replay.START
need = replay.need
# Compiler offset, node offset, relocation kind, role, observed address.
SITES = (
    (141, 141, 4, "9tree_next", 0x513c2f0),
    (236, 250, 9, "signed_duration_since", 0x64e0fc0),
    (289, 303, 2, ".LCPI", 0x458d50),
    (319, 333, 2, ".LCPI", 0x459010),
    (413, 429, 9, "memcmp", 0x64dfb50),
    (592, 600, 4, "lookup", 0x57f6cd0),
    (829, 895, 9, "handle_error", 0x64df498),
    (846, 915, 9, "_rjem_malloc", 0x64df480),
    (1165, 1204, 4, "do_reserve_and_handle", 0x5963a10),
    (1417, 1430, 4, "9tree_next", 0x513c2f0),
    (1522, 1551, 9, "signed_duration_since", 0x64e0fc0),
    (1578, 1607, 2, ".LCPI", 0x458d50),
    (1608, 1637, 2, ".LCPI", 0x459010),
    (1768, 1816, 9, "memcmp", 0x64dfb50),
    (1904, 1952, 4, "lookup", 0x57f6cd0),
    (2259, 2252, 9, "handle_error", 0x64df498),
    (2293, 2286, 9, "_rjem_sdallocx", 0x64df4a0),
    (2301, 2294, 4, "_Unwind_Resume", 0x63f0a50),
)


def check(image, body, meta):
    need(len(body) == 2305 and image.fdes[START]["end"] == START + 2298, "unequal extents")
    for caller, size, site, target in ((0x2e11b00, 8506, 0x2e132b8, 0x4d54540),
                                       (0x4d54540, 371, 0x4d54589, START)):
        need(image.fdes[caller]["end"] == caller + size and caller < site < caller + size, "caller extent")
        op = image.body(site, 5)
        need(op[0] == 0xe8 and site+5+struct.unpack_from("<i", op, 1)[0] == target, "caller")
    for slot, dest in ((0x64e0fc0, 0x162a290), (0x64df480, 0x6355830),
                       (0x64df4a0, 0x635de30), (0x64df498, 0x141e264)):
        need(image.slots[slot] == hex(dest), "helper slot")
    for addr, size in ((0x513c2f0, 540), (0x57f6cd0, 509), (0x5963a10, 142), (0x162a290, 411)):
        need(image.fdes[addr]["end"] == addr + size, "helper extent")
    bindings = {}
    for (i, j, kind, role, addr), field in zip(SITES, meta["fields"], strict=True):
        need(field["offset"] == i and field["kind"] == kind and field["addend"] == -4, "compiler field")
        need(body[i:i+4] == bytes(4) and role in field["symbol"], "compiler role")
        need(bindings.setdefault(addr, field["symbol"]) == field["symbol"], "reused binding")
        displacement, = struct.unpack("<i", image.body(START + j, 4))
        need(START + j + 4 + displacement == addr, "node destination")
        if kind == 2:
            off = image._offset(".rodata", addr)
            number = 1e9 if addr == 0x458d50 else float("inf")
            need(bytes.fromhex(field["double"]) == image.data[off:off+8] == struct.pack("<d", number),
                 "time constant")
    frame = json.loads(json.dumps(image.frame(START), default=bytes.hex))
    diffs = [k for k in uc.FIELDS if frame[k] != meta["frame"][k]]
    need(diffs == ["range", "cfa", "lsda"] and meta["frame"]["range"] == len(body), "unwind")
    need(frame["sites"] != meta["frame"]["sites"], "exception table")
    return dict(node_sha256=hashlib.sha256(image.body(START, 2298)).hexdigest(),
                source_sha256=hashlib.sha256(body).hexdigest(), source=meta,
                comparisons=[list(s) for s in SITES], node_sites=frame["sites"], unequal=diffs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--test-model", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    body = (HERE / "object.bin").read_bytes()
    report = json.loads((HERE / "records.json").read_text())
    lines, seen = replay.cases(image.data)
    need(lines == report["cases"] and seen == report["visited"], "replay")
    record = report["comparison"]
    need(check(image, body, record["source"]) == record, "comparison")
    if args.rebuild:
        (raw, compiler), (changed, control) = builder.objects(uc)
        need(raw == body and check(image, raw, compiler) == record, "rebuild")
        need(changed == raw, "divisor should be in the constant pool")
        try:
            check(image, changed, control)
        except ValueError as error:
            need(str(error) == "time constant", "wrong negative control")
        else:
            raise ValueError("wrong divisor accepted")
    if args.test_model:
        need(builder.model() == lines, "Rust model disagrees with interpreter")
    print("State rows: 36 cases, 2305 Rust bytes versus 2298 in node, no aligned credit")


if __name__ == "__main__":
    main()
