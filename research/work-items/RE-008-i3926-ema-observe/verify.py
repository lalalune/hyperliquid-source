"""Static comparison of the complete node #115 consensus EMA update."""
import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START, SIZE = 0x5a72580, 846
# offset -> (compiler symbol fragment, selected node FDE, extent)
HELPERS = {
    106: ("overflowing_add_signed", 0x162a9a0, 354),
    213: ("add_days", 0x16290d0, 556),
    410: ("signed_duration_since", 0x162a290, 411),
    554: ("exp", None, None),
    692: ("fma", 0x63f0210, 17),
    842: ("panicking5panic", 0x1680e60, 18),
}
VALUES = {
    266: bytes.fromhex("ded6ff7f7f510100ffc99a3b"), 379: struct.pack("<d", 1.0),
    463: struct.pack("<d", 1e9), 483: struct.pack("<d", float("inf")),
    548: struct.pack("<2Q", 1 << 63, 1 << 63), 824: b"assertion failed: decay <= 1.",
}
ALIASES = {273: 266, 280: 266, 562: 379}
PATH = b"base/src/ema_tracker.rs"
LOCATION = struct.pack("<QII", len(PATH), 41, 13)
FIELDS = sorted([(o, 9, -4) for o in HELPERS] + [
    (o, 2, {273: 4, 280: 0}.get(o, -4)) for o in [*VALUES, *ALIASES, 831]])


def _strict_object_pairs_211_2004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def unique(values, msg):
    check(len(values) == 1, msg)
    return values[0]


def plain(obj):
    return json.loads(json.dumps(obj, default=bytes.hex))


def extract(directory):
    objects = [uc.Object(p.read_bytes()) for p in directory.glob("ema_tracker.*.o")
               if ".ema_tracker." in p.name or ".support-" in p.name]
    matches = [(o, sec, pos, size) for o in objects for names, sec, pos, size in o.functions()
               if "observe" in names]
    obj, sec, pos, size = unique(matches, "observe symbol")
    check(pos == 0 and size == len(obj.section(sec)) == SIZE, "symbol extent")
    raw = obj.body(sec, pos, size)[0]
    fields = []
    for off, (kind, idx, addend) in sorted(obj.relocations(sec).items()):
        name, _, index, delta, _ = obj.syms[idx]
        label = obj.text(name)
        fields.append((off, kind, addend))
        if off in HELPERS:
            check(HELPERS[off][0] in label, "helper symbol")
            continue
        owner = obj
        if not index:
            owner, index, delta = unique([
                (o, s, at) for o in objects for n, _, s, at, _ in o.syms
                if s and label and o.text(n) == label
            ], "external constant")
        value = owner.section(index)[delta:]
        if off == 831:
            check(value == bytes(8) + LOCATION, "compiler location")
            k, i, a = owner.relocations(index)[delta]
            _, _, file_sec, at, _ = owner.syms[i]
            check(k == 1 and owner.section(file_sec)[at+a:at+a+len(PATH)] == PATH, "source path")
        else:
            check(value.startswith(VALUES[ALIASES.get(off, off)]), "literal")
    check(fields == FIELDS, "compiler fields")
    return raw, plain(obj.frame(sec, pos))


def section(image, name):
    s = image.secs[name]
    return s["address"], image.data[s["offset"]:s["offset"] + s["size"]]


def exp_slot(image):
    _, names = section(image, ".dynstr")
    _, symbols = section(image, ".dynsym")
    _, table = section(image, ".rela.dyn")
    slots = []
    for addr, info, _ in struct.iter_unpack("<QQq", table):
        if (info & 0xffffffff) == 6:
            pos = struct.unpack_from("<I", symbols, (info >> 32)*24)[0]
            if names[pos:pos+4] == b"exp\0":
                slots.append(addr)
    return unique(slots, "exp import")


def occurrences(data, value):
    pos = data.find(value)
    while pos >= 0:
        yield pos
        pos = data.find(value, pos + 1)


def pool(candidates):
    ranks = sorted((max(values)-min(values), values) for values in product(*candidates))
    check(ranks and (len(ranks) == 1 or ranks[0][0] != ranks[1][0]), "ambiguous pool")
    return ranks[0][1]


def predict(image, raw, fields):
    check(len(raw) == SIZE and fields == FIELDS, "object shape")
    base, ro = section(image, ".rodata")
    start, data = section(image, ".data.rel.ro")
    got = image.secs[".got"]
    addresses = {554: exp_slot(image)}
    for offset, (_, fde, size) in HELPERS.items():
        if fde is None:
            continue
        check(image.fdes[fde]["end"] == fde + size, "helper extent")
        addresses[offset] = unique([k for k, dest in image.slots.items()
                                    if dest == hex(fde) and got["address"] <= k < got["address"]+got["size"]],
                                   "helper slot")
    for offset in (266, 548, 824):
        value = VALUES[offset]
        alignment = 16 if offset == 548 else 1
        addresses[offset] = unique([base + m for m in occurrences(ro, value)
                                    if (base + m) % alignment == 0], "constant copies")
    keys = (379, 463, 483)
    candidates = [[base + m for m in occurrences(ro, VALUES[k])
                   if (base + m) % 8 == 0] for k in keys]
    addresses.update(zip(keys, pool(candidates)))
    for i, j in ALIASES.items():
        addresses[i] = addresses[j]
    locations = []
    for m in occurrences(data, LOCATION):
        addr = start + m - 8
        ptr = int(image.slots.get(addr, "0x0"), 16) - base
        if ptr >= 0 and ro[ptr:ptr+len(PATH)] == PATH:
            locations.append(addr)
    addresses[831] = unique(locations, "source location")
    linked = bytearray(raw)
    report = []
    for offset, kind, add in fields:
        check(raw[offset:offset+4] == bytes(4), "nonzero placeholder")
        if kind == 9:
            check(raw[offset-2:offset] == b"\xff\x15", "indirect call")
        struct.pack_into("<i", linked, offset, addresses[offset] + add - START - offset)
        report.append(dict(offset=offset, kind=kind, addend=add, target=hex(addresses[offset])))
    return bytes(linked), report, list(map(len, candidates))


def calculate(image, raw, frame):
    linked, fields, copies = predict(image, raw, FIELDS)
    check(image.fdes[START]["end"] == START+SIZE, "node extent")
    expected = plain(image.frame(START))
    check(set(frame) == {"start", "range", "cfa", "cie", "personality", "lsda", "types", "sites", "filters"}
          and all(frame[k] == expected[k] for k in frame if k != "start"), "unwind")
    target = image.body(START, SIZE)
    check(linked == target, "placed comparison")
    return linked, dict(start=START, end=START+SIZE, fields=fields, frame=frame, float_copies=copies,
                        raw_equal=sum(x == y for x, y in zip(raw, target)),
                        source_sha256=sha256(raw).hexdigest(), target_sha256=uc.SHA256,
                        linked_sha256=sha256(linked).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    raw = (HERE / "object.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_211_2004)
    if args.rebuild:
        from build import build
        check(build(extract) == (raw, doc["frame"]), "rebuild")
    placed, record = calculate(uc.load_target(), raw, doc["frame"])
    check(record == doc and placed == (HERE / "linked.bin").read_bytes(), "records")
    print("EMA: 789 -> 846 raw-equal bytes, 16 fields and unwind checked")
