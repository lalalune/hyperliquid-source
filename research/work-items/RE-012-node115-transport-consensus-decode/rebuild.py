"""RE-012 #3911. Rebuild the consensus message wrapper 0x27005e0 and place it.

The wrapper's operands are predicted without reading it. The destructor of its
result from the same build is compared with relocation fields masked.
"""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
START, END = 0x27005E0, 0x2700CB6
SIBLING, SIBLING_SCHEDULER = (0x26FE940, 0x26FF205), 0x26FE994
# Source relocation offset to the instruction of the sibling 0x26fe940 doing
# the same operation.
SITES = {
    0x26: 0x26FE965, 0x46: 0x26FE983, 0x7B: 0x26FE9BB, 0xAF: 0x26FE9EF, 0xB5: 0x26FE9F6,
    0x146: 0x26FEDD8, 0x180: 0x26FEB16, 0x186: 0x26FEB1D, 0x23C: 0x26FEDD8, 0x29E: 0x26FEDD8,
    0x2E3: 0x26FEDD8, 0x2ED: 0x26FED84, 0x326: 0x26FEDB4, 0x331: 0x26FEDBE, 0x34B: 0x26FEDD8,
    0x387: 0x26FEE13, 0x396: 0x26FEE22, 0x39D: 0x26FEE29, 0x3AB: 0x26FEE38, 0x3B2: 0x26FEE3E,
    0x3C9: 0x26FEE52, 0x3D0: 0x26FEE59, 0x3D7: 0x26FEE60, 0x3EA: 0x26FEE74, 0x3F6: 0x26FEE7F,
    0x401: 0x26FEE8B, 0x408: 0x26FEE91, 0x4F9: 0x26FEDD8, 0x55B: 0x26FEDD8, 0x56A: 0x26FF095,
    0x574: 0x26FF09D, 0x5A2: 0x26FF0CB, 0x5AD: 0x26FF0D7, 0x5B4: 0x26FF0DD, 0x5E1: 0x26FF10F,
    0x5ED: 0x26FF119, 0x5F9: 0x26FF125, 0x602: 0x26FF12E, 0x60E: 0x26FF13A, 0x614: 0x26FF141,
    0x61D: 0x26FF149, 0x623: 0x26FF150, 0x62C: 0x26FF158, 0x638: 0x26FF164, 0x63E: 0x26FF16B,
    0x658: 0x26FF185, 0x666: 0x26FF193, 0x66E: 0x26FF19B, 0x686: 0x26FF1B3, 0x69E: 0x26FF1CB,
    0x6B6: 0x26FF1E3, 0x6C4: 0x26FF1F1, 0x6CC: 0x26FF1FA, 0x6D2: 0x26FF1FF,
}
SCHEDULER, DECODE = 0x55, (0xED, 0x1BE, 0x478)
VALUE_DROP, RESULT_DROP = (0x650, 0x67E, 0x696), 0x6AE
TLS = (0x7B, 0x408, 0x574, 0x5B4)
TYPE_NAME = b"Msg"
DROP_SIZE = 66
VALUE_SYMBOL = "drop_in_place$LT$consensus_decode..consensus..Signed$GT$"


def load_limited():
    path = HERE.parent / "RE-012-node115-transport-limited-decode/rebuild.py"
    spec = importlib.util.spec_from_file_location("limited_decode", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.START, module.END = START, END
    module.SIBLING, module.SIBLING_SCHEDULER = SIBLING, SIBLING_SCHEDULER
    return module


def capture(base, directory):
    units = base.Units(directory, "consensus-decode")
    out = []
    for key, want in (("_ZN16consensus_decode14limited_decode", END - START),
                      ("drop_in_place$LT$core..result..Result$LT$consensus_decode..consensus..Signed$C$", DROP_SIZE)):
        bodies = {}
        for name, rows in units.all.items():
            for obj, section, value, size, kind in rows:
                if key in name and kind == 2 and section and value == 0 and size == want == len(obj.data[section]):
                    bodies.setdefault(obj.data[section], dict(symbol=base.stable(name), relocations=[
                        dict(offset=o, kind=k, addend=a, symbol=base.stable(s[0]))
                        for o, k, a, s in obj.rela(section)]))
        row, = bodies.items()
        out.append(row)
    return out


def text_parts(im):
    """.text without the compared function."""
    text = im.named[".text"]
    low, high = text["address"], text["address"] + text["size"]
    return [(a, im.read(a, b - a)) for a, b in ((low, START), (END, high))]


def destinations(parts, pattern):
    for start, code in parts:
        for m in re.finditer(pattern, code):
            at = m.end()
            if at + 4 <= len(code):
                yield start + m.start(), start + at + 4 + struct.unpack_from("<i", code, at)[0]


LEA = rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"


def unused(im, parts, family):
    """The members nothing outside the compared range calls, jumps to or takes."""
    found = collections.Counter(d for _, d in destinations(parts, rb"[\xe8\xe9]|\x0f[\x80-\x8f]|" + LEA)
                                if d in family)
    pointers = set(im.relative().values())
    return [a for a in sorted(family) if not found[a] and a not in pointers]


def copies(im, base, source, refs):
    fields = [r["offset"] for r in refs]
    return sorted(a for a, e in im.fde_ends.items()
                  if e - a == len(source) and base.same(im.read(a, e - a), source, fields))


def predict(im, base, objects):
    source, obj = objects[0]
    refs = {r["offset"]: r for r in obj["relocations"]}
    symbols = {}
    for off, pc in SITES.items():
        kind, value = base.operand(im, pc)
        base.require(kind == base.source_class(source, off, refs[off]["kind"]), f"operation {off:#x}")
        symbols[off] = value - (refs[off]["addend"] + 4 if kind != "tls" else 0)

    _, seed = base.operand(im, base.SIBLING_SCHEDULER)
    size = im.fde_ends[seed] - seed
    body = im.read(seed, size)
    schedulers = sorted(a for a, e in im.fde_ends.items() if e - a == size
                        and sum(x != y for x, y in zip(im.read(a, size), body)) < 64)
    symbols[SCHEDULER] = base.leftover(im, schedulers)

    # The decoder names its type when the tag is unknown.
    parts = text_parts(im)
    sec = im.named[".rodata"]
    data = im.read(sec["address"], sec["size"])
    names = {sec["address"] + m.start() for m in re.finditer(TYPE_NAME, data)}
    users = {im.fde(at)[0] for at, dest in destinations(parts, LEA) if dest in names}
    free = unused(im, parts, users)
    base.require(len(free) == 1, "message decoder")
    symbols.update(dict.fromkeys(DECODE, free[0]))

    # One function has the compiled result destructor. It continues in the
    # destructor of the value.
    body, drop = objects[1]
    drops = copies(im, base, body, drop["relocations"])
    base.require(len(drops) == 1 and unused(im, parts, set(drops)) == drops, "result destructor")
    at = drops[0] + next(r["offset"] for r in drop["relocations"] if r["symbol"].endswith(VALUE_SYMBOL))
    value = at + 4 + struct.unpack("<i", im.read(at, 4))[0]
    base.require(value in im.fde_ends, "value destructor")
    symbols.update(dict.fromkeys(VALUE_DROP, value))
    symbols[RESULT_DROP] = drops[0]
    base.require(sorted(symbols) == sorted(refs), "relocation coverage")
    return dict(sorted(symbols.items())), dict(
        schedulers=schedulers, decoders=sorted(users), drops=drops)


def build(im, base, objects):
    base.require(im.exact_fde(START) == (START, END), "wrapper FDE")
    source, obj = objects[0]
    symbols, candidates = predict(im, base, objects)
    placed = base.place(source, obj["relocations"], symbols)
    target = im.read(START, END - START)
    row = dict(
        start=START, end=END, object=obj, object_sha256=base.sha(source),
        object_raw_equal_bytes=sum(a == b for a, b in zip(source, target)),
        target_body_sha256=base.sha(target), placed_sha256=base.sha(placed),
        symbols={str(k): v for k, v in symbols.items()}, candidates=candidates,
        comparison=base.compare(placed, target, []))
    body, drop = objects[1]
    start = symbols[RESULT_DROP]
    code = im.read(start, DROP_SIZE)
    return placed, dict(
        target_sha256=base.SHA256, wrapper=row, result_drop=dict(
            start=start, end=start + DROP_SIZE, object=drop, target_body_sha256=base.sha(code),
            relocations=[dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"])
                         for r in drop["relocations"]],
            comparison=base.compare(body, code, drop["relocations"])))


def split(blob, saved):
    size = END - START
    return [(blob[:size], saved["wrapper"]["object"]), (blob[size:], saved["result_drop"]["object"])]


def replay(directory=None, write=False):
    base = load_limited()
    paths = [HERE / n for n in ("rebuilt.hex", "placed.hex", "records.json")]
    if directory:
        objects = capture(base, directory)
    else:
        objects = split(bytes.fromhex(paths[0].read_text(encoding="utf-8")), json.loads(paths[2].read_text(encoding="utf-8")))
    placed, rows = build(base.image(), base, objects)
    sources = b"".join(source for source, _ in objects)
    if write:
        base.require(directory is not None, "writing requires a rebuild")
        paths[0].write_text(sources.hex() + "\n", encoding="utf-8")
        paths[1].write_text(placed.hex() + "\n", encoding="utf-8")
        paths[2].write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    base.require(rows == json.loads(paths[2].read_text(encoding="utf-8")) and placed == bytes.fromhex(paths[1].read_text(encoding="utf-8"))
                 and sources == bytes.fromhex(paths[0].read_text(encoding="utf-8")), "replay drift")
    base.require(rows["wrapper"]["comparison"]["raw_equal"], "placed code")
    base.require(rows["result_drop"]["comparison"]["relocation_qualified"], "result destructor")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = replay(args.target_dir, args.write)
    row = result["wrapper"]
    print(HERE.name, result["target_sha256"], hex(row["start"]), hex(row["end"]))
    print("object raw", row["object_raw_equal_bytes"], "placed", row["comparison"])
    drop = result["result_drop"]
    c = drop["comparison"]
    print(hex(drop["start"]), c["bytes"], "equal", c["equal_non_relocation_bytes"], "of",
          c["non_relocation_bytes"], "outside relocations")
