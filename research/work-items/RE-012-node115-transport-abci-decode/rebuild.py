"""RE-012 #3911. Rebuild the ABCI stream greeting wrapper 0x26fe940 and place it.

The wrapper's operands are predicted without reading it. Two destructors from
the same build are compared with relocation fields masked.
"""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
START, END = 0x26FE940, 0x26FF205
# Source relocation offset to the instruction of the sibling 0x27005e0 doing
# the same operation.
SITES = {
    0x26: 0x2700605, 0x46: 0x2700623, 0x7E: 0x2700658, 0xB2: 0x270068C, 0xB8: 0x2700693,
    0x1D9: 0x270075D, 0x1DF: 0x2700764, 0x445: 0x27008CC, 0x475: 0x2700905, 0x480: 0x270090F,
    0x49A: 0x2700929, 0x4D6: 0x2700964, 0x4E5: 0x2700973, 0x4EC: 0x270097A, 0x4FA: 0x2700989,
    0x501: 0x270098F, 0x515: 0x27009A6, 0x51C: 0x27009AD, 0x523: 0x27009B4, 0x536: 0x27009C8,
    0x542: 0x27009D3, 0x54D: 0x27009DF, 0x554: 0x27009E5, 0x756: 0x2700B49, 0x760: 0x2700B51,
    0x78E: 0x2700B7F, 0x799: 0x2700B8B, 0x7A0: 0x2700B91, 0x7D0: 0x2700BC0, 0x7DC: 0x2700BCA,
    0x7E8: 0x2700BD6, 0x7F1: 0x2700BDF, 0x7FD: 0x2700BEB, 0x803: 0x2700BF2, 0x80C: 0x2700BFA,
    0x812: 0x2700C01, 0x81B: 0x2700C09, 0x827: 0x2700C15, 0x82D: 0x2700C1C, 0x847: 0x2700C36,
    0x855: 0x2700C44, 0x85D: 0x2700C4C, 0x875: 0x2700C64, 0x88D: 0x2700C7C, 0x8A5: 0x2700C94,
    0x8B3: 0x2700CA2, 0x8BB: 0x2700CAB, 0x8C1: 0x2700CB0,
}
SCHEDULER, DECODE = 0x55, (0xF0, 0x217, 0x5C4)
VALUE_DROP, RESULT_DROP = (0x83F, 0x86D, 0x885), 0x89D
TLS = (0x7E, 0x554, 0x760, 0x7A0)
TYPE_NAME = b"AbciStreamGreeting"
# mov esi, 0x1830: the size passed when the boxed fixed parts are freed.
FIXED_PARTS = b"\xbe\x30\x18\x00\x00"
# Symbol ending, size and every #115 FDE with the same non-relocation bytes.
CALLEES = (
    ("abci..GreetingHash$GT$", 492, (0x4F33BB0,)),
    ("abci..AbciStream$GT$", 43, (0x4F2D8C0, 0x4F34450)),
)


def load_limited():
    path = HERE.parent / "RE-012-node115-transport-limited-decode/rebuild.py"
    spec = importlib.util.spec_from_file_location("limited_decode", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.START, module.END = START, END
    return module


def capture(base, directory):
    units = base.Units(directory, "abci-decode")
    out = []
    for key, want in [("limited_decode", END - START)] + [c[:2] for c in CALLEES]:
        bodies = {}
        for name, rows in units.all.items():
            plain = base.stable(name)
            hit = (plain == "_ZN11abci_decode14limited_decode" if key == "limited_decode"
                   else "drop_in_place$LT$abci_decode.." + key in plain)
            for obj, section, value, size, kind in rows:
                if hit and kind == 2 and section and value == 0 and size == want == len(obj.data[section]):
                    bodies.setdefault(obj.data[section], dict(symbol=plain, relocations=[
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
    base.require(len(free) == 1, "greeting decoder")
    symbols.update(dict.fromkeys(DECODE, free[0]))

    # Both destructors free the fixed parts. The one for the result also frees
    # the error, so it is the longer one.
    drops = set()
    for start, code in parts:
        for m in re.finditer(re.escape(FIXED_PARTS), code):
            fde = im.fde(start + m.start())
            if fde and fde[1] - fde[0] < 400:
                drops.add(fde[0])
    free = sorted(unused(im, parts, drops), key=lambda a: im.fde_ends[a] - a)
    base.require(len(free) == 2, "greeting destructors")
    symbols.update(dict.fromkeys(VALUE_DROP, free[0]))
    symbols[RESULT_DROP] = free[1]
    base.require(sorted(symbols) == sorted(refs), "relocation coverage")
    return dict(sorted(symbols.items())), dict(
        schedulers=schedulers, decoders=sorted(users), drops=sorted(drops))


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
    callees = []
    for (key, size, starts), (body, meta) in zip(CALLEES, objects[1:], strict=True):
        base.require(tuple(copies(im, base, body, meta["relocations"])) == starts, f"copies of {key}")
        for start in starts:
            code = im.read(start, size)
            callees.append(dict(
                start=start, end=start + size, symbol=meta["symbol"], target_body_sha256=base.sha(code),
                relocations=[dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"])
                             for r in meta["relocations"]],
                comparison=base.compare(body, code, meta["relocations"])))
    return placed, dict(target_sha256=base.SHA256, wrapper=row, callees=callees,
                        callee_objects=[meta for _, meta in objects[1:]])


def split(blob, saved):
    sizes = [END - START] + [c[1] for c in CALLEES]
    metas = [saved["wrapper"]["object"]] + saved["callee_objects"]
    objects, at = [], 0
    for size, meta in zip(sizes, metas, strict=True):
        objects.append((blob[at:at+size], meta))
        at += size
    return objects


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
    base.require(all(c["comparison"]["relocation_qualified"] for c in rows["callees"]), "callee code")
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
    for c in result["callees"]:
        x = c["comparison"]
        print(hex(c["start"]), x["bytes"], "equal", x["equal_non_relocation_bytes"], "of",
              x["non_relocation_bytes"], "outside relocations")
