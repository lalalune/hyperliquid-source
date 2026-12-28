"""RE-012 #3911. Rebuild the EVM page decode wrapper 0x26ff830 and place it.

The wrapper's operands are predicted without reading it. The destructor of the
page from the same build is compared with relocation fields masked.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
START, END = 0x26FF830, 0x270000C
# Source relocation offset to the instruction of the sibling 0x27005e0 doing
# the same operation.
SITES = {
    0x26: 0x2700605, 0x4B: 0x2700623, 0x7A: 0x2700658, 0xAE: 0x270068C, 0xB4: 0x2700693,
    0x3F4: 0x27008CC, 0x42A: 0x2700905, 0x437: 0x270090F, 0x47C: 0x2700964, 0x488: 0x2700973,
    0x48F: 0x270097A, 0x49A: 0x2700989, 0x4A1: 0x270098F, 0x4B2: 0x27009A6, 0x4B9: 0x27009AD,
    0x4C0: 0x27009B4, 0x4D0: 0x27009C8, 0x4DC: 0x27009D3, 0x4E5: 0x27009DF, 0x4EC: 0x27009E5,
    0x680: 0x2700B49, 0x68A: 0x2700B51, 0x6BD: 0x2700B7F, 0x6C6: 0x2700B8B, 0x6CD: 0x2700B91,
    0x6F8: 0x2700BC0, 0x709: 0x2700BCA, 0x715: 0x2700BD6, 0x71E: 0x2700BDF, 0x72A: 0x2700BEB,
    0x730: 0x2700BF2, 0x739: 0x270075D, 0x73F: 0x2700764, 0x748: 0x2700C09, 0x754: 0x2700BFA,
    0x75A: 0x2700C01, 0x763: 0x2700C15, 0x769: 0x2700C1C, 0x791: 0x2700CAB, 0x79F: 0x2700C44,
    0x7A7: 0x2700C4C, 0x7BC: 0x2700C7C, 0x7CA: 0x2700CA2, 0x7D2: 0x2700CAB, 0x7D8: 0x2700CB0,
}
# The greeting decoder 0x2ce1590 calls the same u32 reader and reports the
# same two-variant range.
GREETING = (0x2CE1590, 0x2CE172E)
U32, U32_SITE = (0xEC, 0x184, 0x54E), 0x2CE15EF
RANGE, RANGE_SITE = (0x28E, 0x355, 0x635), 0x2CE16F9
SCHEDULER = 0x5A
NAME, ROWS, ROW = (0x27F, 0x349, 0x629), (0x1FD, 0x2EA, 0x5C5), (0x1EE, 0x2DB, 0x5B6)
PAGE_DROP, RESULT_DROP = (0x778, 0x789), 0x7B4
TLS = (0x7A, 0x4EC, 0x68A, 0x6CD)
TYPE_NAME = b"EvmKvsMsg"
# Copies of the row decoder and the result destructor with their own callers.
ROW_TWIN, RESULT_DROP_TWIN = 0x4E04CC0, 0x57D6EE0
DROP_SIZE = 140


def load_limited():
    path = HERE.parent / "RE-012-node115-transport-limited-decode/rebuild.py"
    spec = importlib.util.spec_from_file_location("limited_decode", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.START, module.END = START, END
    return module


def capture(base, directory):
    units = base.Units(directory, "evm-decode")
    out = []
    for prefix, size in (("_ZN10evm_decode14limited_decode", END - START),
                         ("_ZN4core3ptr47drop_in_place$LT$evm_decode..evm..EvmKvsMsg$GT$", DROP_SIZE)):
        bodies = {}
        for name, rows in units.all.items():
            for obj, section, value, length, kind in rows:
                if name.startswith(prefix) and kind == 2 and section and value == 0 and length == size:
                    bodies.setdefault(obj.data[section], dict(symbol=base.stable(name), relocations=[
                        dict(offset=o, kind=k, addend=a, symbol=base.stable(s[0]))
                        for o, k, a, s in obj.rela(section)]))
        row, = bodies.items()
        out.append(row)
    return out


def references(im, base, targets):
    """Count calls, jumps and address loads of each target outside the compared FDE."""
    found = base.outside_calls(im, targets)
    text = im.named[".text"]
    low, high = text["address"], text["address"] + text["size"]
    for start, end in ((low, START), (END, high)):
        code = im.read(start, end - start)
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
            at = m.start()
            if at + 7 <= len(code):
                dest = start + at + 7 + struct.unpack_from("<i", code, at + 3)[0]
                if dest in targets:
                    found[dest] += 1
    return found


def unused(im, base, family, what):
    """Take the one candidate that nothing else refers to."""
    found = references(im, base, set(family))
    free = [a for a in family if not found[a]]
    base.require(len(free) == 1, what)
    return free[0]


def similar(im, seed, limit):
    size = im.fde_ends[seed] - seed
    body = im.read(seed, size)
    return sorted(a for a, e in im.fde_ends.items() if e - a == size
                  and sum(x != y for x, y in zip(im.read(a, size), body)) < limit)


def row_vectors(im):
    """Vector decoders with a 0x8000 cap, 32-byte rows and a callback in r14."""
    marks = (b"\x48\x81\xfd\x00\x80\x00\x00", b"\x48\xc1\xe0\x05", b"\x41\xff\xd6")
    return sorted(a for a, e in im.fde_ends.items()
                  if 400 < e - a < 900 and all(m in im.read(a, e - a) for m in marks))


def greeting_operand(im, base, pc):
    old = base.SIBLING
    base.SIBLING = GREETING
    try:
        return base.operand(im, pc)
    finally:
        base.SIBLING = old


def predict(im, base, objects):
    source, obj = objects[0]
    refs = {r["offset"]: r for r in obj["relocations"]}
    symbols = {}

    def put(offsets, kind, value):
        for off in offsets:
            base.require(kind == base.source_class(source, off, refs[off]["kind"]), f"operation {off:#x}")
            symbols[off] = value - (refs[off]["addend"] + 4 if kind != "tls" else 0)

    for off, pc in SITES.items():
        put((off,), *base.operand(im, pc))
    put(U32, *greeting_operand(im, base, U32_SITE))
    put(RANGE, *greeting_operand(im, base, RANGE_SITE))

    _, seed = base.operand(im, base.SIBLING_SCHEDULER)
    schedulers = similar(im, seed, 64)
    put((SCHEDULER,), "call", base.leftover(im, schedulers))

    sec = im.named[".rodata"]
    data = im.read(sec["address"], sec["size"])
    names = [sec["address"] + m.start() for m in re.finditer(TYPE_NAME, data)]
    put(NAME, "lea", unused(im, base, names, "type name"))

    vectors = row_vectors(im)
    put(ROWS, "call", unused(im, base, vectors, "row vector"))
    rows = similar(im, ROW_TWIN, 115)
    put(ROW, "lea", unused(im, base, rows, "row decoder"))

    body, drop = objects[1]
    fields = [r["offset"] for r in drop["relocations"]]
    drops = sorted(a for a, e in im.fde_ends.items()
                   if e - a == len(body) and base.same(im.read(a, e - a), body, fields))
    put(PAGE_DROP, "call", unused(im, base, drops, "page destructor"))
    results = similar(im, RESULT_DROP_TWIN, 51)
    put((RESULT_DROP,), "call", unused(im, base, results, "result destructor"))
    base.require(sorted(symbols) == sorted(refs), "relocation coverage")
    return dict(sorted(symbols.items())), dict(
        schedulers=schedulers, names=names, vectors=vectors, rows=rows, drops=drops, results=results)


def build(im, base, objects):
    base.require(im.exact_fde(START) == (START, END), "wrapper FDE")
    base.require(im.exact_fde(GREETING[0]) == GREETING, "greeting decoder FDE")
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
    start = symbols[PAGE_DROP[0]]
    code = im.read(start, DROP_SIZE)
    return placed, dict(
        target_sha256=base.SHA256, wrapper=row, page_drop=dict(
            start=start, end=start + DROP_SIZE, object=drop, target_body_sha256=base.sha(code),
            relocations=[dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"])
                         for r in drop["relocations"]],
            comparison=base.compare(body, code, drop["relocations"])))


def split(blob, saved):
    size = END - START
    base_row, drop = saved["wrapper"], saved["page_drop"]
    return [(blob[:size], base_row["object"]), (blob[size:], drop["object"])]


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
    base.require(rows["page_drop"]["comparison"]["relocation_qualified"], "page destructor")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = replay(args.target_dir, args.write)
    row, drop = result["wrapper"], result["page_drop"]
    print(HERE.name, result["target_sha256"], hex(row["start"]), hex(row["end"]))
    print("object raw", row["object_raw_equal_bytes"], "placed", row["comparison"])
    c = drop["comparison"]
    print(hex(drop["start"]), c["bytes"], "equal", c["equal_non_relocation_bytes"], "of",
          c["non_relocation_bytes"], "outside relocations")
