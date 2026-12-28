"""RE-012 #3911. Rebuild the gossip response wrapper 0x26ff210 and place it.

The wrapper's operands are predicted without reading it. Four destructors and
two sorts from the same build are compared with relocation fields masked.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
START, END = 0x26FF210, 0x26FF830
# Source relocation offset to the instruction of the sibling 0x27005e0 doing
# the same operation.
SITES = {
    0x26: 0x2700605, 0x49: 0x2700623, 0x81: 0x2700658, 0xB5: 0x270068C, 0xBB: 0x2700693,
    0x160: 0x270075D, 0x166: 0x2700764, 0x27B: 0x27008CC, 0x2AE: 0x2700905, 0x2B9: 0x270090F,
    0x310: 0x2700964, 0x31C: 0x2700973, 0x323: 0x270097A, 0x32E: 0x2700989, 0x335: 0x270098F,
    0x349: 0x27009A6, 0x350: 0x27009AD, 0x357: 0x27009B4, 0x36A: 0x27009C8, 0x376: 0x27009D3,
    0x381: 0x27009DF, 0x388: 0x27009E5, 0x4B7: 0x2700B49, 0x4C1: 0x2700B51, 0x4EF: 0x2700B7F,
    0x4FA: 0x2700B8B, 0x501: 0x2700B91, 0x531: 0x2700BC0, 0x53D: 0x2700BCA, 0x549: 0x2700BD6,
    0x552: 0x2700BDF, 0x55E: 0x2700BEB, 0x564: 0x2700BF2, 0x56D: 0x2700BFA, 0x573: 0x2700C01,
    0x57C: 0x2700C09, 0x588: 0x2700C15, 0x58E: 0x2700C1C, 0x5A5: 0x2700C36, 0x5B3: 0x2700C44,
    0x5BB: 0x2700C4C, 0x5D3: 0x2700C64, 0x5EB: 0x2700C7C, 0x600: 0x2700C94, 0x60E: 0x2700CA2,
    0x616: 0x2700CAB, 0x61C: 0x2700CB0,
}
SCHEDULER, DECODE, VALUE_DROP, RESULT_DROP = 0x58, (0xF9, 0x1A4, 0x407), (0x59D, 0x5CB, 0x5E3), 0x5F8
TLS = (0x81, 0x388, 0x4C1, 0x501)
TYPE_NAME = b"GossipRpcResponse"
# Symbol fragment, size and every #115 FDE with the same non-relocation bytes.
CALLEES = (
    ("GossipResponse$C$bincode_fork..error..DecodeError", 56, (0x26A9C30, 0x57D7990)),
    ("TcpGreeting$C$bincode_fork..error..DecodeError", 51, (0x26A8C60, 0x57D7770)),
    ("insertion_sort_shift_left", 188, (0x26CA410, 0x53EF680)),
)


def load_limited():
    path = HERE.parent / "RE-012-node115-transport-limited-decode/rebuild.py"
    spec = importlib.util.spec_from_file_location("limited_decode", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.START, module.END = START, END
    return module


def capture(base, directory):
    units = base.Units(directory, "message-decode")
    found = {}
    for name in units.all:
        for obj, section, value, size, kind in units.all[name]:
            if kind != 2 or not section or value:
                continue
            for key, want in [("limited_decode", END - START)] + [c[:2] for c in CALLEES]:
                hit = (name.startswith("_ZN14message_decode14limited_decode") if key == "limited_decode"
                       else key in name and ("drop_in_place" in name or key.startswith("insertion")))
                if hit and size == want == len(obj.data[section]):
                    refs = [dict(offset=o, kind=k, addend=a, symbol=base.stable(s[0]))
                            for o, k, a, s in obj.rela(section)]
                    row = (obj.data[section], dict(symbol=base.stable(name), relocations=refs))
                    base.require(found.setdefault(key, row)[0] == row[0], f"two bodies for {key}")
    base.require(len(found) == 1 + len(CALLEES), "compiled functions")
    return [found["limited_decode"]] + [found[c[0]] for c in CALLEES]


def name_users(im):
    """Functions that load the address of the response type's name."""
    sec = im.named[".rodata"]
    data = im.read(sec["address"], sec["size"])
    names = {sec["address"] + m.start() for m in re.finditer(TYPE_NAME, data)}
    text = im.named[".text"]
    low, high = text["address"], text["address"] + text["size"]
    users = set()
    for start, end in ((low, START), (END, high)):
        code = im.read(start, end - start)
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
            at = m.start()
            if at + 7 <= len(code) and \
                    start + at + 7 + struct.unpack_from("<i", code, at + 3)[0] in names:
                users.add(im.fde(start + at)[0])
    return sorted(users)


def result_drops(im, base, source, refs):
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

    # The decoder names its type when the outer tag is unknown.
    users = name_users(im)
    calls = base.outside_calls(im, set(users))
    decoders = [a for a in users if not calls[a]]
    base.require(len(decoders) == 1, "response decoder")
    for off in DECODE:
        symbols[off] = decoders[0]

    # The compiled result destructor has two copies. Its first jump goes to
    # the destructor of the value.
    drop_source, drop = objects[1]
    drops = result_drops(im, base, drop_source, drop["relocations"])
    symbols[RESULT_DROP] = base.leftover(im, drops)
    at = symbols[RESULT_DROP]
    jump = next(r["offset"] for r in drop["relocations"]
                if r["symbol"].endswith("drop_in_place$LT$message_decode..response..GossipResponse$GT$"))
    value = at + jump + 4 + struct.unpack("<i", im.read(at + jump, 4))[0]
    base.require(value in im.fde_ends, "value destructor")
    for off in VALUE_DROP:
        symbols[off] = value
    base.require(sorted(symbols) == sorted(refs), "relocation coverage")
    return dict(sorted(symbols.items())), dict(schedulers=schedulers, decoders=users, drops=drops)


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
        hits = result_drops(im, base, body, meta["relocations"])
        base.require(tuple(hits) == starts, f"copies of {key}")
        for start in starts:
            code = im.read(start, size)
            callees.append(dict(start=start, end=start + size, symbol=meta["symbol"],
                                target_body_sha256=base.sha(code), relocations=[
                                    dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"])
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
