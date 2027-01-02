"""RE-001 #3906. Check the two-element LegMap reader and extension tag rejection."""
import argparse
import json
from pathlib import Path
import struct
import sys

P = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-008-staking-proposal-key")
import verify as key
import byte_progress

A = 0x2f69630
R = 0x2f793e0
TYPES = {A: "UserTokenLegState", R: "ReserveLegState"}
TABLES = {1: 0, 3: 900, 12: 972}


def load(folder):
    paths = sorted(folder.glob("probe.probe.*.rcgu.o"))
    paths += sorted(folder.glob("probe.legs.*.rcgu.o"))
    return [(o, f) for o in map(key.state.Obj, paths) for f in o.funcs]


def choose(functions, a, binary=True):
    tokens = ("6LegMap", "26deserialize_newtype_struct", "13ReadRefReader", TYPES[a])
    pair, = [(o, f) for o, f in functions if all(k in f[0] for k in tokens)
             and ("12BinaryConfig" in f[0]) == binary and len(f[1]) > 2000]
    return pair


def dispatch(t, o, fn, ops, a):
    base = 0x64e7cc if a == A else 0x653124
    rel, sec = fn[2:4]
    tab, start, _ = o.referent(rel[1][2], 0)
    if not (start == 0 and o.bytes(tab) == bytes(1044) and len(o.relocs[tab]) == 261):
        raise AssertionError()
    for i, delta in TABLES.items():
        if not (o.referent(rel[i][2], 0)[0] == tab and rel[i][3] == delta-4):
            raise AssertionError()
        if not (key.visitors.rel(t, a+rel[i][0]) == base+delta):
            raise AssertionError()
    labels = []
    raw = t.read(base, 1044)
    for x in range(0, 1044, 4):
        k, label, add = o.relocs[tab][x]
        if not (k == 2 and label["st_shndx"] == sec):
            raise AssertionError()
        delta = max(v for v in TABLES.values() if v <= x)
        dest = a + label["st_value"] + add - x + delta
        if not (dest in ops):
            raise AssertionError()
        if not (dest == base + delta + struct.unpack_from("<i", raw, x)[0]):
            raise AssertionError()
        if not (struct.pack("<i", (dest-base-delta) ^ 1) != raw[x:x+4]):
            raise AssertionError()
        labels.append(dest)
    print("dispatch", len(labels), key.sha(raw), list(map(hex, labels[-9:])))
    return labels


def data(t, o, fn, dests, a):
    vt, tag_vt = (0x6462408, 0x646b1b0) if a == A else (0x6462348, 0x646c5b0)
    for i, ((x, k, s, _), d) in enumerate(zip(fn[2], dests, strict=True)):
        if k != 2 or d in t.fde or i in TABLES:
            continue
        j, p, n = o.referent(s, 0)
        raw = o.bytes(j)[p:]
        if d == 0x64622f0:
            phrase = b"failed to fill whole buffer"
            if not (raw == t.read(d, len(raw)) and len(phrase) == struct.unpack_from("<Q", raw, 8)[0]):
                raise AssertionError()
            kind, sym, add = o.relocs[j][p]
            sec, start, _ = o.referent(sym, add)
            if not (kind == 1 and o.bytes(sec)[start:start+len(phrase)] == t.read(t.rel[d], len(phrase)) == phrase):
                raise AssertionError()
        elif d == vt:
            if not (raw == t.read(d, 32) == struct.pack("<4Q", 0, 0, 1, 0)):
                raise AssertionError()
            if not (t.rel[d+24] == 0x38db6c0 and o.relocs[j][p+24][0] == 1):
                raise AssertionError()
        else:
            if not (d in (0x6464f60, 0x6464f78, 0x6464fa8)):
                raise AssertionError()
            if not (t.read(t.rel[d], 61).endswith(b"rmp-serde/src/decode.rs")):
                raise AssertionError()
            if not (raw[16:24] == t.read(d+16, 8)):
                raise AssertionError()
    for d in (vt, tag_vt):
        if not (t.rel[d+24] == 0x38db6c0):
            raise AssertionError()
        if not (key.state.expecting(t, d)[0].startswith(b"an array of length 2")):
            raise AssertionError()
    if not (key.visitors.rel(t, 0x3801b57 if a == A else 0x37f8ea7) == tag_vt):
        raise AssertionError()
    print("array Expected", hex(t.rel[tag_vt+24]))


def helpers(t, functions, o, fn, dests):
    seen = {}
    for (x, k, s, _), d in zip(fn[2], dests, strict=True):
        name = s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")
        if k == 9:
            d = t.rel[d]
        if k == 2 and d not in t.fde:
            continue
        if d == 0x63f0a50:
            if not (name == "_Unwind_Resume"):
                raise AssertionError()
            continue
        if not (d in t.fde):
            raise AssertionError()
        if (d, name) in seen:
            continue
        n = t.fde[d]-d
        candidates = [(obj, f) for obj, f in functions if f[0] == name and
                      (s["st_shndx"] == "SHN_UNDEF" or obj is o)]
        r = dict(target=d, target_bytes=n, symbol=name, field=x, qualified=False)
        if len(candidates) == 1:
            (obj, child), = candidates
            b, native = child[1], t.read(d, n)
            match = key.visitors.matches(b, native, key.state.rows_for(child))
            r.update(qualified=match, source_bytes=len(b), source_sha256=key.sha(b),
                     target_sha256=key.sha(native))
            if match:
                r["bad_operands"] = key.state.operand_check(t, obj, child, d)[1]
            if d in (0x3801b30, 0x37f8e80):
                if not ("8visit_i8" in name and "ArrayVisitor" in name):
                    raise AssertionError()
        seen[d, name] = r
        print("child", hex(d), r.get("source_bytes"), n, r["qualified"], r.get("bad_operands"))
    return list(seen.values())


def compare(t, folder, a, offset):
    functions = load(folder)
    o, fn = choose(functions, a)
    name, b, f, sec, pos = fn
    if not (pos == 0 and len(b) == len(o.bytes(sec)) == t.fde[a]-a == (2842 if a == A else 3433)):
        raise AssertionError()
    ops = key.tracker.instructions(t, a)
    native = t.read(a, len(b))
    frame = key.visitors.unwind(t, a, o, sec)
    if not (len(bytes.fromhex(frame["table"])) == (52 if a == A else 48)):
        raise AssertionError()
    fields = key.state.rows_for(fn)
    stats = byte_progress.compare(b, native, fields)
    if not (stats["relocation_qualified"] and len(f) == 39):
        raise AssertionError()
    if not (not key.state.operand_check(t, o, fn, a)[1]):
        raise AssertionError()
    offsets = dispatch(t, o, fn, ops, a)
    destinations, slots, names = [], {}, {}
    placed = bytearray(b)
    for i, (x, k, s, add) in enumerate(f):
        if not (k in (2, 4, 9) and add == TABLES.get(i, 0)-4):
            raise AssertionError((i, k, add))
        if not (b[x:x+4] == bytes(4)):
            raise AssertionError()
        d = key.visitors.rel(t, a+x)
        destinations.append(d)
        if k == 9:
            slots[hex(d)] = t.rel[d]
        symbol = s.name or o.sections[s["st_shndx"]].name
        fields[i]["symbol"] = symbol
        base = d-4-add
        if not (names.setdefault(symbol, base) == base):
            raise AssertionError()
        struct.pack_into("<i", placed, x, base+add-(a+x))
    if not (placed == native):
        raise AssertionError()
    data(t, o, fn, destinations, a)
    element, tag, copied = ((0x320b510, 0x3801b30, 0x2f7e330) if a == A
                            else (0x32eb1d0, 0x37f8e80, 0x2f7e6c0))
    if not ([x for (x, *_), d in zip(f, destinations) if d == element] == (
        [0x241, 0x270] if a == A else [0x223, 0x47b])):
        raise AssertionError()
    if not (slots["0x64e2730" if a == A else "0x64e26d8"] == (0x3414140 if a == A else 0x33ca8e0)):
        raise AssertionError()
    if not (f[14][0] == (0x86e if a == A else 0x94f) and destinations[14] == tag):
        raise AssertionError()
    if not (ops[a+0x10].op_str == "rcx, 0xa"):
        raise AssertionError()
    if not (b[0x18:0x20] + b[0x2a:0x2c] == b"_ExtStruct"):
        raise AssertionError()
    if not (not key.visitors.matches(b, t.read(a+1, len(b)), fields)):
        raise AssertionError()
    if not (not key.visitors.matches(b[:-1], native, fields)):
        raise AssertionError()
    for i, (x, *_) in enumerate(f):
        if not (not key.visitors.matches(b, native, fields[:i]+fields[i+1:])):
            raise AssertionError()
        wrong = bytearray(native)
        wrong[x] ^= 1
        if not (key.visitors.matches(b, wrong, fields) and wrong != placed):
            raise AssertionError()
        if not (struct.unpack_from("<i", wrong, x)[0]+a+x+4 != destinations[i]):
            raise AssertionError()
    wrong = bytearray(native)
    wrong[0] ^= 1
    if not (not key.visitors.matches(b, wrong, fields)):
        raise AssertionError()
    print(hex(a), key.sha(b), stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"])
    donor, = folder.glob("probe.alt_state_decode-*.00.rcgu.o.rcgu.o")
    lib = key.state.Obj(donor)
    functions.extend((lib, f) for f in lib.funcs)
    children = helpers(t, functions, o, fn, destinations)
    if not (len(children) == 14 and sum(r["qualified"] for r in children) == 8):
        raise AssertionError()
    if not (all(not r.get("bad_operands") for r in children)):
        raise AssertionError()
    if not ({r["target"] for r in children if r["qualified"]} >= {element, tag}):
        raise AssertionError()
    if not ({r["target"] for r in children if "source_bytes" in r and not r["qualified"]} == {copied, 0x30273d0}):
        raise AssertionError()
    alt = choose(load(folder), a, binary=False)[1]
    if not (alt[1] == b):
        raise AssertionError()
    print("default config", len(alt[1]), key.sha(alt[1]))
    row = dict(start=a, end=t.fde[a], offset=offset, component="foundation", dependency="vendored-crates",
               symbol=f"rmp-serde deserialize_newtype_struct for LegMap<{TYPES[a]}> (nested Pair model)",
               mangled=name, body_sha256=key.sha(b), target_body_sha256=key.sha(native),
               relocations=fields, destinations=destinations, got=slots, arms=offsets,
               unwind=frame, children=children, **stats)
    return b, row


def run(t, folder):
    pool, rows = b"", []
    for a in TYPES:
        body, row = compare(t, folder, a, len(pool))
        rows.append(row)
        pool += body
    return pool, dict(target_sha256=key.state.SHA, windows=rows, windows_total=len(rows),
                      bytes_total=len(pool), raw_equal_bytes=sum(r["raw_equal_bytes"] for r in rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (__debug__ and len({d.resolve() for d in args.dirs}) == 3):
        raise AssertionError()
    t = key.state.Target()
    print("node115", key.state.SHA)
    parent, site = 0x3738070, 0x3738173
    if not (t.fde[parent] == 0x373830f):
        raise AssertionError()
    ops = key.tracker.instructions(t, parent)
    if not (ops[site].bytes[0] == 232 and key.visitors.rel(t, site+1) == A):
        raise AssertionError()
    if not (ops[site-20].op_str == "ecx, 6"):
        raise AssertionError()
    if not (key.visitors.rel(t, site-4) == 0x7c8b42 and t.read(0x7c8b42, 6) == b"LegMap"):
        raise AssertionError()
    print(hex(parent), hex(site), ops[site].bytes.hex(), hex(A), hex(t.fde[A]))
    for parent, end, site, dest in (
        (0x3733060, 0x37333a2, 0x3733194, 0x326d210),
        (0x326d210, 0x326ecb8, 0x326db6d, R),
        (0x326d210, 0x326ecb8, 0x326e402, 0x3045220),
        (0x3045220, 0x30452e6, 0x3045250, R),
    ):
        if not (t.fde[parent] == end):
            raise AssertionError()
        ops = key.tracker.instructions(t, parent)
        if not (ops[site].bytes[0] == 232 and key.visitors.rel(t, site+1) == dest):
            raise AssertionError()
        if dest == R:
            if not (ops[0x326db59 if parent == 0x326d210 else 0x3045248].op_str == "ecx, 6"):
                raise AssertionError()
            if not (key.visitors.rel(t, 0x326db69 if parent == 0x326d210 else 0x304523f) == 0x7c8b42):
                raise AssertionError()
        print(hex(parent), hex(site), ops[site].bytes.hex(), hex(dest), hex(t.fde[dest]))
    pool, doc = run(t, args.dirs[0])
    other, second = run(t, args.dirs[1])
    if not (pool == other and doc == second):
        raise AssertionError()
    for a, n in ((A, 3008), (R, 3701)):
        _, control = choose(load(args.dirs[2]), a)
        if not (len(control[1]) == n and len(control[2]) == 40):
            raise AssertionError()
        tag, = [s.name for _, _, s, _ in control[2] if "8visit_i8" in s.name]
        if not (TYPES[a] in tag and "ArrayVisitor" not in tag):
            raise AssertionError()
        print("single wrapper", len(control[1]), key.sha(control[1]), tag)
    for name, blob in [("bodies.bin", pool), ("census.json", json.dumps(doc, indent=2).encode()+b"\n")]:
        if args.write:
            (P/name).write_bytes(blob)
        saved = (P/name).read_bytes()
        if not (saved == blob):
            raise AssertionError()
        print(name, key.sha(saved))
