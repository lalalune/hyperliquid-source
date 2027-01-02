"""#3906. Compare the map and both stages of the two-field vote reader."""
import argparse
import json
from pathlib import Path
import struct
import sys

P = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-008-staking-proposal-key")
import verify as key
import byte_progress

INNER, OUTER, MAP = 0x2ffbfd0, 0x32d2730, 0x3756240
SIG_INNER, SIG_OUTER, SIG_MAP = 0x2ffc280, 0x30edd40, 0x3735ec0
UNIT_INNER, UNIT_OUTER, UNIT_MAP = 0x2ffc530, 0x3342410, 0x373ffa0
CASES = {
    UNIT_INNER: (688, "9visit_seq", "consensus", None, "ValueState::visit_seq over copied bytes"),
    UNIT_OUTER: (5485, "9any_inner", "foundation", "vendored-crates", "rmp-serde any_inner for ValueState"),
    UNIT_MAP: (935, "9visit_map", "foundation", None, "L1Map::Rows::visit_map"),
    SIG_INNER: (688, "9visit_seq", "consensus", None, "ValueState::visit_seq over copied bytes"),
    SIG_OUTER: (5460, "9any_inner", "foundation", "vendored-crates", "rmp-serde any_inner for ValueState"),
    SIG_MAP: (935, "9visit_map", "foundation", None, "L1Map::Rows::visit_map"),
    INNER: (688, "9visit_seq", "consensus", None, "ValueState::visit_seq over copied bytes"),
    OUTER: (5472, "9any_inner", "foundation", "vendored-crates", "rmp-serde any_inner for ValueState"),
    MAP: (935, "9visit_map", "foundation", None, "L1Map::Rows::visit_map"),
}


def objects(folder):
    paths = sorted(folder.glob("vote_rows.vote_rows.*.rcgu.o"))
    if not (paths):
        raise AssertionError()
    return [(o, f) for o in map(key.state.Obj, paths) for f in o.funcs]


def choose(all_functions, a):
    tag = CASES[a][1]
    signature = a in (SIG_INNER, SIG_OUTER, SIG_MAP)
    def model(name):
        if a in (UNIT_INNER, UNIT_OUTER, UNIT_MAP):
            return "7NoVoter" in name and "9Validator" in name and "9Signature" not in name
        if signature:
            return "7NoVoter" in name and "9Signature" in name and "9Validator" in name
        return "10CValidator" in name and "9Validator" not in name
    pairs = [(o, f) for o, f in all_functions if tag in f[0] and "10ValueState" in f[0]
             and model(f[0])
             and ("4Rows" in f[0]) == (a in (MAP, SIG_MAP, UNIT_MAP))
             and (a in (MAP, SIG_MAP, UNIT_MAP) or "9___Visitor" in f[0])
             and (a not in (INNER, SIG_INNER, UNIT_INNER) or "15SeqDeserializer" in f[0])
             and (a not in (OUTER, SIG_OUTER, UNIT_OUTER) or "13ReadRefReader" in f[0])]
    if not (len(pairs) == 1):
        raise AssertionError((hex(a), [(len(f[1]), f[0][:175]) for o,f in pairs]))
    return pairs[0]


def tables(t, o, fn, ops, a):
    name, b, f, sec, _ = fn
    base = {OUTER:0x721b74, SIG_OUTER:0x692d4c, UNIT_OUTER:0x742efc}[a]
    idx, zero, _ = o.referent(f[1][2], 0)
    if not (zero == 0 and o.bytes(idx) == bytes(972) and len(o.relocs[idx]) == 243):
        raise AssertionError()
    if not (o.referent(f[3][2], 0)[0] == idx and f[3][3] == 896):
        raise AssertionError()
    offsets = []
    for x in range(0, 972, 4):
        k, label, add = o.relocs[idx][x]
        if not (k == 2 and label["st_shndx"] == sec):
            raise AssertionError()
        part = 900 if x >= 900 else 0
        arm = a + label["st_value"] + add - x + part
        if not (arm in ops):
            raise AssertionError()
        offsets.append(arm-base-part)
    native = t.read(base, 972)
    if not (struct.pack("<243i", *offsets) == native):
        raise AssertionError()
    for i in range(243):
        if not (struct.pack("<i", offsets[i] ^ 1) != native[i*4:i*4+4]):
            raise AssertionError()
    print("tables", hex(base), hex(base+900), key.sha(native), len(set(offsets[:225])), len(set(offsets[225:])))
    return offsets


def data(t, o, f, dst):
    for i, d in enumerate(dst):
        if d in (0x6464de0, 0x64622f0, 0x64624d0):
            j, off, _ = o.referent(f[i][2], 0)
            raw = o.bytes(j)
            if not (not off and t.read(d, len(raw)) == raw):
                raise AssertionError()
            (x, (k, sym, add)), = o.relocs[j].items()
            if not (k == 1 and not add):
                raise AssertionError()
            if d == 0x64624d0:
                if not (x == 24 and "8Expected3fmt" in sym.name and t.rel[d+x] == 0x5c4f180):
                    raise AssertionError()
            else:
                expected = b"struct ValueState with 2 elements" if d == 0x6464de0 else b"failed to fill whole buffer"
                sec, at, _ = o.referent(sym, 0)
                if not (x == 0 and t.read(t.rel[d], len(expected)) == o.bytes(sec)[at:at+len(expected)] == expected):
                    raise AssertionError()
        elif d in (0x6464f60, 0x6464f78, 0x6464fa8, 0x6464fc0):
            j, at, _ = o.referent(f[i][2], 0)
            raw = o.bytes(j)[at:at+24]
            if not (raw[16:] == t.read(d+16, 8)):
                raise AssertionError()
            if not (raw[8:16] != t.read(d+8, 8)):
                raise AssertionError()
            if not (t.read(t.rel[d], 61).endswith(b"rmp-serde/src/decode.rs")):
                raise AssertionError()
        elif d == 0x6473f88:
            if not (t.read(t.rel[d], 64).endswith(b"serde_core/src/de/value.rs")):
                raise AssertionError()
            if not (t.read(d+16, 8) == struct.pack("<II", 1096, 17)):
                raise AssertionError()


def measure(t, a, o, fn, offset):
    size, tag, component, dep, label = CASES[a]
    name, b, f, sec, z = fn
    if not (t.fde[a] == a+size and z == 0 and len(b) == size == len(o.bytes(sec))):
        raise AssertionError()
    ops = key.tracker.instructions(t, a)
    native = t.read(a, size)
    kinds, bad, literals = key.state.operand_check(t, o, fn, a)
    if not (not bad):
        raise AssertionError()
    fields = key.state.rows_for(fn)
    stats = byte_progress.compare(b, native, fields)
    if not (stats["relocation_qualified"]):
        raise AssertionError()
    frame = key.visitors.unwind(t, a, o, sec)
    if not (len(bytes.fromhex(frame["table"])) == {INNER:48, OUTER:168, MAP:68, SIG_INNER:48, SIG_OUTER:168, SIG_MAP:68, UNIT_INNER:48, UNIT_OUTER:176, UNIT_MAP:68}[a]):
        raise AssertionError()
    dst, slots, bindings = [], {}, {}
    placed = bytearray(b)
    for i, (x, k, s, add) in enumerate(f):
        if not (k in (2, 4, 9) and add == (896 if a in (OUTER, SIG_OUTER, UNIT_OUTER) and i == 3 else -4)):
            raise AssertionError()
        if not (b[x:x+4] == bytes(4)):
            raise AssertionError()
        d = key.visitors.rel(t, a+x)
        dst.append(d)
        if k == 4:
            if not (d in t.fde or d == 0x63f0a50 and s.name == "_Unwind_Resume"):
                raise AssertionError()
        if k == 9:
            if not (t.rel[d] in t.fde):
                raise AssertionError()
            slots[hex(d)] = t.rel[d]
        symbol = s.name or o.sections[s["st_shndx"]].name
        fields[i]["symbol"] = symbol
        base = d - 4 - add
        if not (bindings.setdefault(symbol, base) == base):
            raise AssertionError()
        struct.pack_into("<i", placed, x, base + add - (a+x))
    if not (placed == native):
        raise AssertionError()
    data(t, o, f, dst)
    if not (not key.visitors.matches(b, t.read(a+1, size), fields)):
        raise AssertionError()
    if not (not key.visitors.matches(b[:-1], native, fields)):
        raise AssertionError()
    masked = {j for x, *_ in f for j in range(x, x+4)}
    for i in range(size):
        wrong = bytearray(native)
        wrong[i] ^= 1
        if not (wrong != placed):
            raise AssertionError()
        if i in masked or i in (0, size-1):
            if not (key.visitors.matches(b, wrong, fields) == (i in masked)):
                raise AssertionError()
    for i in range(len(f)):
        if not (not key.visitors.matches(b, native, fields[:i]+fields[i+1:])):
            raise AssertionError()
    extra = {}
    if a in (OUTER, SIG_OUTER, UNIT_OUTER):
        keys = (15,23,41,45) if a == UNIT_OUTER else (14,24,42,46)
        if not ([dst[i] for i in keys] == [0x796429,0x79642c,0x79642c,0x796429]):
            raise AssertionError()
        if not (b"vks" in literals and b"hvs" in literals):
            raise AssertionError()
        expected = [0x318d340]*4 if a == OUTER else [0x3299df0, 0x31a5500, 0x31a5500, 0x3299df0]
        if a == UNIT_OUTER:
            expected = [0x3304870, 0x33194c0, 0x33194c0, 0x3304870]
        readers = (6,7,8,21) if a == UNIT_OUTER else (6,7,8,22)
        if not ([dst[i] for i in readers] == expected):
            raise AssertionError()
        if not (len({f[i][2].name for i in readers}) == len(set(expected))):
            raise AssertionError()
        extra["jump_offsets"] = tables(t, o, fn, ops, a)
    if a == SIG_OUTER:
        # The CValidator secondary key in the other build gives a 96-byte row.
        prior = P.parent / "RE-001-foundation-value-seq/bodies.bin"
        other = prior.read_bytes()[9977:9977+size]
        if not (key.sha(other) == "fbecceee120df31af9bc2ed2c94518f379cdca2d10d0e7b48ebb8acda3c289ef"):
            raise AssertionError()
        if not ([i for i in range(size) if b[i] != other[i]] == [0x4be, 0x4c2]):
            raise AssertionError()
        if not (not key.visitors.matches(other, native, fields)):
            raise AssertionError()
        print("stride", b[0x4bb:0x4c3].hex(), other[0x4bb:0x4c3].hex())
    if a == UNIT_INNER:
        if not (dst[3:5] == [0x3600ea0, 0x35fe030] and f[3][2].name != f[4][2].name):
            raise AssertionError()
        if not (dst[9] == 0x3911120 and dst[14] == 0x3000cc0):
            raise AssertionError()
    if a == SIG_INNER:
        if not (dst[3:5] == [0x35ff0e0, 0x35fda90] and f[3][2].name != f[4][2].name):
            raise AssertionError()
        if not (dst[9] == 0x3909890 and dst[14] == 0x30062c0):
            raise AssertionError()
    if a == INNER:
        if not (dst[3:5] == [0x3602d80]*2 and f[3][2].name == f[4][2].name):
            raise AssertionError()
        if not (dst[9] == 0x39094e0 and dst[14] == 0x3002440):
            raise AssertionError()
    print(hex(a), size, stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"], len(f),
          frame["fde"], frame["lsda"], key.sha(b))
    return dict(start=a, end=a+size, offset=offset, component=component, dependency=dep,
                symbol=label+(" (Validator, NoVoter, unit model)" if a in (UNIT_INNER, UNIT_OUTER, UNIT_MAP)
                              else " (Validator, NoVoter, Signature model)" if a in (SIG_INNER, SIG_OUTER, SIG_MAP)
                              else " (CValidator, CValidator, unit model)"), mangled=name,
                body_sha256=key.sha(b), target_body_sha256=key.sha(native), relocations=fields,
                destinations=dst, got=slots, unwind=frame, **stats, **extra)


def local_helpers(t, found, functions):
    records = []
    for a, (o, fn) in found.items():
        seen = set()
        for x, k, s, add in fn[2]:
            if k not in (4, 9):
                continue
            dst = key.visitors.rel(t, a+x)
            if k == 9:
                dst = t.rel[dst]
            if dst in seen:
                continue
            seen.add(dst)
            name = s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")
            choices = [f for j, f in functions if f[0] == name and
                       (s["st_shndx"] == "SHN_UNDEF" or j is o)]
            if not choices:
                continue
            child, = choices
            n = t.fde[dst] - dst
            b = child[1]
            native = t.read(dst, n)
            rows = key.state.rows_for(child)
            match = key.visitors.matches(b, native, rows)
            bad = []
            if n == len(b):
                masked = {i for p, *_ in child[2] for i in range(p, p+4)}
                bad = [i for i in range(n) if i not in masked and b[i] != native[i]]
                if not (match == (not bad)):
                    raise AssertionError()
            records.append(dict(parent=a, field=x, target=dst, symbol=name, qualified=match,
                                source_bytes=len(b), target_bytes=n, source_sha256=key.sha(b),
                                target_sha256=key.sha(native), unmasked_differences=bad))
            print("local", hex(a), hex(dst), len(b), n, match, len(bad))
    if not ({r["target"] for r in records if not r["qualified"]} >= {
        0x39094e0, 0x30273d0, 0x301d340, 0x3cb80c0, 0x3909890, 0x301e300, 0x3cb3f00}):
        raise AssertionError()
    if not ({0x318d340, 0x3602d80, 0x303e850, 0x322e070} <= {
        r["target"] for r in records if r["qualified"]}):
        raise AssertionError()
    return records


def run(t, folder):
    all_functions = objects(folder)
    found = {a: choose(all_functions, a) for a in CASES}
    for parent, index, site, child in [
            (UNIT_MAP, 2, 0x37400af, UNIT_OUTER), (UNIT_OUTER, 20, 0x3342d44, UNIT_INNER),
            (SIG_MAP, 2, 0x3735fcf, SIG_OUTER), (SIG_OUTER, 21, 0x30ee68a, SIG_INNER),
            (MAP, 2, 0x375634f, OUTER), (OUTER, 21, 0x32d307e, INNER)]:
        o, fn = found[parent]
        x, k, s, add = fn[2][index]
        if not (k == 4 and add == -4 and parent + x - 1 == site):
            raise AssertionError()
        if not (key.tracker.instructions(t, parent)[site].bytes[0] == 232):
            raise AssertionError()
        if not (key.visitors.rel(t, site+1) == child):
            raise AssertionError()
        if not ((s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")) == found[child][1][0]):
            raise AssertionError()
        print("edge", hex(parent), hex(site), hex(child))
    pool, rows = b"", []
    for a in (INNER, SIG_OUTER, OUTER, UNIT_OUTER):
        o, fn = found[a]
        rows.append(measure(t, a, o, fn, len(pool)))
        pool += fn[1]
    witness = measure(t, MAP, *found[MAP], 0)
    witness.pop("offset")
    if not (witness["body_sha256"] == "3fe15c1e29f1e5d94538dedec9b80e68e8ccea09b49716e50b6707f39423450e"):
        raise AssertionError()
    second = measure(t, SIG_MAP, *found[SIG_MAP], 0)
    prior = measure(t, SIG_INNER, *found[SIG_INNER], 0)
    second.pop("offset")
    prior.pop("offset")
    if not (second["body_sha256"] == witness["body_sha256"]):
        raise AssertionError()
    if not (prior["body_sha256"] == "5a1d614aa55171deb48d1460c01e0e90aecb2305972c5306df69be6ab6e9b5de"):
        raise AssertionError()
    third = measure(t, UNIT_MAP, *found[UNIT_MAP], 0)
    old = measure(t, UNIT_INNER, *found[UNIT_INNER], 0)
    third.pop("offset")
    old.pop("offset")
    if not (third["body_sha256"] == witness["body_sha256"]):
        raise AssertionError()
    if not (old["body_sha256"] == "00bf9c0e644fefbb41ff7918a59084fb667399950360752e12db051cafc3aa91"):
        raise AssertionError()
    return pool, dict(target_sha256=key.state.SHA, windows=rows, prior=[witness, second, prior, third, old],
                      helpers=local_helpers(t, found, all_functions),
                      windows_total=len(rows), bytes_total=len(pool),
                      raw_equal_bytes=sum(r["raw_equal_bytes"] for r in rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (__debug__ and len({d.resolve() for d in args.dirs}) == 3):
        raise AssertionError()
    target = key.state.Target()
    print("node115", key.state.SHA)
    body, doc = run(target, args.dirs[0])
    if not ((body, doc) == run(target, args.dirs[1])):
        raise AssertionError()
    control = objects(args.dirs[2])
    for a, expected in [(INNER,563), (OUTER,5546), (SIG_OUTER,5534), (UNIT_OUTER,5540)]:
        _, fn = choose(control, a)
        if not (len(fn[1]) == expected != target.fde[a]-a):
            raise AssertionError()
        print("control", hex(a), expected, key.sha(fn[1]))
    for filename, blob in [("bodies.bin",body), ("census.json",json.dumps(doc, indent=2).encode()+b"\n")]:
        if args.write:
            (P/filename).write_bytes(blob)
        if not ((P/filename).read_bytes() == blob):
            raise AssertionError()
        print(filename,key.sha(blob))
