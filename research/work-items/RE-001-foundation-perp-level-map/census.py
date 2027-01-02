"""PerpMarket level map forms. Only the new JSON shape is registered."""
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-perp-level-map-"
sys.path.insert(0, str(PACKET.parent / "RE-001-node115-spot-levels-27ccc70"))
import levels as l

VA = 0x27a9d00


def build_delta(records, bodies_sha, census_sha):
    r, = records
    if not ((r["start"], r["end"]) == (VA, VA+705)):
        raise AssertionError()
    info, body = str(PACKET / "census.json"), str(PACKET / "bodies.bin")
    window = dict(id=WINDOW_PREFIX + f"{VA:x}", start=VA, end=VA+705,
        label="SmallMap<NonZeroI64, Level<PerpMarket>> JSON map visitor (0x27a9d00)",
        component="foundation", target="node115", target_body_sha256=r["target_body_sha256"],
        evidence=info, source=dict(path=body, encoding="binary", offset=0, length=705,
                                   body_sha256=r["source_body_sha256"]),
        source_kind="Independent Rust level model, rustc 1.95.0 ThinLTO",
        boundary_basis="Full #115 .text FDE, caller, CFI instructions and LSDA checked",
        relocations=dict(path=info, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=[window])


def edges(json_map, side):
    if not json_map:
        return l.destinations(l.MAP, (0x1b31cf0, 0x1b28c80)[side], side)
    reader = (0x1dbc350, 0x1dbb2f0)[side]
    values = l.destinations(l.JSON, reader, side)
    return values[:1] + [0x1db9350, 0x1dbe400] + values[1:]


def main(first, second):
    c = l.c
    t = c.Target()
    if not (__debug__ and l.sha(t.raw) == c.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", c.SHA)
    l.anchors(t)
    frames = {f["start"]: f for f in l.fde_extents.eh_frame_records(t.raw)[1]}
    deps, other = [Path(p) / "x86_64-unknown-linux-gnu/release/deps" for p in (first, second)]
    paths = sorted(c.objects(deps, "map_rows"))
    if not (len(paths) == 10):
        raise AssertionError()
    for p in paths:
        q = other/p.name
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("identical", p.name, l.sha(p.read_bytes()))
    obj, = [c.Obj(p) for p in paths if "-cgu.05." in p.name]
    symbols = {}
    for a, site, twin, control_site, size in [
        (0x279c010, 0x1bd1445, 0x27ccc70, 0x1b5ca55, 1321),
        (VA, 0x2d74045, 0x27c29e0, 0x2d6fab5, 705),
    ]:
        is_json = a == VA
        caller = l.CHAINS[2+is_json][-1]
        l.edge(t, caller, site, a)
        l.edge(t, l.CHAINS[is_json][-1], control_site, twin)
        fn, = [f for f in obj.funcs if "MapVisitor" in f[0] and "visit_map" in f[0]
               and ("serde_json" in f[0]) == is_json]
        name, = c.demangle([fn[0]])
        if not ("NonZero<i64>" in name and "Level<alt_state_decode::book::PerpMarket>" in name):
            raise AssertionError()
        body = fn[1]
        if not (a+size == frames[a]["end"] == t.fde[a] == a+len(body)):
            raise AssertionError()
        target = t.read(a, size)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad and b"duplicate key" in literals):
            raise AssertionError()
        want = edges(is_json, 1)
        fields = l.bindings(t, obj, fn, a, target, want)
        for f, dest in zip(fields, want, strict=True):
            if dest in (*l.LINKS[1], 0x2778250, 0x22ffc20, 0x1dbb2f0, 0x1b28c80, 0x64e2578, 0x1dbe400):
                sym = f["symbol"]
                if not (("NonZero<i64>" if dest in (0x1dbe400, 0x64e2578) else "PerpMarket") in sym):
                    raise AssertionError()
                if not (symbols.setdefault(dest, sym) == sym):
                    raise AssertionError()
        stats = c.byte_progress.compare(body, target, fields)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        unwind = l.unwind(t, obj, fn, frames[a])
        print(hex(a), name, l.sha(body), hex(site), t.read(site, 5).hex(), counts)
        print(stats, unwind)
        for f in fields:
            print(f)
        alt = edges(is_json, 0)
        diff = [i for i in range(len(want)) if want[i] != alt[i]]
        if not ([alt[i] for i in diff] == [0x1dbc350 if is_json else 0x1b31cf0, *l.LINKS[0]]):
            raise AssertionError()
        l.bindings(t, obj, fn, twin, t.read(twin, size), alt)
        spans = list(zip([0]+[f["offset"]+4 for f in fields], [f["offset"] for f in fields]+[size]))

        def matches(data):
            return (len(data) == size and all(body[u:v] == data[u:v] for u, v in spans)
                    and all(a+f["offset"]+4+struct.unpack_from("<i", data, f["offset"])[0] == d
                            for f, d in zip(fields, want, strict=True)))

        same = sorted(x for x in t.bylen[size] if all(t.read(x+u, v-u) == body[u:v] for u, v in spans))
        if not (same == [a, twin] and matches(target)):
            raise AssertionError()
        if not (not any(matches(b) for b in (t.read(a+1, size), target[:-1], target+b"\0"))):
            raise AssertionError()
        for i in diff:
            x = fields[i]["offset"]
            wrong = bytearray(target)
            struct.pack_into("<i", wrong, x, alt[i]-a-x-4)
            if not (c.byte_progress.compare(body, wrong, fields)["relocation_qualified"] and not matches(wrong)):
                raise AssertionError()
        for i in range(size*8):
            wrong = bytearray(target)
            wrong[i//8] ^= 1 << (i%8)
            if not (not matches(wrong)):
                raise AssertionError()
        print("rejected", hex(twin), [(hex(want[i]), hex(alt[i])) for i in diff], "bit flips", size*8)
        if not is_json:
            if not (l.sha(body) == "e5fdee131ff5b7678ee571e4ce61a863e53c614e8f691a50a6bef924263b5919"):
                raise AssertionError()
            print("same body as spot MessagePack map, no registration")
            continue
        record = dict(start=a, end=a+size, caller=caller, call_site=site, symbol=name,
                      source_offset=0, source_body_sha256=l.sha(body), target_body_sha256=l.sha(target),
                      relocations=fields, unwind=unwind, comparison=stats)
    l.helpers(t, deps, symbols)
    doc = dict(target_sha256=c.SHA, records=[record])
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(data)
        if not ((PACKET/name).read_bytes() == data):
            raise AssertionError()
        print(name, l.sha(data))


if __name__ == "__main__":
    main(*sys.argv[1:3])
