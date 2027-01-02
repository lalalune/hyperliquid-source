"""Check the #115 nested precompile call map against the array arm."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-precompile-outer-"
spec = importlib.util.spec_from_file_location(
    "sets", ROOT / "research/work-items/RE-001-foundation-user-sets/census.py")
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
v = s.v
VA = 0x2799980
CASES = [VA]
GOT = {0x64df480: 0x6355830, 0x64e66e8: 0x43bbe90, 0x64df4a0: 0x635de30,
       0x64df498: 0x141e264, 0x64df4c0: 0x1680cab}
CALLERS = [(0x18c9bc0, 0x18c9cf5)]
EDGES = [
    0x64df480, 0x1b772a0, 0x1bca080, 0x64e66e8, 0x2da77c0, 0x2324580, 0x64df4a0,
    0x5f7454, 0x18bdb30, 0x64df498, 0x64df4a0, 0x63f0a50, 0x277b6d0, 0x64df4c0,
    0x277cbf0, 0x63f0a50, 0x64df4c0,
]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    if not ((r["start"], r["end"]) == (VA, VA+1036)):
        raise AssertionError()
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    window = dict(id=WINDOW_PREFIX + f"{VA:x}", start=VA, end=r["end"],
        label="SmallMap::visit_map for precompile calls by Address (0x2799980)",
        component="foundation", target="node115",
        target_body_sha256=r["target_body_sha256"], evidence=info,
        source=dict(path=body, encoding="binary", offset=0, length=1036, body_sha256=r["source_body_sha256"]),
        source_kind="Rust SmallMap and L1Map with rmp-serde 1.3.0, rustc 1.95.0 ThinLTO",
        boundary_basis="Full #115 .text FDE, map and array dispatch checked, CFI and LSDA checked",
        relocations=dict(path=info, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=[window])


def peer(t, frames):
    for parent, site, dest in [
        (0x18c9bc0, 0x18c9da3, 0x27fb8e0), (0x27fb8e0, 0x27fb9bf, 0x19505d0),
        (0x19505d0, 0x1950832, EDGES[2]), (0x27fb8e0, 0x27fbab0, EDGES[4]),
        (0x27fb8e0, 0x27fbb38, EDGES[5]), (0x27fb8e0, 0x27fbb66, EDGES[8]),
        (0x27fb8e0, 0x27fbbb4, EDGES[12]), (0x27fb8e0, 0x27fbbc9, EDGES[14]),
    ]:
        raw = t.read(site, 5)
        if not (parent <= site <= frames[parent]["end"]-5):
            raise AssertionError()
        if not (raw[0] == 0xe8 and site+5+v.i32(raw, 1) == dest):
            raise AssertionError()
        print("array peer", hex(parent), hex(site), raw.hex(), hex(dest))
    raw = t.read(0x27fba69, 6)
    if not (raw[:2] == bytes.fromhex("ff15") and 0x27fba6f+v.i32(raw, 2) == EDGES[3]):
        raise AssertionError()


def units(base, n):
    files = sorted(Path(base).glob("map_rows_bin.map_rows.map_rows.*.rcgu.o.rcgu.o"))
    if not (len(files) == n):
        raise AssertionError()
    return files


def select(files):
    return [(obj, fn) for obj in map(v.state.Obj, files) for fn in obj.funcs
            if all(w in fn[0] for w in ("MapVisitor", "ReadPrecompileInput", "visit_map", "MapAccess"))]


def main(first, second, before_a):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, v.elftools.__version__, sys.version.split()[0])
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    for caller, site in CALLERS:
        raw = t.read(site, 5)
        if not (caller <= site <= frames[caller]["end"]-5 and raw[0] == 0xe8):
            raise AssertionError()
        if not (site+5+v.i32(raw, 1) == VA):
            raise AssertionError()
        print(hex(caller), hex(site), raw.hex(), hex(VA))
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        slot = 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2)
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        if not (r["r_info_type"] == 7 and r["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"):
            raise AssertionError()
    peer(t, frames)
    files = units(first, 6)
    for p, q in zip(files, units(second, 6), strict=True):
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("identical", p.name, v.sha(p.read_bytes()))
    objs = {i: v.state.Obj(p) for i, p in enumerate(files)}
    (_, fn), = select(files)
    obj, = [o for o in objs.values() if any(f[0] == fn[0] for f in o.funcs)]
    fn, = [f for f in obj.funcs if f[0] == fn[0]]
    (_, other), = select(units(before_a, 5))
    if not (len(other[1]) == 1041 and "drop_in_place" in other[2][5][2].name):
        raise AssertionError()
    if not ("4Drop" in fn[2][5][2].name):
        raise AssertionError()
    print("five units rejected", len(other[1]), v.sha(other[1]), other[2][5][2].name)
    body, rel = fn[1], s.fields(fn)
    if not (len(body) == 1036 and t.fde[VA] == frames[VA]["end"] == VA+1036):
        raise AssertionError()
    target = t.read(VA, len(body))
    stats = v.compare(body, target, rel)
    if not (stats["relocation_qualified"] and s.destinations(target, VA, fn) == EDGES):
        raise AssertionError()
    counts, errors, _ = v.state.operand_check(t, obj, fn, VA)
    if not (not errors and len(rel) == 17):
        raise AssertionError()
    print(hex(VA), fn[0], counts, stats)
    cfi, lsda = v.unwind(obj, fn, t, frames[VA])
    refs, bindings, helpers = [], {}, {}
    for (x, k, sym, add), dest in zip(fn[2], EDGES, strict=True):
        if not (k in (2, 4, 9) and add == -4):
            raise AssertionError()
        name = s.label(obj, sym)
        if not (bindings.setdefault(name, dest) == dest):
            raise AssertionError()
        resolved = dest
        if k == 9:
            resolved = t.rel[dest]
            if not (resolved == GOT[dest] and resolved in frames):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (name == "_Unwind_Resume"):
                raise AssertionError()
        elif dest not in frames:
            if not (k == 2):
                raise AssertionError()
            if not (dest == 0x5f7454):
                raise AssertionError()
            j, off, _ = obj.referent(sym, 0)
            if not (obj.bytes(j)[off:off+13] == b"duplicate key" == t.read(dest, 13)):
                raise AssertionError()
        elif name not in helpers:
            (j, f), = [(j, f) for j, o in objs.items() if o is obj or sym["st_shndx"] == "SHN_UNDEF"
                       for f in o.funcs if f[0] == name.removeprefix(".text.").removeprefix("unlikely.")]
            n = frames[dest]["end"]-dest
            ok = n == len(f[1]) and v.compare(f[1], t.read(dest, n), s.fields(f))["relocation_qualified"]
            helpers[name] = [j, len(f[1]), n, ok]
            print("child", hex(dest), helpers[name], v.sha(f[1]))
            if not ok:
                if not (n != len(f[1])):
                    raise AssertionError()
            if dest in (0x1b772a0, 0x18bdb30, 0x277cbf0):
                if not (ok):
                    raise AssertionError()
        if dest == 0x64e66e8:
            grow, = [f for o in objs.values() for f in o.funcs if f[0] == name]
            if not (len(grow[1]) == frames[resolved]["end"]-resolved == 100):
                raise AssertionError()
            if not (v.compare(grow[1], t.read(resolved, 100), s.fields(grow))["relocation_qualified"]):
                raise AssertionError()
            print("grow", v.sha(grow[1]))
        print(hex(x), k, add, hex(dest), hex(resolved), name)
        refs.append(dict(symbol=name, destination=dest, resolved=resolved))
    spans = list(zip([0]+[r["offset"]+4 for r in rel], [r["offset"] for r in rel]+[len(body)]))

    def layout(b):
        return len(b) == len(body) and all(b[i:j] == body[i:j] for i, j in spans)

    def matches(b):
        return layout(b) and s.destinations(b, VA, fn) == EDGES

    same = sorted(p for p in t.bylen[len(body)] if layout(t.read(p, len(body))))
    if not (same == [VA]):
        raise AssertionError(same)
    for i, d in [(5, 0x277b6d0), (3, 0x64df480)]:
        x = rel[i]["offset"]
        bad = bytearray(target)
        struct.pack_into("<i", bad, x, d-VA-x-4)
        if not (v.compare(body, bad, rel)["relocation_qualified"] and not matches(bad)):
            raise AssertionError()
    if not (matches(target) and not any(matches(b) for b in (target[:-1], target+b"\0", t.read(VA+1, len(body))))):
        raise AssertionError()
    for i in range(len(body)*8):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i%8)
        if not (not matches(bad)):
            raise AssertionError()
    print("rejected", len(body)*8, "bit flips, shift, length +/-1 and two redirections")
    record = dict(start=VA, end=VA+len(body), frame=frames[VA], callers=CALLERS, symbol=fn[0], comparison=stats,
                  cfi=cfi, lsda=lsda, source_offset=0, relocations=rel, references=refs, helpers=helpers,
                  source_body_sha256=v.sha(body), target_body_sha256=v.sha(target))
    doc = dict(target_sha256=v.SHA, records=[record])
    for name, b in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(*sys.argv[1:4])
