"""Check the ReferenceOracle object path and the nested 48-byte tree cleanup."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-ktm-object-"
spec = importlib.util.spec_from_file_location(
    "sets", ROOT / "research/work-items/RE-001-foundation-user-sets/census.py")
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
v = s.v
VA, TREE = 0x27c4560, 0x2470ac0
CASES = [VA]
GOT = {0x64e6988: 0x43bc2f0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64df830: 0x1680c10}
EDGES = [0x1db9350, 0x262c5c0, 0x1dbb3b0, 0x64e6988, 0x64df4a0, TREE, 0x64df4a0,
         0x2d9f270, 0x5f7454, 0x2e322d0, 0x277cc50, 0x64df4c0, 0x2306500, 0x64df4a0,
         0x63f0a50, 0x64df4c0, 0x277dc20, 0x63f0a50, 0x64df4c0]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    if not ((r["start"], r["end"]) == (VA, VA+766)):
        raise AssertionError()
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    window = dict(id=WINDOW_PREFIX + f"{VA:x}", start=VA, end=r["end"],
        label="SmallMap::visit_map for ReferenceOracle ktm, JSON StrRead (0x27c4560)",
        component="foundation", target="node115", target_body_sha256=r["target_body_sha256"], evidence=info,
        source=dict(path=body, encoding="binary", offset=0, length=766, body_sha256=r["source_body_sha256"]),
        source_kind="Rust SmallMap and transparent MedianStreamTracker wrapper, rustc 1.95.0 ThinLTO",
        boundary_basis="Full #115 .text FDE, object and array dispatch, CFI and LSDA checked",
        relocations=dict(path=info, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=[window])


def paths(t, frames):
    label = b"ktmutlrocstruct ReferenceOracle with 4 elements"
    for site in [0x1f05d05, 0x1f06d25]:
        if not (site+7+v.i32(t.read(site, 7), 3) == 0x5d4fe8):
            raise AssertionError()
        if not (t.read(0x5d4fe8, len(label)) == label):
            raise AssertionError()
        print("label", hex(site), label)
    for parent, site, dest in [
        (0x1f053d0, 0x1f059af, 0x2d79780), (0x1f053d0, 0x1f05ad0, 0x2d79780),
        (0x2d79780, 0x2d799b5, VA), (0x2d79780, 0x2d79871, 0x27f7890),
        (0x27f7890, 0x27f7944, 0x1ddc950), (0x1ddc950, 0x1ddca6b, EDGES[1]),
        (0x1ddc950, 0x1ddcb92, 0x1e9c640), (EDGES[2], 0x1dbb447, 0x1e9c640),
        (0x27f7890, 0x27f7a24, TREE), (0x27f7890, 0x27f7a9d, EDGES[7]),
        (0x27f7890, 0x27f7b1c, EDGES[12]), (0x27f7890, 0x27f7b5b, EDGES[10]),
        (0x27f7890, 0x27f7b70, EDGES[16]), (EDGES[16], 0x277dccc, EDGES[12]),
        (0x27bf040, 0x27bf213, TREE),
    ]:
        raw = t.read(site, 5)
        if not (parent <= site <= frames[parent]["end"]-5 and raw[0] == 0xe8):
            raise AssertionError()
        if not (site+5+v.i32(raw, 1) == dest):
            raise AssertionError()
        print("call", hex(parent), hex(site), raw.hex(), hex(dest))
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        slot = 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2)
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        if not (r["r_info_type"] == 7 and r["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"):
            raise AssertionError()


def units(base, n):
    def files(prefix):
        paths = sorted((Path(base)/f"{prefix}{n}").glob("map_rows_bin.map_rows.map_rows.*.rcgu.o.rcgu.o"))
        if not (len(paths) == n):
            raise AssertionError()
        return paths
    objects = []
    for p, q in zip(files("o"), files("b"), strict=True):
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("identical", n, p.name, v.sha(p.read_bytes()))
        objects.append(v.state.Obj(p))
    return objects


def select(objects, a):
    keys = (("MapVisitor", "ReferenceOracleKey", "visit_map", "StrRead") if a == VA else
            ("BTreeMap", "CValidator", "LatestValue", "2Px", "4Drop4drop"))
    pair, = [(o, f) for o in objects for f in o.funcs if all(key in f[0] for key in keys)]
    return pair


def location(t, obj, sym):
    path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
    j, pos, size = obj.referent(sym, 0)
    data = struct.pack("<QQII", 0, len(path), 600, 48)
    if not (obj.bytes(j)[pos:pos+24] == data):
        raise AssertionError()
    k, link, add = obj.relocs[j][pos]
    i, off, _ = obj.referent(link, add)
    if not (k == 1 and obj.bytes(i)[off:off+len(path)] == path):
        raise AssertionError()
    for addr in [0x642fba8, 0x646ebc0, 0x64a36e8]:
        if not (t.read(addr, 24) == data and t.read(t.rel[addr], len(path)) == path):
            raise AssertionError()
        print("location", hex(addr), hex(t.rel[addr]), path, 600, 48)


def compare(t, frames, a, objects, other):
    size, edges = (766, EDGES) if a == VA else (845, [0x64df4a0]*4+[0x642fba8, 0x64df830])
    obj, fn = select(objects, a)
    body, rel = fn[1], s.fields(fn)
    if not (len(body) == size and frames[a]["end"] == t.fde[a] == a+size):
        raise AssertionError()
    target = t.read(a, size)
    stats = v.compare(body, target, rel)
    if not (stats["relocation_qualified"] and s.destinations(target, a, fn) == edges):
        raise AssertionError()
    counts, bad, _ = v.state.operand_check(t, obj, fn, a)
    if not (not bad):
        raise AssertionError()
    print(hex(a), fn[0], counts, v.sha(body), v.sha(target), stats)
    cfi, lsda = v.unwind(obj, fn, t, frames[a])
    _, miss = select(other, a)
    if not (len(miss[1]) == size):
        raise AssertionError()
    neg = v.compare(miss[1], target, s.fields(miss))
    if not (not neg["relocation_qualified"]):
        raise AssertionError()
    if not (len(neg["non_relocation_difference_offsets"]) == (574 if a == VA else 14)):
        raise AssertionError()
    print("other partition", v.sha(miss[1]), len(neg["non_relocation_difference_offsets"]),
          neg["non_relocation_difference_offsets"][:16])
    refs, helpers = [], {}
    for (x, k, sym, add), dest in zip(fn[2], edges, strict=True):
        if not (k in (2, 4, 9) and add == -4):
            raise AssertionError()
        name = s.label(obj, sym)
        resolved = dest
        if k == 9:
            resolved = t.rel[dest]
            if not (resolved == GOT[dest] and resolved in frames):
                raise AssertionError()
        elif k == 2:
            if dest == 0x642fba8:
                location(t, obj, sym)
            else:
                j, pos, _ = obj.referent(sym, 0)
                if not (dest == 0x5f7454 and obj.bytes(j)[pos:pos+13] == t.read(dest, 13) == b"duplicate key"):
                    raise AssertionError()
        elif dest == 0x63f0a50:
            if not (name == "_Unwind_Resume"):
                raise AssertionError()
        if (k == 4 and dest != 0x63f0a50) or dest == 0x64e6988:
            (j, child), = [(j, f) for j, o in enumerate(objects) if o is obj or sym["st_shndx"] == "SHN_UNDEF"
                           for f in o.funcs if f[0] == name.removeprefix(".text.").removeprefix("unlikely.")]
            n = frames[resolved]["end"]-resolved
            ok = n == len(child[1]) and v.compare(child[1], t.read(resolved, n), s.fields(child))["relocation_qualified"]
            helpers[name] = [j, len(child[1]), n, ok]
            print("child", hex(resolved), helpers[name], v.sha(child[1]))
            if not (ok == (dest in {0x1db9350, 0x262c5c0, 0x64e6988, 0x277cc50, 0x2306500, 0x277dc20})):
                raise AssertionError()
            if dest == TREE:
                if not (child == select(objects, TREE)[1]):
                    raise AssertionError()
        print(hex(x), k, add, hex(dest), hex(resolved), name)
        refs.append(dict(symbol=name, destination=dest, resolved=resolved))

    spans = list(zip([0]+[r["offset"]+4 for r in rel], [r["offset"] for r in rel]+[size]))

    def layout(b):
        return len(b) == size and all(b[i:j] == body[i:j] for i, j in spans)

    def matches(b, start=a):
        return layout(b) and s.destinations(b, start, fn) == edges

    same = sorted(p for p in t.bylen[size] if layout(t.read(p, size)))
    if not (same == ([a] if a == VA else [a, 0x3938130, 0x52431f0])):
        raise AssertionError()
    for p, addr in zip(same[1:], [] if a == VA else [0x646ebc0, 0x64a36e8], strict=True):
        twin = t.read(p, size)
        if not (not matches(twin, p) and s.destinations(twin, p, fn) == edges[:4]+[addr, edges[-1]]):
            raise AssertionError()
    if a == VA:
        for i, j in [(10, 12), (12, 10)]:
            x = rel[i]["offset"]
            bad = bytearray(target)
            struct.pack_into("<i", bad, x, edges[j]-a-x-4)
            if not (layout(bad) and not matches(bad)):
                raise AssertionError()
            print("rejected row swap", hex(x), hex(edges[i]), hex(edges[j]))
    if not (matches(target) and not any(matches(b) for b in (target[:-1], target+b"\0", t.read(a+1, size), t.read(a-1, size)))):
        raise AssertionError()
    for i in range(size*8):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i%8)
        if not (not matches(bad)):
            raise AssertionError()
    print("rejected", size*8, "bit flips, shifts, length +/-1")
    return body, dict(start=a, end=a+size, frame=frames[a], symbol=fn[0], comparison=stats,
                      cfi=cfi, lsda=lsda, source_offset=0, relocations=rel, references=refs, helpers=helpers,
                      source_body_sha256=v.sha(body), target_body_sha256=v.sha(target))


def main(base):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, v.elftools.__version__, sys.version.split()[0])
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    paths(t, frames)
    five, ten = units(base, 5), units(base, 10)
    body, visitor = compare(t, frames, VA, five, ten)
    _, tree = compare(t, frames, TREE, ten, five)
    doc = dict(target_sha256=v.SHA, records=[visitor], tree_control=tree)
    for name, b in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(sys.argv[1])
