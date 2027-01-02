"""Distinguish buffered and streaming #115 JSON object visitors from their sequence arms."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-cross-proposal-json-"
spec = importlib.util.spec_from_file_location(
    "sets", ROOT / "research/work-items/RE-001-foundation-user-sets/census.py")
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
v = s.v

CROSS, PROPOSAL = CASES = [0x27c17c0, 0x27aef20]
EDGES = {
    CROSS: [0x64df480, 0x64df498, 0x64e6970, 0x21e4c20, 0x24415c0, 0x64df4a0,
            0x2dad6e0, 0x5f7454, 0x2e322d0, 0x246ec30, 0x64df4c0, 0x2779a20,
            0x64df4c0, 0x246ec30, 0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0],
    PROPOSAL: [0x64df508, 0x1db9350, 0x285f820, 0x1dbc1d0, 0x64e68b0, 0x2325030,
               0x64df4a0, 0x2da7120, 0x5f7454, 0x2e322d0, 0x64df4a0, 0x63f0a50,
               0x2783b40, 0x64df4c0, 0x2775ca0, 0x63f0a50, 0x64df4c0],
}
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
       0x64df4c0: 0x1680cab, 0x64e6970: 0x43bc3d0, 0x64e68b0: 0x43bc8a0}
SITES = {
    CROSS: (0x1fc8bc0, 0x1fc8d4d, 0x1fc8c75, 0x27e5bc0),
    PROPOSAL: (0x2d6c060, 0x2d6c295, 0x2d6c151, 0x2812a90),
}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (a, r) in enumerate(zip(CASES, records, strict=True)):
        size, text = [(890, "Cross liquidator_to_assets buffered JSON"),
                      (829, "L1TxHash to Proposal JSON")][i]
        if not ((r["start"], r["end"]) == (a, a+size)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"SmallMap::visit_map, {text} ({a:#x})",
            component="foundation", target="node115", target_body_sha256=r["target_body_sha256"],
            evidence=info, source=dict(path=body, encoding="binary", offset=r["source_offset"], length=size,
                                       body_sha256=r["source_body_sha256"]),
            source_kind="Rust SmallMap and serde_json, rustc 1.95.0 ThinLTO",
            boundary_basis="Full #115 .text FDE, object and array calls, CFI and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def dispatch(t, frames, a):
    parent, site, alt, peer = SITES[a]
    edges = [(parent, site, a), (parent, alt, peer)]
    if a == CROSS:
        edges += [(peer, 0x27e5ca1, 0x21eb4f0), (peer, 0x27e5df6, 0x24415c0),
                  (peer, 0x27e5e5f, 0x2dad6e0), (peer, 0x27e5ed5, 0x2779a20)]
    else:
        edges += [(peer, 0x2812b35, 0x1dd3ea0), (peer, 0x2812ce3, 0x2da7120),
                  (peer, 0x2812d77, 0x2783b40), (0x1dbc1d0, 0x1dbc267, 0x1f3b910),
                  (0x285f820, 0x285f8c4, 0x26fa2a0)]
    for start, at, dest in edges:
        raw = t.read(at, 5)
        if not (start <= at <= frames[start]["end"]-5 and dest in frames):
            raise AssertionError()
        if not (raw[0] == 0xe8 and at+5+v.i32(raw, 1) == dest):
            raise AssertionError()
        print("call", hex(start), hex(at), raw.hex(), hex(dest))
    return edges


def units(path, n):
    files = sorted(path.glob("map_rows_bin.map_rows.map_rows.*.rcgu.o.rcgu.o"))
    if not (len(files) == n):
        raise AssertionError()
    return files


def select(objects, a):
    markers = ("5Asset", "15MapDeserializer") if a == CROSS else ("Proposal", "7StrRead")
    result, = [(o, f) for o in objects for f in o.funcs if all(
        key in f[0] for key in ("MapVisitor", "visit_map", "serde_json", *markers))]
    return result


def children(t, frames, objects, obj, fn, a):
    refs, bindings, helpers = [], {}, {}
    for (x, k, sym, add), dest in zip(fn[2], EDGES[a], strict=True):
        if not (k in (2, 4, 9) and add == -4):
            raise AssertionError()
        name = s.label(obj, sym)
        if not (bindings.setdefault(name, dest) == dest):
            raise AssertionError()
        resolved = dest
        if dest == 0x64df508:
            if not (k == 9 and name == "memcpy"):
                raise AssertionError()
            resolved = name
        elif k == 9:
            resolved = t.rel[dest]
            if not (resolved == GOT[dest] and resolved in frames):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (name == "_Unwind_Resume"):
                raise AssertionError()
        elif dest not in frames:
            if not (k == 2 and dest == 0x5f7454):
                raise AssertionError()
            j, off, _ = obj.referent(sym, 0)
            if not (obj.bytes(j)[off:off+13] == b"duplicate key" == t.read(dest, 13)):
                raise AssertionError()
        if (dest in frames or dest in (0x64e6970, 0x64e68b0)) and name not in helpers:
            (j, f), = [(j, f) for j, o in enumerate(objects) if o is obj or sym["st_shndx"] == "SHN_UNDEF"
                       for f in o.funcs if f[0] == name.removeprefix(".text.").removeprefix("unlikely.")]
            n = frames[resolved]["end"]-resolved
            ok = n == len(f[1]) and v.compare(f[1], t.read(resolved, n), s.fields(f))["relocation_qualified"]
            helpers[name] = [j, len(f[1]), n, ok]
            print("child", hex(resolved), helpers[name], v.sha(f[1]))
            if not (ok == (dest not in (0x24415c0, 0x2dad6e0, 0x2da7120))):
                raise AssertionError()
            if not ok and n == len(f[1]):
                diff = v.compare(f[1], t.read(resolved, n), s.fields(f))
                print("builder", diff)
        print(hex(x), k, add, hex(dest), resolved if isinstance(resolved, str) else hex(resolved), name)
        refs.append(dict(symbol=name, destination=dest, resolved=resolved))
    return refs, helpers


def compare(t, frames, a, path, offset):
    calls = dispatch(t, frames, a)
    files = units(path/"o8", 8)
    for p, q in zip(files, units(path/"b8", 8), strict=True):
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("identical", p.name, v.sha(p.read_bytes()))
    objects = list(map(v.state.Obj, files))
    obj, fn = select(objects, a)
    n, size, wrong = (6, 890, 874) if a == CROSS else (4, 829, 828)
    _, other = select(map(v.state.Obj, units(path/f"o{n}", n)), a)
    if not (len(other[1]) == wrong):
        raise AssertionError()
    print("rejected units", n, wrong, v.sha(other[1]))
    body, rel = fn[1], s.fields(fn)
    if not (len(body) == size and t.fde[a] == frames[a]["end"] == a+size):
        raise AssertionError()
    target = t.read(a, size)
    stats = v.compare(body, target, rel)
    if not (stats["relocation_qualified"] and s.destinations(target, a, fn) == EDGES[a]):
        raise AssertionError()
    counts, errors, _ = v.state.operand_check(t, obj, fn, a)
    if not (not errors):
        raise AssertionError()
    print(hex(a), fn[0], counts, stats)
    cfi, lsda = v.unwind(obj, fn, t, frames[a])
    refs, helpers = children(t, frames, objects, obj, fn, a)
    spans = list(zip([0]+[r["offset"]+4 for r in rel], [r["offset"] for r in rel]+[size]))

    def layout(b):
        return len(b) == size and all(b[i:j] == body[i:j] for i, j in spans)

    def matches(b):
        return layout(b) and s.destinations(b, a, fn) == EDGES[a]

    same = sorted(p for p in t.bylen[size] if layout(t.read(p, size)))
    if not (same == [a]):
        raise AssertionError(same)
    if a == CROSS:
        seq = t.read(SITES[a][-1], size)
        changes = [(k, body[k], seq[k]) for i, j in spans for k in range(i, j) if body[k] != seq[k]]
        if not (changes == [(28, 56, 24), (32, 40, 8), (42, 6, 5)]):
            raise AssertionError()
        print("sequence rejected", changes)
    for i, d in ([(3, 0x21eb4f0), (6, 0x2da7120)] if a == CROSS else [(2, 0x285f6c0), (7, 0x2dad6e0)]):
        x = rel[i]["offset"]
        bad = bytearray(target)
        struct.pack_into("<i", bad, x, d-a-x-4)
        if not (layout(bad) and not matches(bad)):
            raise AssertionError()
    if not (matches(target) and not any(matches(b) for b in (target[:-1], target+b"\0", t.read(a+1, size)))):
        raise AssertionError()
    for i in range(size*8):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i%8)
        if not (not matches(bad)):
            raise AssertionError()
    print("rejected", size*8, "bit flips, shift, length +/-1 and two redirections")
    return body, dict(start=a, end=a+size, frame=frames[a], calls=calls, symbol=fn[0], comparison=stats,
                      cfi=cfi, lsda=lsda, source_offset=offset, relocations=rel, references=refs, helpers=helpers,
                      source_body_sha256=v.sha(body), target_body_sha256=v.sha(target))


def main(first, second):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, v.elftools.__version__, sys.version.split()[0])
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        slot = 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2)
        for sec, off, kind, name in [(".rela.plt", slot, 7, "_Unwind_Resume"),
                                      (".rela.dyn", 0x64df508, 6, "memcpy")]:
            r, = [r for r in elf.get_section_by_name(sec).iter_relocations() if r["r_offset"] == off]
            if not (r["r_info_type"] == kind and r["r_addend"] == 0):
                raise AssertionError()
            if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name):
                raise AssertionError()
    body, records = b"", []
    for a, path in zip(CASES, (first, second), strict=True):
        data, record = compare(t, frames, a, Path(path), len(body))
        body += data
        records.append(record)
    doc = dict(target_sha256=v.SHA, records=records)
    for name, b in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(*sys.argv[1:3])
