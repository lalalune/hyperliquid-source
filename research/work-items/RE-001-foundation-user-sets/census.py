"""Compare User map visitors and trace their set-valued rows."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-user-sets-"
VA, TWIN, JSON = 0x27ba2e0, 0x27bd040, 0x278ec00
SIGNERS = 0x27c4c60
CASES = [VA, SIGNERS]
SIGNER_EDGES = [
    0x1db9350, 0x285f6c0, 0x1dbbf90, 0x64e6708, 0x2447f90, 0x64df4a0,
    0x2da74d0, 0x5f7454, 0x2e322d0, 0x246e3a0, 0x64df4c0, 0x2775a10,
    0x64df4c0, 0x246e3a0, 0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0,
]
prior = ROOT / "research/work-items/RE-001-foundation-kind-json"
spec = importlib.util.spec_from_file_location("kind", prior / "census.py")
kind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kind)
v = kind.v
EDGES = [
    0x64df480, 0x45a0ec, 0x17bf4a0, 0x1aea270, 0x64e65b0, 0x2da1e80, 0x2443a40,
    0x64df4a0, 0x5f7454, 0x18bdb30, 0x64df498, 0x2474630, 0x64df4c0, 0x277a840,
    0x64df4c0, 0x2474630, 0x64df4a0, 0x63f0a50, 0x64df4c0,
]
OTHER = {3: 0x1c2e340, 4: 0x64e6898, 5: 0x2da7f10, 6: 0x2444c50,
         11: 0x2476150, 13: 0x27780e0, 15: 0x2476150}
GOT = {**kind.GOT, 0x64e6708: 0x43bbe90, 0x64df480: 0x6355830, 0x64df498: 0x141e264}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (a, r) in enumerate(zip(CASES, records, strict=True)):
        size, text = [(1427, "MessagePack User to set of AbstractionKind"),
                      (950, "JSON User to MultiSigSigners")][i]
        if not ((r["start"], r["end"]) == (a, a+size)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map Rows::visit_map, {text} ({a:#x})",
            component="foundation", target="node115", target_body_sha256=r["target_body_sha256"],
            evidence=info, source=dict(path=body, encoding="binary", offset=r["source_offset"], length=size,
                                       body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust state decoder, rustc 1.95.0 ThinLTO",
            boundary_basis="Full #115 .text FDE, call site, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def units(first, second, limit, numbers):
    result = {}
    for i in numbers:
        pattern = f"l{limit}/alt_state_decode_bin-*.alt_state_decode-*.alt_state_decode.*-cgu.{i:02}.rcgu.o.rcgu.o"
        (p,), (q,) = [list(Path(base).glob(pattern)) for base in (first, second)]
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("identical objects", limit, i, v.sha(p.read_bytes()))
        result[i] = v.state.Obj(p)
    return result


def names(t, obj, sym):
    base = 0x642f400
    j, off, size = obj.referent(sym, 0)
    if not (off == 0 and size == 112 and obj.bytes(j) == t.read(base, size)):
        raise AssertionError()
    if not (sorted(obj.relocs[j]) == list(range(0, size, 16))):
        raise AssertionError()
    for i, key in enumerate(b"Perp Spot Token Pdi ActivateDexAbstraction ActivateUnifiedAccount AllBoleTokens".split()):
        k, s, add = obj.relocs[j][16*i]
        ix, at, length = obj.referent(s, add)
        slot = base+16*i
        if not ((k, add, length) == (1, 0, len(key))):
            raise AssertionError()
        if not (int.from_bytes(t.read(slot+8, 8), "little") == length):
            raise AssertionError()
        if not (obj.bytes(ix)[at:at+length] == key == t.read(t.rel[slot], length)):
            raise AssertionError()
        print("variant", i, hex(slot), hex(t.rel[slot]), key)


def fields(fn):
    return [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fn[2]]


def destinations(raw, a, fn):
    return [a+x+4+v.i32(raw, x) for x, *_ in fn[2]]


def label(obj, sym):
    return sym.name or obj.sections[sym["st_shndx"]].name


def visitor(obj, codec, marker="AbstractionKind"):
    f, = [f for f in obj.funcs if all(w in f[0] for w in ("4Rows", "visit_map", "4User", marker, codec))]
    return f


def compare_map(t, frames, obj, fn, a, edges, caller, site, offset):
    body, rel = fn[1], fields(fn)
    n = len(body)
    if not (frames[a]["end"] == t.fde[a] == a+n and n == (1427 if a == VA else 950)):
        raise AssertionError()
    target = t.read(a, n)
    stats = v.compare(body, target, rel)
    if not (stats["relocation_qualified"]):
        raise AssertionError()
    counts, bad, literals = v.state.operand_check(t, obj, fn, a)
    if not (not bad and literals == ([b"User"] if a == VA else []) + [b"duplicate key"]):
        raise AssertionError()
    print(fn[0], counts, literals, stats)
    cfi, lsda = v.unwind(obj, fn, t, frames[a])
    if not (destinations(target, a, fn) == edges):
        raise AssertionError()
    refs, bindings = [], {}
    for (x, k, s, add), dest in zip(fn[2], edges, strict=True):
        symbol = label(obj, s)
        if not (bindings.setdefault(symbol, dest) == dest):
            raise AssertionError()
        if not (k in (2, 4, 9) and add == -4):
            raise AssertionError()
        resolved = dest
        if k == 9:
            resolved = t.rel[dest]
            if not (GOT[dest] == resolved and resolved in frames):
                raise AssertionError()
        elif k == 2:
            if not (dest in (0x45a0ec, 0x5f7454)):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (symbol == "_Unwind_Resume"):
                raise AssertionError()
        else:
            if not (dest in frames):
                raise AssertionError()
        refs.append(dict(symbol=symbol, destination=dest, resolved=resolved))
        print(hex(x), k, add, hex(dest), hex(resolved), symbol)
    spans = list(zip([0]+[x+4 for x, *_ in fn[2]], [x for x, *_ in fn[2]]+[n]))

    def layout(data):
        return len(data) == n and all(data[i:j] == body[i:j] for i, j in spans)

    def matches(data):
        return layout(data) and destinations(data, a, fn) == edges

    same = sorted(p for p in t.bylen[n] if layout(t.read(p, n)))
    if a == VA:
        if not (same == [VA, TWIN]):
            raise AssertionError()
        alt = destinations(t.read(TWIN, n), TWIN, fn)
        if not (alt == [OTHER.get(i, d) for i, d in enumerate(edges)]):
            raise AssertionError()
        print("twin", hex(TWIN), [hex(d) for d in alt])
        redirects = OTHER
    else:
        if not (same == [a]):
            raise AssertionError(same)
        redirects = {6: 0x2da1e80}
    if not (matches(target) and not any(matches(b) for b in (t.read(a+1, n), target[:-1], target+b"\0"))):
        raise AssertionError()
    for i, dest in redirects.items():
        x = rel[i]["offset"]
        bad = bytearray(target)
        struct.pack_into("<i", bad, x, dest-a-x-4)
        if not (v.compare(body, bad, rel)["relocation_qualified"] and not matches(bad)):
            raise AssertionError()
    for i in range(n*8):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i%8)
        if not (not matches(bad)):
            raise AssertionError()
    print("rejected", n*8, "bit flips,", len(redirects), "redirects, one byte shift and length +/-1")
    return dict(start=a, end=a+n, frame=frames[a], caller=caller, site=site,
                  symbol=fn[0], source_offset=offset, source_body_sha256=v.sha(body), target_body_sha256=v.sha(target),
                  comparison=stats, relocations=rel, references=refs, cfi=cfi, lsda=lsda)


def main(first, second):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, "pyelftools", v.elftools.__version__, "Python", sys.version.split()[0])
    print(v.subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    for caller, site, callee in [(0x1a93c90, 0x1a93dc5, VA), (0x19f5700, 0x19f5835, TWIN),
                                  (0x2d96820, 0x2d96a55, JSON), (0x2d7ac80, 0x2d7aec9, SIGNERS),
                                  (0x1dbbf90, 0x1dbc021, 0x1ee08e0), (0x23c41f0, 0x23c4207, 0x1c0eab0)]:
        b = t.read(site, 5)
        if not (caller <= site <= frames[caller]["end"]-5 and callee in frames):
            raise AssertionError()
        if not (b[0] == 0xe8 and site+5+v.i32(b, 1) == callee):
            raise AssertionError()
        print("edge", hex(caller), hex(site), b.hex(), hex(callee))
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        slot = 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2)
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        if not (r["r_info_type"] == 7 and r["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"):
            raise AssertionError()
        print("PLT", hex(slot), "_Unwind_Resume")
    small = units(first, second, 60, [0, 3, 8, 11, 12, 13])
    large = units(first, second, 100, [3, 11])
    obj = small[3]
    fn, js = visitor(obj, "rmp_serde"), visitor(obj, "StrRead")
    other = visitor(large[3], "rmp_serde")
    if not (fn[0] == other[0] and len(other[1]) == 1168):
        raise AssertionError()
    print("limit 100 rejected", len(other[1]), v.sha(other[1]))
    prev, = [r for r in json.loads((prior/"census.json").read_bytes())["records"] if r["start"] == JSON]
    if not (v.sha(js[1]) == prev["source_body_sha256"]):
        raise AssertionError()
    json_edges = destinations(t.read(JSON, len(js[1])), JSON, js)
    if not (json_edges == kind.PLAN[JSON][3]):
        raise AssertionError()
    print("JSON control", hex(JSON), v.sha(js[1]))
    if not (t.read(VA+0x26, 4) == struct.pack("<I", (1 << 20)//48)):
        raise AssertionError()
    record = compare_map(t, frames, obj, fn, VA, EDGES, 0x1a93c90, 0x1a93dc5, 0)
    refs = record["references"]
    for i, j in [(4, 3), (5, 7), (6, 5), (11, 13), (13, 15)]:
        if not (EDGES[i] == json_edges[j] and refs[i]["symbol"] == label(obj, js[2][j][2])):
            raise AssertionError()
        print("shared JSON referent", hex(EDGES[i]))
    for i, unit, extent in [(3, 11, 1993), (5, 3, 743), (6, 8, 675)]:
        f, = [f for f in small[unit].funcs if f[0] == refs[i]["symbol"].removeprefix(".text.")]
        if not (len(f[1]) == extent != t.fde[EDGES[i]]-EDGES[i]):
            raise AssertionError()
        print("limit 60 mismatch", hex(EDGES[i]), extent, t.fde[EDGES[i]]-EDGES[i], v.sha(f[1]))

    def follow(objs, unit, symbol, a, jumps=0):
        o = objs[unit]
        f, = [f for f in o.funcs if f[0] == symbol.removeprefix(".text.")]
        size = len(f[1])
        if not (frames[a]["end"] == t.fde[a] == a+size):
            raise AssertionError()
        raw = t.read(a, size)
        result = v.compare(f[1], raw, fields(f))
        count, errors, _ = v.state.operand_check(t, o, f, a)
        if not (result["relocation_qualified"] and not errors and count["jump-table"] == jumps):
            raise AssertionError((hex(a), count, errors))
        print("helper", hex(a), symbol, v.sha(f[1]), v.sha(raw), result, count)
        if a in (0x1aea270, 0x17b7f20, 0x1c0eab0, 0x1ee08e0):
            v.unwind(o, f, t, frames[a])
        children = {}
        for (x, k, s, add), dest in zip(f[2], destinations(raw, a, f), strict=True):
            child = label(o, s)
            print(hex(x), k, add, hex(dest), child)
            if dest == 0x642f400:
                names(t, o, s)
            if dest == 0x18bf310:
                if not (a == 0x23c4090 and "newtype_variant_seed" in child):
                    raise AssertionError()
                continue
            if not (children.setdefault(dest, child) == child):
                raise AssertionError()
        return children

    for i, unit in [(2, 11), (4, 13), (9, 11), (11, 8), (13, 3)]:
        follow(small, unit, refs[i]["symbol"], refs[i]["resolved"], int(i == 2))
    value = follow(large, 11, refs[3]["symbol"], 0x1aea270, 3)
    if not (value[0x2474630] == refs[11]["symbol"]):
        raise AssertionError()
    enum = follow(large, 11, value[0x17b7f20], 0x17b7f20)
    unit = follow(large, 3, enum[0x23c4090], 0x23c4090, 1)
    keys = follow(large, 11, unit[0x1c0eab0], 0x1c0eab0, 2)
    for a in (0x23c6290, 0x23c65f0):
        if not (0x642f400 in follow(large, 3, keys[a], a, 1)):
            raise AssertionError()

    signs = visitor(obj, "StrRead", "MultiSigSigners")
    control = visitor(large[3], "StrRead", "MultiSigSigners")
    if not (signs[0] == control[0] and len(control[1]) == 707):
        raise AssertionError()
    print("limit 100 rejected", len(control[1]), v.sha(control[1]))
    sign_record = compare_map(t, frames, obj, signs, SIGNERS, SIGNER_EDGES, 0x2d7ac80, 0x2d7aec9, 1427)
    links = sign_record["references"]
    for i, j in [(0, 0), (1, 1), (8, 9)]:
        if not (SIGNER_EDGES[i] == json_edges[j] and links[i]["symbol"] == label(obj, js[2][j][2])):
            raise AssertionError()
    for i, u in [(0, 0), (1, 3), (2, 0), (3, 13), (8, 12), (9, 8), (11, 3)]:
        children = follow(small, u, links[i]["symbol"], links[i]["resolved"])
        if i == 2:
            follow(small, 0, children[0x1ee08e0], 0x1ee08e0, 2)
    for i, u, extent in [(4, 8, 671), (6, 3, 723)]:
        f, = [f for f in small[u].funcs if f[0] == links[i]["symbol"].removeprefix(".text.")]
        dest = SIGNER_EDGES[i]
        if not (len(f[1]) == extent != t.fde[dest]-dest):
            raise AssertionError()
        print("limit 60 mismatch", hex(dest), extent, t.fde[dest]-dest, v.sha(f[1]))
    for site, expected in [(0x1ee0f2e, b"authorizedUsers"), (0x1ee134b, b"threshold")]:
        raw = t.read(site, 7)
        dest = site+7+v.i32(raw, 3)
        if not (raw[1] == 0x8d and t.read(dest, len(expected)) == expected):
            raise AssertionError()
        print(hex(site), raw.hex(), hex(dest), expected)
    body = fn[1]+signs[1]
    doc = dict(target_sha256=v.SHA, records=[record, sign_record])
    for name, b in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(*sys.argv[1:3])
