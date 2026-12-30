"""Check field order in the #115 FirewallEntry JSON reader."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-firewall-entry-"
spec = importlib.util.spec_from_file_location(
    "sets", ROOT / "research/work-items/RE-001-foundation-user-sets/census.py")
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
v = s.v
VA = 0x1eb4400
CASES = [VA]
GOT = {**v.GOT, 0x64e08f8: 0x5c56b60}
CALLERS = [(0x1dbc5d0, 0x1dbc667), (0x1ddd790, 0x1ddd96c)]
EDGES = [
    0x1d75420, 0x5d3e40, 0x1db9350, 0x64e08f8, 0x1d75560, 0x1e3e5e0, 0x1e41b20, 0x1dbe700,
    0x1e3e5e0, 0x1dbe700, 0x1d77cf0, 0x1daeb80, 0x1d75420, 0x5d3e40, 0x24a7c50, 0x4325c4,
    0x2e31fb0, 0x1e41b20, 0x45a108, 0x24a7c50, 0x4325c4, 0x2e31fb0, 0x64227d8, 0x6420058,
    0x2cf1300, 0x64227d8, 0x6420058, 0x2cf1300, 0x1d75420, 0x64df4a0, 0x1d77b70, 0x64df4a0,
    0x1daeb80, 0x64df4a0, 0x2cf8390, 0x1d75420, 0x1d75420, 0x6425290, 0x1d76fd0, 0x45a108,
    0x24a7c50, 0x43351a, 0x2e31fb0, 0x1d75420, 0x1d75420, 0x64229e8, 0x64df520, 0x6424440,
    0x64df848, 0x6424458, 0x64df848, 0x6424440, 0x64df520, 0x6424458, 0x64df520, 0x64229e8,
    0x64df520, 0x1d92710, 0x1d92710, 0x1d92710, 0x1d92710, 0x64df4c0, 0x64df4a0, 0x63f0a50,
]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert (r["start"], r["end"]) == (VA, VA+2288)
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    window = dict(id=WINDOW_PREFIX + f"{VA:x}", start=VA, end=r["end"],
        label="serde_json StrRead deserialize_struct for FirewallEntry (0x1eb4400)",
        component="foundation", dependency="vendored-crates", target="node115",
        target_body_sha256=r["target_body_sha256"], evidence=info,
        source=dict(path=body, encoding="binary", offset=0, length=2288, body_sha256=r["source_body_sha256"]),
        source_kind="Rust state decoder with serde_json 1.0.154, rustc 1.95.0 ThinLTO",
        boundary_basis="Full #115 .text FDE, two incoming calls, CFI and LSDA checked",
        relocations=dict(path=info, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=[window])


def data(t, obj, fmt, sym, dest):
    if dest in (0x6420058, 0x64229e8, 0x6424458, 0x6424440, 0x4325c4, 0x43351a):
        return v.check_data(t, obj, fmt, sym, dest)
    j, at, _ = obj.referent(sym, 0)
    buf = obj.bytes(j)
    if dest in (0x5d3e40, 0x45a108):
        expected = b"allowed" if dest == 0x5d3e40 else b"name"
        assert buf[at:at+len(expected)] == expected == t.read(dest, len(expected))
        print("literal", hex(dest), at, expected, flush=True)
        return
    assert at == 0 and buf == t.read(dest, len(buf))
    (pos, (k, symbol, add)), = obj.relocs[j].items()
    assert (k, add) == (1, 0)
    if dest == 0x64227d8:
        text = b"struct FirewallEntry with 2 elements"
        assert pos == 0 and buf == struct.pack("<QQ", 0, len(text))
        assert obj.bytes(symbol["st_shndx"]) == text == t.read(t.rel[dest], len(text))
    else:
        assert dest == 0x6425290 and pos == 24 and len(buf) == 32 and t.rel[dest+24] == 0x29b0290
        assert "FirewallEntry" in symbol.name and "8Expected3fmt" in symbol.name
        raw = t.read(0x29b029b, 7)
        assert raw[1] == 0x8d and 0x29b02a2+v.i32(raw, 3) == 0x46590f
        assert t.read(0x46590f, 20) == b"struct FirewallEntry"
        print("Expected", buf.hex(), hex(t.rel[dest+24]), raw.hex(), symbol.name, flush=True)


def main(first, second, before_a):
    assert __debug__
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA
    print("RE-001 #3906 #115", v.SHA, v.elftools.__version__, sys.version.split()[0], flush=True)
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    for caller, site in CALLERS:
        raw = t.read(site, 5)
        assert caller <= site <= frames[caller]["end"]-5 and raw[0] == 0xe8
        assert site+5+v.i32(raw, 1) == VA
        print(hex(caller), hex(site), raw.hex(), hex(VA), flush=True)
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        slot = 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2)
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        assert r["r_info_type"] == 7 and r["r_addend"] == 0
        assert elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
    objs = s.units(first, second, 60, range(16))
    neg, = Path(before_a).glob("l60/alt_state_decode_bin-*.alt_state_decode-*.alt_state_decode.*-cgu.00.rcgu.o.rcgu.o")

    def select(o):
        f, = [f for f in o.funcs if all(w in f[0] for w in ("StrRead", "FirewallEntry", "deserialize_struct"))]
        return f

    obj = objs[0]
    fn, other = select(obj), select(v.state.Obj(neg))
    assert fn[0] == other[0] and len(other[1]) == 2515
    print("reversed fields rejected", len(other[1]), v.sha(other[1]), flush=True)
    body, rel = fn[1], s.fields(fn)
    assert len(body) == 2288 and t.fde[VA] == frames[VA]["end"] == VA+2288
    target = t.read(VA, len(body))
    stats = v.compare(body, target, rel)
    assert stats["relocation_qualified"] and s.destinations(target, VA, fn) == EDGES
    counts, errors, _ = v.state.operand_check(t, obj, fn, VA)
    assert not errors and len(rel) == 64
    print(hex(VA), fn[0], counts, stats, flush=True)
    cfi, lsda = v.unwind(obj, fn, t, frames[VA])
    refs, bindings, helpers = [], {}, {}
    for (x, k, sym, add), dest in zip(fn[2], EDGES, strict=True):
        assert k in (2, 4, 9) and add == -4
        name = s.label(obj, sym)
        assert bindings.setdefault(name, dest) == dest
        resolved = dest
        if k == 9:
            resolved = t.rel[dest]
            assert resolved == GOT[dest] and resolved in frames
        elif dest == 0x63f0a50:
            assert name == "_Unwind_Resume"
        elif dest not in frames:
            assert k == 2
            data(t, obj, objs[12], sym, dest)
        elif name not in helpers:
            (j, f), = [(j, f) for j, o in objs.items() if o is obj or sym["st_shndx"] == "SHN_UNDEF"
                       for f in o.funcs if f[0] == name.removeprefix(".text.").removeprefix("unlikely.")]
            n = frames[dest]["end"]-dest
            ok = n == len(f[1]) and v.compare(f[1], t.read(dest, n), s.fields(f))["relocation_qualified"]
            helpers[name] = [j, len(f[1]), n, ok]
            print("child", hex(dest), helpers[name], v.sha(f[1]), flush=True)
            if not ok:
                assert n != len(f[1])
            if dest in (0x1e3e5e0, 0x1e41b20, 0x1d92710):
                assert ok
        print(hex(x), k, add, hex(dest), hex(resolved), name, flush=True)
        refs.append(dict(symbol=name, destination=dest, resolved=resolved))
    spans = list(zip([0]+[r["offset"]+4 for r in rel], [r["offset"] for r in rel]+[len(body)]))

    def layout(b):
        return len(b) == len(body) and all(b[i:j] == body[i:j] for i, j in spans)

    def matches(b):
        return layout(b) and s.destinations(b, VA, fn) == EDGES

    same = sorted(p for p in t.bylen[len(body)] if layout(t.read(p, len(body))))
    twin = 0x526af20
    assert same == [VA, twin], same
    twin_edges = s.destinations(t.read(twin, len(body)), twin, fn)
    assert twin_edges[5:7] == [0x525f900, 0x525ffc0] and twin_edges != EDGES
    print("same layout excluded", hex(twin), [hex(x) for x in twin_edges], flush=True)
    for i, d in [(5, 0x1e41b20), (37, 0x6420058)]:
        x = rel[i]["offset"]
        bad = bytearray(target)
        struct.pack_into("<i", bad, x, d-VA-x-4)
        assert v.compare(body, bad, rel)["relocation_qualified"] and not matches(bad)
    assert matches(target) and not any(matches(b) for b in (target[:-1], target+b"\0", t.read(VA+1, len(body))))
    for i in range(len(body)*8):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i%8)
        assert not matches(bad)
    print("rejected", len(body)*8, "bit flips, shift, length +/-1 and two redirections", flush=True)
    record = dict(start=VA, end=VA+len(body), frame=frames[VA], callers=CALLERS, symbol=fn[0], comparison=stats,
                  cfi=cfi, lsda=lsda, source_offset=0, relocations=rel, references=refs, helpers=helpers,
                  source_body_sha256=v.sha(body), target_body_sha256=v.sha(target))
    doc = dict(target_sha256=v.SHA, records=[record])
    for name, b in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:4])
