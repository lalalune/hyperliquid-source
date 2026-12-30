"""Check SubAccount and the Outcome variant user sets in the same two Rust builds."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-account-outcome-"
spec = importlib.util.spec_from_file_location(
    "sets", ROOT / "research/work-items/RE-001-foundation-user-sets/census.py")
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
v = s.v
SUB, MAP, TWIN = 0x1f70680, 0x27c3310, 0x27c09e0
CASES = [SUB]
GOT = {**v.GOT, 0x64e08f8: 0x5c56b60, 0x64e6910: 0x43bbe20}
# Direct destinations and GOT slot addresses from the two ELF intervals.
SUB_REFS = [
    0x1d75420, 0x1db9350, 0x64e08f8, 0x5d1b6c, 0x453720, 0x1d75560, 0x1e41b20, 0x1e3e180,
    0x1e3e180, 0x1dbe700, 0x1d75420, 0x1e41b20, 0x1dbe700, 0x64df4a0, 0x1d77b70, 0x5d1fff,
    0x24a7c50, 0x4325c4, 0x2e31fb0, 0x1e3e180, 0x1dbe700, 0x24a58f0, 0x6420338, 0x6420058,
    0x2cf1300, 0x64df4a0, 0x1d77cf0, 0x1daeb80, 0x64df4a0, 0x5d1e84, 0x24a7c50, 0x4325c4,
    0x2e31fb0, 0x6420338, 0x6420058, 0x2cf1300, 0x1daeb80, 0x64df4a0, 0x64df4a0, 0x2cf8390,
    0x5d1ee9, 0x24a7c50, 0x4325c4, 0x2e31fb0, 0x1d75420, 0x1d75420, 0x1d75420, 0x1d75420,
    0x6426b50, 0x1d76fd0, 0x5d1ee9, 0x24a7c50, 0x43351a, 0x2e31fb0, 0x5d1e84, 0x24a7c50,
    0x43351a, 0x2e31fb0, 0x5d1fff, 0x24a7c50, 0x43351a, 0x2e31fb0, 0x1d75420, 0x1d75420,
    0x1d75420, 0x64229e8, 0x64df520, 0x6424458, 0x64df848, 0x6424440, 0x64df848, 0x6424440,
    0x64df520, 0x6424458, 0x64df520, 0x64229e8, 0x64df520, 0x1d92710, 0x1d92710, 0x1d92710,
    0x1d92710, 0x64df4c0, 0x64df4a0, 0x63f0a50,
]
MAP_REFS = [
    0x1db9350, 0x2831490, 0x1e33050, 0x64e6910, 0x1d75420, 0x2447f90, 0x64df4a0,
    0x2dad0a0, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x246e3a0,
    0x64df4c0, 0x2779c40, 0x64df4c0, 0x246e3a0, 0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0,
]
PLANS = [
    (SUB, 0, "10SubAccount", "deserialize_struct", 3958, 3956, SUB_REFS),
    (MAP, 3, "OutcomeSubDeployerActionVariant", "visit_map", 966, 694, MAP_REFS),
]


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    r, = records
    assert (r["start"], r["end"]) == (SUB, SUB+3958)
    window = dict(id=WINDOW_PREFIX + f"{SUB:x}", start=SUB, end=r["end"],
        label="serde_json StrRead deserialize_struct for SubAccount (0x1f70680)",
        component="foundation", dependency="vendored-crates", target="node115",
        target_body_sha256=r["target_body_sha256"], evidence=info,
        source=dict(path=body, encoding="binary", offset=0, length=3958,
                    body_sha256=r["source_body_sha256"]),
        source_kind="Rust state decoder with serde_json 1.0.154, rustc 1.95.0 ThinLTO",
        boundary_basis="Full #115 .text FDE, incoming call, CFI and LSDA checked",
        relocations=dict(path=info, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=[window])


def trace(t, frames):
    for caller, site, dest in [
        (0x2678bc0, 0x2678c8d, SUB), (0x2d1ce30, 0x2d1d05f, MAP), (0x2d1c6e0, 0x2d1c926, TWIN),
        (MAP, 0x27c33cc, 0x2831490), (0x2831490, 0x283150f, 0x1e22770),
        (0x2831490, 0x283156a, 0x1dec800), (0x1e22770, 0x1e22839, 0x2749410),
        (0x1dec800, 0x1dec8af, 0x2749410), (0x27b5d70, 0x27b5f63, 0x2dad0a0),
        (0x279a260, 0x279a453, 0x2da2f60),
    ]:
        assert caller <= site <= frames[caller]["end"]-5 and dest in frames
        raw = t.read(site, 5)
        assert raw[0] == 0xe8 and site+5+v.i32(raw, 1) == dest
        print("call", hex(caller), hex(site), raw.hex(), hex(dest), flush=True)
    for site, dest, text in [
        (0x2678c7f, 0x5f6d09, b"SubAccount"), (0x2773afb, 0x79c5b4, b"struct SubAccount"),
        (0x27b5e3b, 0x5f6f62, b"OutcomeSubDeployerActionVariant"),
        (0x279a32b, 0x60d42b, b"Hip3SubDeployerActionVariant"),
        (0x2678c86, 0x643b010, None), (0x2749508, 0x643ae90, None), (0x27b5e42, 0x643ae90, None),
    ]:
        raw = t.read(site, 7)
        assert raw[1] == 0x8d and site+7+v.i32(raw, 3) == dest
        assert text is None or t.read(dest, len(text)) == text, t.read(dest, 35)
        print("lea", hex(site), raw.hex(), hex(dest), text, flush=True)
    for base, keys in [(0x643b010, b"n name s sub_account_user m master"),
                       (0x643ae90, b"registerAndAssociateNamedOutcomeFromTemplate registerQuestionFromTemplate "
                                    b"registerStandaloneOutcomeFromTemplate settleOutcome settleQuestion")]:
        for i, key in enumerate(keys.split()):
            slot = base+16*i
            assert int.from_bytes(t.read(slot+8, 8), "little") == len(key)
            assert t.read(t.rel[slot], len(key)) == key
            print(hex(slot), hex(t.rel[slot]), key, flush=True)


def data(t, objs, obj, sym, dest):
    if dest == 0x64229e8 and obj is objs[3]:
        sym, = objs[0].st.get_symbol_by_name(sym.name)
        obj = objs[0]
    if dest in (0x6420058, 0x64229e8, 0x6424458, 0x6424440, 0x4325c4, 0x43351a):
        return v.check_data(t, obj, objs[12], sym, dest)
    j, at, _ = obj.referent(sym, 0)
    if dest == 0x5d1b6c:
        return  # jump table checked in operand_check
    if dest in (0x6420338, 0x6426b50):
        buf = obj.bytes(j)
        assert not at and buf == t.read(dest, len(buf))
        (pos, (k, src, add)), = obj.relocs[j].items()
        assert (k, add) == (1, 0)
        if dest == 0x6420338:
            text = b"struct SubAccount with 3 elements"
            assert pos == 0 and buf == struct.pack("<QQ", 0, len(text))
            assert obj.bytes(src["st_shndx"]) == text == t.read(t.rel[dest], len(text))
        else:
            assert pos == 24 and len(buf) == 32 and t.rel[dest+24] == 0x2773af0
            assert "SubAccount" in src.name and "8Expected3fmt" in src.name
            print("Expected", buf.hex(), hex(t.rel[dest+24]), src.name, flush=True)
        return
    expected = {0x453720: b"sub_account_user", 0x5d1fff: b"n", 0x5d1e84: b"s",
                0x5d1ee9: b"m", 0x5f7454: b"duplicate key"}[dest]
    assert obj.bytes(j)[at:at+len(expected)] == expected == t.read(dest, len(expected))


def main(first, second):
    assert __debug__
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA
    print("RE-001 #3906 #115", v.SHA, v.elftools.__version__, sys.version.split()[0], flush=True)
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    trace(t, frames)
    objs = s.units(first, second, 60, [0, 3, 8, 11, 12, 13, 14])
    control = s.units(first, second, 100, [0, 3, 8])
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        slot = 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2)
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        assert r["r_info_type"] == 7 and r["r_addend"] == 0
        assert elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
    records, bodies, bindings = [], b"", {}
    for a, unit, marker, method, size, short, edges in PLANS:
        obj = objs[unit]

        def select(o):
            f, = [f for f in o.funcs if (a == SUB or "4Rows" in f[0]) and all(w in f[0] for w in ("StrRead", marker, method))]
            return f

        fn, other = select(obj), select(control[unit])
        assert fn[0] == other[0] and len(other[1]) == short
        print("limit 100 rejected", hex(a), short, v.sha(other[1]), flush=True)
        body, rel = fn[1], s.fields(fn)
        assert len(body) == size and frames[a]["end"] == t.fde[a] == a+size
        raw = t.read(a, size)
        stats = v.compare(body, raw, rel)
        assert stats["relocation_qualified"] and s.destinations(raw, a, fn) == edges
        counts, errors, _ = v.state.operand_check(t, obj, fn, a)
        assert not errors and counts["jump-table"] == int(a == SUB)
        print(hex(a), fn[0], counts, stats, flush=True)
        cfi, lsda = v.unwind(obj, fn, t, frames[a])
        refs = []
        for (x, k, sym, add), dest in zip(fn[2], edges, strict=True):
            assert k in (2, 4, 9) and add == -4
            name = s.label(obj, sym)
            resolved = dest
            if k == 9:
                resolved = t.rel[dest]
                assert resolved == GOT[dest] and resolved in frames
            elif dest == 0x63f0a50:
                assert name == "_Unwind_Resume"
            elif dest not in frames:
                assert k == 2
                data(t, objs, obj, sym, dest)
            children = []
            if resolved in frames:
                assert bindings.setdefault(name, resolved) == resolved
                for j, o in objs.items():
                    if sym["st_shndx"] != "SHN_UNDEF" and o is not obj:
                        continue
                    for f in o.funcs:
                        if f[0] != name.removeprefix(".text.").removeprefix("unlikely."):
                            continue
                        n = t.fde[resolved]-resolved
                        ok = n == len(f[1]) and v.compare(f[1], t.read(resolved, n), s.fields(f))["relocation_qualified"]
                        children.append([j, len(f[1]), n, ok])
                if k == 4 or dest in (0x24a7c50, 0x64e6910):
                    misses = {0x1d75420: 207, 0x1e33050: 1064, 0x2447f90: 671, 0x2dad0a0: 675}
                    assert len(children) == 1 and children[0][3] == (dest not in misses), (name, children)
                    if dest in misses:
                        assert children[0][1] == misses[dest]
            print(hex(x), k, add, hex(dest), hex(resolved), children, name, flush=True)
            refs.append(dict(symbol=name, destination=dest, resolved=resolved, helpers=children))
        if a == MAP:
            value, = [f for f in control[0].funcs if f[0] == refs[2]["symbol"]]
            assert "BTreeSet" in value[0] and "4User" in value[0]
            addr = edges[2]
            assert addr == 0x1e33050 and frames[addr]["end"] == addr+len(value[1]) == addr+1304
            result = v.compare(value[1], t.read(addr, 1304), s.fields(value))
            count, errors, _ = v.state.operand_check(t, control[0], value, addr)
            assert result["relocation_qualified"] and not errors
            print("limit 100 value", hex(addr), v.sha(value[1]), result, count, flush=True)
            v.unwind(control[0], value, t, frames[addr])
            for (x, k, sym, add), dest in zip(value[2], s.destinations(t.read(addr, 1304), addr, value), strict=True):
                print(hex(x), k, add, hex(dest), s.label(control[0], sym), flush=True)
            iterator, = [f for f in control[8].funcs if f[0] == refs[5]["symbol"]]
            assert len(iterator[1]) == 938 == t.fde[edges[5]]-edges[5]
            rejected = v.compare(iterator[1], t.read(edges[5], 938), s.fields(iterator))
            diff = rejected["non_relocation_difference_offsets"]
            assert not rejected["relocation_qualified"] and len(diff) == 766
            print("limit 100 iterator rejected", hex(edges[5]), v.sha(iterator[1]), len(diff), diff[:10], flush=True)
        spans = list(zip([0]+[r["offset"]+4 for r in rel], [r["offset"] for r in rel]+[size]))

        def layout(b):
            return len(b) == size and all(b[i:j] == body[i:j] for i, j in spans)

        def matches(b):
            return layout(b) and s.destinations(b, a, fn) == edges

        same = sorted(p for p in t.bylen[size] if layout(t.read(p, size)))
        print("same layout", [hex(p) for p in same], flush=True)
        if a == MAP:
            assert same == [TWIN, MAP, 0x3728550, 0x372dcf0]
            for twin in same:
                targets = s.destinations(t.read(twin, size), twin, fn)
                print(hex(twin), [hex(x) for x in targets], flush=True)
                assert (targets == edges) == (twin == MAP)
            redirects = {1: 0x2cec1a0, 3: 0x64e6700, 7: 0x2da2f60}
            assert s.destinations(t.read(TWIN, size), TWIN, fn) == [redirects.get(i, d) for i, d in enumerate(edges)]
        else:
            assert same == [SUB]
            redirects = {6: 0x1e3e180, 48: 0x6420058}
        for i, d in redirects.items():
            x = rel[i]["offset"]
            bad = bytearray(raw)
            struct.pack_into("<i", bad, x, d-a-x-4)
            assert v.compare(body, bad, rel)["relocation_qualified"] and not matches(bad)
        assert matches(raw) and not any(matches(b) for b in (raw[:-1], raw+b"\0", t.read(a+1, size)))
        for i in range(size*8):
            bad = bytearray(raw)
            bad[i//8] ^= 1 << (i%8)
            assert not matches(bad)
        print("rejected", size*8, "bit flips, shift, length +/-1 and", len(redirects), "redirections", flush=True)
        records.append(dict(start=a, end=a+size, frame=frames[a], symbol=fn[0], comparison=stats,
                            cfi=cfi, lsda=lsda, source_offset=len(bodies), relocations=rel, references=refs,
                            source_body_sha256=v.sha(body), target_body_sha256=v.sha(raw)))
        if a == SUB:
            bodies += body
    control_map = records.pop()
    del control_map["source_offset"]
    assert control_map["source_body_sha256"] == "d24e4af578433aedd92e9283a980a4b8bfc9f7d2d978c0a324a66091b73c818b"
    doc = dict(target_sha256=v.SHA, records=records, unregistered_control=control_map)
    for name, b in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:3])
