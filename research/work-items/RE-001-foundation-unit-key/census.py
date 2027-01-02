"""Check the outer JSON pair visitor against a unit and a non-unit key."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-unit-key-"
spec = importlib.util.spec_from_file_location(
    "key", ROOT / "research/work-items/RE-001-foundation-key-json/census.py")
key = importlib.util.module_from_spec(spec)
spec.loader.exec_module(key)
v = key.v
START, END = 0x1dc94b0, 0x1dc9876
# Observed VA for each destination. The order is by offset in .text.
EDGES = [
    0x1dbe700, 0x1d75420, 0x1dbe700, 0x1e3e7c0, 0x1dbe700, 0x1f38bd0,
    0x64df508, 0x64df508, 0x1d77cf0, 0x64df508, 0x64df508, 0x1daeb80,
    0x64df4a0, 0x1da58e0, 0x2cf8390, 0x6420e98, 0x2cf1300, 0x6420e98,
    0x2cf1300, 0x6420e98, 0x1d76fd0, 0x64229e8, 0x64df520, 0x6422b68,
    0x64df848, 0x6422b68, 0x64df520, 0x64df4a0, 0x63f0a50, 0x1daa3e0,
    0x1daa3e0, 0x63f0a50, 0x64df4c0,
]


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    row, = records
    if not (row["start"] == START and row["end"] == END):
        raise AssertionError()
    w = dict(id=WINDOW_PREFIX + f"{START:x}", start=START, end=END,
             label="serde_json StrRead SeqAccess for ((), UniqueKeyState) layout (0x1dc94b0)",
             component="foundation", dependency="vendored-crates", target="node115",
             target_body_sha256=row["target_body_sha256"], evidence=info,
             source=dict(path=body, encoding="binary", offset=0, length=END-START,
                         body_sha256=row["source_body_sha256"]),
             source_kind="serde_json 1.0.154, unit key, stand-in vote ordering, rustc 1.95.0 ThinLTO",
             boundary_basis="Full #115 .text FDE, incoming and outgoing calls, CFI and LSDA",
             relocations=dict(path=info, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=[w])


def visitor(obj):
    f, = [f for f in obj.funcs if "17next_element_seed" in f[0]
          and "14UniqueKeyState" in f[0] and "VoteGlobalAction" in f[0] and len(f[1]) > 500]
    return f


def main(first, second, control):
    if not (__debug__ and len({Path(x).resolve() for x in (first, second, control)}) == 3):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, "pyelftools", v.elftools.__version__, "Python", sys.version.split()[0])
    print(v.subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    if not (frames[START]["end"] == t.fde[START] == END):
        raise AssertionError()
    caller, site = 0x27d57d0, 0x27d5857
    b = t.read(site, 5)
    if not (caller <= site <= frames[caller]["end"]-5):
        raise AssertionError()
    if not (b[0] == 0xe8 and site+5+v.i32(b, 1) == START):
        raise AssertionError()
    print("incoming call", hex(caller), hex(site), b.hex(), frames[START])
    p, q = v.unit(first, "00"), v.unit(second, "00")
    if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
        raise AssertionError()
    print("equal CGU 00", v.sha(p.read_bytes()))
    obj = v.state.Obj(p)
    fn = visitor(obj)
    name, code, fields, _, _ = fn
    if not (len(code) == END-START and "11PhantomDataTuI" in name):
        raise AssertionError()
    neg = visitor(v.state.Obj(v.unit(control, "00")))
    if not (len(neg[1]) == 1166 and "6Hash32" in neg[0]):
        raise AssertionError()
    print("Hash32", len(neg[1]), v.sha(neg[1]), neg[0])
    print("unit", len(code), v.sha(code), name)
    cfi, lsda = v.unwind(obj, fn, t, frames[START])
    counts, errors, _ = v.state.operand_check(t, obj, fn, START)
    if not (not errors):
        raise AssertionError(errors)
    print(counts)
    # Confirm that the alternate cleanup has the same absolute destinations as
    # the one in the inner reader. Neither cleanup is registered by this packet.
    children = {}
    for a, i in [(key.READER, 5), (key.DROP, 13), (key.RESULT, 29)]:
        sym = fields[i][2]
        name_ref = (sym.name or obj.sections[sym["st_shndx"]].name).removeprefix(".text.")
        child, = [f for f in obj.funcs if f[0] == name_ref]
        if not (len(child[1]) == key.CASES[a][0] and "14UniqueKeyState" in name_ref):
            raise AssertionError()
        children[a] = child
    for a, f in children.items():
        va = 0x1daa3e0 if a == key.RESULT else a
        if not (len(f[1]) == t.fde[va]-va):
            raise AssertionError()
        rels = [dict(offset=x, width=4, kind=k, addend=add) for x, k, _, add in f[2]]
        dests = [va+x+4+v.i32(t.read(va+x, 4), 0) for x, *_ in f[2]]
        if not (dests == key.EDGES[a]):
            raise AssertionError()
        stats = v.compare(f[1], t.read(va, len(f[1])), rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        print(hex(va), "child witness", v.sha(f[1]), stats["raw_equal_bytes"], len(f[1]))
    if not ("16deserialize_unit" in fields[3][2].name):
        raise AssertionError()
    pair = children[key.RESULT]
    if not ("6ResultTuI" in pair[0]):
        raise AssertionError()
    inner, = [f for f in obj.funcs if len(f[1]) == 86 and "14UniqueKeyState" in f[0]
              and "6ResultI" in f[0] and "VoteGlobalAction" in f[0]]
    if not (inner[0] != pair[0] and inner[1] == pair[1]):
        raise AssertionError()
    print("Result symbols", inner[0], pair[0], "same section", inner[3] == pair[3])
    for body, addr in ((inner, key.RESULT), (pair, 0x1daa3e0)):
        if not (t.fde[addr] == addr + len(body[1])):
            raise AssertionError()
        if not ([addr+x+4+v.i32(t.read(addr+x, 4), 0) for x, *_ in body[2]] == key.EDGES[key.RESULT]):
            raise AssertionError()
        relocations = [dict(offset=x, width=4, kind=k, addend=add) for x, k, _, add in body[2]]
        if not (v.compare(body[1], t.read(addr, len(body[1])), relocations)["relocation_qualified"]):
            raise AssertionError()
        v.unwind(obj, body, t, frames[addr])
    inner_calls = 0
    for x, _, s, _ in children[key.READER][2]:
        if key.READER+x+4+v.i32(t.read(key.READER+x, 4), 0) == key.RESULT:
            if not ((s.name or obj.sections[s["st_shndx"]].name).removeprefix(".text.") == inner[0]):
                raise AssertionError()
            inner_calls += 1
    if not (inner_calls == 4):
        raise AssertionError()
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        for sec, slot, kind, symbol in [(".rela.dyn", 0x64df508, 6, "memcpy"),
                                       (".rela.plt", 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2), 7, "_Unwind_Resume")]:
            r, = [r for r in elf.get_section_by_name(sec).iter_relocations() if r["r_offset"] == slot]
            if not (r["r_info_type"] == kind and r["r_addend"] == 0):
                raise AssertionError()
            if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == symbol):
                raise AssertionError()
    # Follow the tuple vtable reference into the other post-ThinLTO unit.
    p, q = v.unit(first, "13"), v.unit(second, "13")
    if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
        raise AssertionError()
    other = v.state.Obj(p)
    _, method, _ = obj.relocs[fields[15][2]["st_shndx"]][24]
    fmt, = [f for f in other.funcs if f[0] == method.name]
    if not ("12TupleVisitor" in method.name and "14UniqueKeyState" in method.name):
        raise AssertionError()
    start = 0x26a13d0
    if not (t.fde[start] == start + len(fmt[1]) == start + 25):
        raise AssertionError()
    (x, k, sym, add), = fmt[2]
    if not ((x, k, add) == (14, 2, -4)):
        raise AssertionError()
    literal = start+x+4+v.i32(t.read(start, 25), x)
    if not (literal == 0x5f3f54 and other.bytes(sym["st_shndx"]) == t.read(literal, 17) == b"a tuple of size 2"):
        raise AssertionError()
    mask = [dict(offset=x, width=4, kind=k, addend=add)]
    stats = v.compare(fmt[1], t.read(start, 25), mask)
    if not (stats["relocation_qualified"]):
        raise AssertionError()
    print("equal CGU 13", v.sha(p.read_bytes()))
    print("Expected::fmt", method.name, fmt[1].hex(), t.read(start, 25).hex(), hex(literal), stats)
    target = t.read(START, END-START)
    rels, refs, bindings = [], [], {}
    for (x, k, s, add), dest in zip(fields, EDGES, strict=True):
        label = s.name or obj.sections[s["st_shndx"]].name
        if not (bindings.setdefault(label, dest) == dest):
            raise AssertionError()
        if not (add == -4 and k in (2, 4, 9) and START+x+4+v.i32(target, x) == dest):
            raise AssertionError()
        if dest in (key.READER, key.DROP, 0x1daa3e0):
            if not (label.removeprefix(".text.") == children[key.RESULT if dest == 0x1daa3e0 else dest][0]):
                raise AssertionError()
        resolved = dest
        if dest == 0x64df508:
            if not (label == "memcpy" and k == 9):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (label == "_Unwind_Resume"):
                raise AssertionError()
        elif k == 9:
            resolved = t.rel[dest]
            if not (resolved == v.GOT[dest] and resolved in frames):
                raise AssertionError()
        elif dest == 0x64229e8:
            v.check_data(t, obj, None, s, dest)
        elif dest in (0x6420e98, 0x6422b68):
            j, off, _ = obj.referent(s, 0)
            (at, (kind, sym, delta)), = obj.relocs[j].items()
            if not (k == 2 and off == delta == 0 and kind == 1):
                raise AssertionError()
            if dest == 0x6420e98:
                if not (obj.bytes(j) == t.read(dest, 32) and at == 24):
                    raise AssertionError()
                if not ("8Expected3fmt" in sym.name and t.rel[dest+24] == 0x26a13d0):
                    raise AssertionError()
                if not (0x26a13d0 in frames):
                    raise AssertionError()
            else:
                if not (at == 0 and obj.bytes(j)[16:] == t.read(dest+16, 8) == struct.pack("<II", 1750, 17)):
                    raise AssertionError()
                if not (t.read(t.rel[dest], 58).rstrip(b"\0").endswith(b"/src/de.rs")):
                    raise AssertionError()
        else:
            if not (dest in frames):
                raise AssertionError()
        print(hex(x), k, add, hex(dest), hex(resolved), label)
        refs.append(dict(symbol=label, destination=dest, resolved=resolved))
        rels.append(dict(offset=x, width=4, kind=k, addend=add))
    spans = list(zip([0]+[x+4 for x, *_ in fields], [x for x, *_ in fields]+[len(code)]))

    def matches(b):
        return (len(b) == len(code) and all(b[l:r] == code[l:r] for l, r in spans)
                and all(START+x+4+v.i32(b, x) == d for (x, *_), d in zip(fields, EDGES, strict=True)))

    if not (matches(target) and not matches(t.read(START+1, len(code)))):
        raise AssertionError()
    if not (not matches(target[:-1]) and not matches(target+b"\0")):
        raise AssertionError()
    x = fields[29][0]
    wrong = bytearray(target)
    struct.pack_into("<i", wrong, x, key.RESULT-START-x-4)
    if not (v.compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)):
        raise AssertionError()
    for i in range(8*len(code)):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i%8)
        if not (not matches(bad)):
            raise AssertionError()
    stats = v.compare(code, target, rels)
    if not (stats["relocation_qualified"]):
        raise AssertionError()
    print("Rejected same-destination twin substitution, shift, length +/-1 and", 8*len(code), "bit flips", stats)
    row = dict(start=START, end=END, frame=frames[START], caller=caller, call=site, symbol=name,
               source_offset=0, source_body_sha256=v.sha(code), target_body_sha256=v.sha(target),
               relocations=rels, references=refs, cfi=cfi, lsda=lsda, comparison=stats)
    info = json.dumps(dict(target_sha256=v.SHA, records=[row]), indent=2)+"\n"
    for path, data in [("census.json", info.encode()), ("bodies.bin", code)]:
        if "--write" in sys.argv:
            (PACKET/path).write_bytes(data)
        if not ((PACKET/path).read_bytes() == data):
            raise AssertionError()
        print(path, v.sha(data))


if __name__ == "__main__":
    main(*sys.argv[1:4])
