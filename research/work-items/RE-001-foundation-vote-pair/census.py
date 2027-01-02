"""Check the vote pair reader, Result cleanup and nested state specialization."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-vote-pair-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
READER, RESULT = 0x1dc62c0, 0x1da9560
CASES = {READER: (1074, "serde_json StrRead SeqAccess"),
         RESULT: (136, "core::ptr::drop_in_place of serde_json Result")}
CALLS = {READER: [(0x28065e0, 0x2806667)],
         RESULT: [(READER, 0x1dc66b5), (READER, 0x1dc66df)]}
# Observed VA destinations, ordered by relocation offset.
EDGES = {
    READER: [
        0x1dbe700, 0x1d75420, 0x1dbe700, 0x2943460, 0x64df508, 0x1dbe700, 0x1eaa1c0, 0x64df508,
        0x64210f8, 0x2cf1300, 0x1db1b80, 0x64df508, 0x1d77cf0, 0x64df508, 0x64df508, 0x1daeb80,
        0x64df4a0, 0x1db1b80, 0x1d9f610, 0x2cf8390, 0x64210f8, 0x2cf1300, 0x64210f8, 0x1d76fd0,
        0x64229e8, 0x64df520, 0x6422b68, 0x64df848, 0x6422b68, 0x64df520, 0x1db1b80, 0x64df4c0,
        0x64df4a0, 0x63f0a50, 0x1da9560, 0x1d9f610, 0x64df4c0, 0x1da9560, 0x63f0a50, 0x64df4c0,
    ],
    RESULT: [0x1daeb80, 0x64df4a0, 0x1db1b80, 0x1d9f610, 0x1d9f610, 0x63f0a50,
             0x64df4c0, 0x64df4a0, 0x63f0a50],
}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = CASES[a]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"{label}, (VoteGlobalAction, ValueState) layout ({a:#x})",
            component="foundation", target="node115",
            dependency="vendored-crates" if a == READER else "rust-core",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, state JSON harness with stand-in vote ordering",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def data(t, obj, other, sym, va):
    if va == 0x64229e8:
        return v.check_data(t, obj, other, sym, va)
    j, off, _ = obj.referent(sym, 0)
    if not (off == 0):
        raise AssertionError()
    b = obj.bytes(j)
    (at, (kind, ref, add)), = obj.relocs[j].items()
    if not ((kind, add) == (1, 0)):
        raise AssertionError()
    if va == 0x6422b68:
        if not (at == 0 and b[16:] == t.read(va+16, 8) == struct.pack("<II", 1750, 17)):
            raise AssertionError()
        if not (t.read(t.rel[va], 58).rstrip(b"\0").endswith(b"/src/de.rs")):
            raise AssertionError()
        return
    if not (va == 0x64210f8 and len(b) == 32 and at == 24 and b == t.read(va, 32)):
        raise AssertionError()
    if not ("12TupleVisitor" in ref.name and "10CValidator" in ref.name):
        raise AssertionError()
    if not ("VoteGlobalAction" in ref.name and "8Expected3fmt" in ref.name):
        raise AssertionError()
    start = t.rel[va+24]
    if not (start == 0x26a13d0 and t.fde[start] == start+25):
        raise AssertionError()
    fmt, = [f for f in other.funcs if f[0] == ref.name]
    (x, k, literal, delta), = fmt[2]
    if not ((x, k, delta) == (14, 2, -4) and len(fmt[1]) == 25):
        raise AssertionError()
    target = t.read(start, 25)
    if not (start+x+4+v.i32(target, x) == 0x5f3f54):
        raise AssertionError()
    if not (t.read(0x5f3f54, 17) == other.bytes(literal["st_shndx"]) == b"a tuple of size 2"):
        raise AssertionError()
    if not (fmt[1][:14] == target[:14] and fmt[1][18:] == target[18:]):
        raise AssertionError()
    print("tuple vtable", hex(va), b.hex(), hex(start), fmt[0], fmt[1].hex(), target.hex())


def select(obj, n, key="10CValidator"):
    f, = [f for f in obj.funcs if len(f[1]) == n and "VoteGlobalAction" in f[0]
          and "10ValueState" in f[0] and key in f[0] and "serde_json" in f[0]]
    return f


def child(obj, fn, index, owner=None):
    sym = fn[2][index][2]
    name = (sym.name or obj.sections[sym["st_shndx"]].name).removeprefix(".text.")
    f, = [f for f in (owner or obj).funcs if f[0] == name]
    return f


def witnesses(t, frames, obj, vote, control, selected):
    pair = selected[READER]
    neg = select(control, 1074, "7Address")
    if not (neg[1] == pair[1] and select(control, 136, "7Address")[1] == selected[RESULT][1]):
        raise AssertionError()
    print("Address control shares both unlinked bodies", v.sha(neg[1]))
    for i, va, size in [(6, 0x1eaa1c0, 4154), (18, 0x1d9f610, 276)]:
        f = child(control, neg, i)
        if not (len(f[1]) == size != t.fde[va]-va):
            raise AssertionError()
        print("Address child mismatch", hex(va), size, v.sha(f[1]), f[0])
    action_drop = child(obj, pair, 10)
    if not (len(action_drop[1]) == 790 and t.fde[0x1db1b80] == 0x1db1b80+779):
        raise AssertionError()
    print("action drop mismatch", 790, 779, v.sha(action_drop[1]), action_drop[0])
    for i, va, owner in [(6, 0x1eaa1c0, obj), (18, 0x1d9f610, obj), (3, 0x2943460, vote)]:
        f = child(obj, pair, i, owner)
        if not (len(f[1]) == t.fde[va]-va):
            raise AssertionError()
        if i == 18:
            if not (child(obj, selected[RESULT], 3)[0] == f[0]):
                raise AssertionError()
            if not (child(obj, child(obj, pair, 6), 23)[0] == f[0]):
                raise AssertionError()
        rels = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in f[2]]
        stats = v.compare(f[1], t.read(va, len(f[1])), rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        counts, errors, _ = v.state.operand_check(t, owner, f, va)
        if not (not errors):
            raise AssertionError(errors)
        print("child witness", hex(va), f[0], v.sha(f[1]), len(f[1]),
              stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"], counts)
        v.unwind(owner, f, t, frames[va])


def main(first, second, control):
    if not (__debug__ and len({Path(x).resolve() for x in (first, second, control)}) == 3):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, "pyelftools", v.elftools.__version__, "Python", sys.version.split()[0])
    print(v.subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        for sec, slot, kind, name in [(".rela.dyn", 0x64df508, 6, "memcpy"),
                                     (".rela.plt", 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2), 7, "_Unwind_Resume")]:
            r, = [r for r in elf.get_section_by_name(sec).iter_relocations() if r["r_offset"] == slot]
            if not (r["r_info_type"] == kind and r["r_addend"] == 0):
                raise AssertionError()
            if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name):
                raise AssertionError()
            print(hex(slot), name, kind)
    for unit in ("00", "11", "13"):
        p, q = v.unit(first, unit), v.unit(second, unit)
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("two equal objects", unit, v.sha(p.read_bytes()))
    obj, other = (v.state.Obj(v.unit(first, unit)) for unit in ("00", "13"))
    selected = {a: select(obj, n) for a, (n, _) in CASES.items()}
    witnesses(t, frames, obj, v.state.Obj(v.unit(first, "11")),
              v.state.Obj(v.unit(control, "00")), selected)
    records, bodies, bindings = [], b"", {}
    for a, fn in selected.items():
        name, code, fields, _, _ = fn
        n = len(code)
        if not (frames[a]["end"] == t.fde[a] == a+n):
            raise AssertionError()
        if not (t.sec[".text"][0] <= a < a+n <= t.sec[".text"][0]+t.sec[".text"][2]):
            raise AssertionError()
        print(hex(a), frames[a], name)
        for caller, site in CALLS[a]:
            if not (caller <= site <= frames[caller]["end"]-5):
                raise AssertionError()
            b = t.read(site, 5)
            if not (b[0] == 0xe8 and site+5+v.i32(b, 1) == a):
                raise AssertionError()
            print(hex(caller), hex(site), b.hex())
        cfi, lsda = v.unwind(obj, fn, t, frames[a])
        counts, errors, _ = v.state.operand_check(t, obj, fn, a)
        if not (not errors):
            raise AssertionError(errors)
        print(counts)
        target = t.read(a, n)
        rels, refs = [], []
        for (x, k, s, add), dest in zip(fields, EDGES[a], strict=True):
            label = s.name or obj.sections[s["st_shndx"]].name
            if not (bindings.setdefault(label, dest) == dest):
                raise AssertionError()
            if not (add == -4 and k in (2, 4, 9) and a+x+4+v.i32(target, x) == dest):
                raise AssertionError()
            resolved = dest
            if dest == 0x64df508:
                if not (k == 9 and label == "memcpy"):
                    raise AssertionError()
            elif k == 9:
                resolved = t.rel[dest]
                if not (resolved == v.GOT[dest] and resolved in frames):
                    raise AssertionError()
            elif dest == 0x63f0a50:
                if not (label == "_Unwind_Resume"):
                    raise AssertionError()
            elif dest not in frames:
                if not (k == 2):
                    raise AssertionError()
                data(t, obj, other, s, dest)
            if dest in selected:
                if not (label.removeprefix(".text.") == selected[dest][0]):
                    raise AssertionError()
            print(hex(x), k, add, hex(dest), hex(resolved), label)
            refs.append(dict(symbol=label, destination=dest, resolved=resolved))
            rels.append(dict(offset=x, width=4, kind=k, addend=add))
        spans = list(zip([0]+[x+4 for x, *_ in fields], [x for x, *_ in fields]+[n]))

        def matches(b):
            return (len(b) == n and all(b[l:r] == code[l:r] for l, r in spans)
                    and all(a+x+4+v.i32(b, x) == d for (x, *_), d in zip(fields, EDGES[a], strict=True)))

        if not (matches(target) and not matches(t.read(a+1, n))):
            raise AssertionError()
        if not (not matches(target[:-1]) and not matches(target+b"\0")):
            raise AssertionError()
        same_layout = [p for p in t.bylen[n] if all(t.read(p+l, r-l) == code[l:r] for l, r in spans)]
        # matches() is anchored to a. For other starts use their own PC.
        exact = [p for p in same_layout if all(p+x+4+v.i32(t.read(p+x, 4), 0) == d
                 for (x, *_), d in zip(fields, EDGES[a], strict=True))]
        if not (exact == [a]):
            raise AssertionError(exact)
        print("same layout", len(same_layout), "with all destinations", [hex(p) for p in exact])
        x = fields[0][0]
        wrong = bytearray(target)
        struct.pack_into("<i", wrong, x, 0x1d75560-a-x-4)
        if not (v.compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)):
            raise AssertionError()
        for i in range(8*n):
            bad = bytearray(target)
            bad[i//8] ^= 1 << (i%8)
            if not (not matches(bad)):
                raise AssertionError()
        stats = v.compare(code, target, rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        print("Rejected alternate edge, shift, length +/-1 and", 8*n, "bit flips", stats)
        records.append(dict(start=a, end=a+n, frame=frames[a], callers=CALLS[a], symbol=name,
                            source_offset=len(bodies), source_body_sha256=v.sha(code),
                            target_body_sha256=v.sha(target), relocations=rels, references=refs,
                            cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    info = json.dumps(dict(target_sha256=v.SHA, records=records), indent=2)+"\n"
    for name, b in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(*sys.argv[1:4])
