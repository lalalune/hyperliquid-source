"""Check the UniqueKeyState JSON reader, owned state drop and Result drop."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-key-json-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
READER, DROP, RESULT = 0x1f38bd0, 0x1da58e0, 0x1da9030
CASES = {READER: (3675, "serde_json StrRead deserialize_struct"),
         DROP: (276, "core::ptr::drop_in_place"),
         RESULT: (86, "core::ptr::drop_in_place of serde_json Result")}
CALLS = {READER: [(0x1dbd1f0, 0x1dbd281), (0x1dc94b0, 0x1dc965f)],
         DROP: [(READER, 0x1f39414), (RESULT, 0x1da9066)],
         RESULT: [(READER, x) for x in (0x1f39921, 0x1f39936, 0x1f39992, 0x1f399a7)]}
# VA observations in ascending relocation-offset order, including GOT slots.
EDGES = {
    READER: [
        0x1d75420, 0x5d1850, 0x64df508, 0x1d6d100, 0x1d75560, 0x289be20, 0x64df508, 0x1db1b80,
        0x2d97000, 0x1dbe700, 0x289be20, 0x64df508, 0x1d77cf0, 0x64df508, 0x1daeb80, 0x1d75420,
        0x1d75420, 0x64df508, 0x1dbe700, 0x247fd40, 0x2d97000, 0x64df508, 0x5d5317, 0x24a7c50,
        0x4325c4, 0x2e31fb0, 0x24fd190, 0x64df4a0, 0x1db1b80, 0x64df508, 0x1d77b70, 0x64df508,
        0x1daeb80, 0x64df4a0, 0x1da58e0, 0x64df508, 0x64df508, 0x6422948, 0x6420058, 0x2cf1300,
        0x1db1b80, 0x64df508, 0x5d531a, 0x24a7c50, 0x4325c4, 0x2e31fb0, 0x6422948, 0x6420058,
        0x2cf1300, 0x64df508, 0x1d75420, 0x1db1b80, 0x5d5317, 0x24a7c50, 0x43351a, 0x2e31fb0,
        0x1d75420, 0x1d75420, 0x64262f0, 0x1d76fd0, 0x2cf8390, 0x5d531a, 0x24a7c50, 0x43351a,
        0x2e31fb0, 0x1d75420, 0x64229e8, 0x64df520, 0x64229e8, 0x64df520, 0x6424458, 0x64df848,
        0x6424440, 0x64df848, 0x6424440, 0x64df520, 0x6424458, 0x64df520, 0x1db1b80, 0x64df4a0,
        0x63f0a50, 0x64df4a0, 0x1db1b80, 0x64df4c0, 0x1da9030, 0x1da9030, 0x64df508, 0x1da9030,
        0x1da9030, 0x64df4c0, 0x1da77e0, 0x1db1b80, 0x63f0a50, 0x64df4c0,
    ],
    DROP: [
        0x1db1b80, 0x24fd190, 0x64df4a0, 0x247fd40, 0x64df4a0, 0x63f0a50, 0x1da77e0, 0x63f0a50,
        0x64df4c0,
    ],
    RESULT: [
        0x1daeb80, 0x64df4a0, 0x1da58e0, 0x64df4a0, 0x63f0a50,
    ],
}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = CASES[a]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"{label}, UniqueKeyState with VoteGlobalAction layout ({a:#x})",
            component="foundation", target="node115",
            dependency="vendored-crates" if a == READER else "rust-core",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, state JSON harness with stand-in vote ordering",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def data(t, obj, other, sym, va, fn):
    if va not in (0x5d5317, 0x5d531a, 0x6422948, 0x64262f0, 0x5d1850):
        return v.check_data(t, obj, other, sym, va)
    j, off, _ = obj.referent(sym, 0)
    if not (off == 0):
        raise AssertionError()
    b = obj.bytes(j)
    if va in (0x5d5317, 0x5d531a):
        if not (b == t.read(va, 3) == (b"qst" if va == 0x5d5317 else b"vts")):
            raise AssertionError()
    elif va == 0x5d1850:
        arms = []
        for x, (kind, label, add) in sorted(obj.relocs[j].items()):
            if not (x == len(arms)*4 and kind == 2 and label["st_shndx"] == fn[3]):
                raise AssertionError()
            dest = READER + label["st_value"] + add - x
            if not (READER <= dest < t.fde[READER] and dest == va + v.i32(t.read(va+x, 4), 0)):
                raise AssertionError()
            arms.append(hex(dest))
        if not (len(arms) == 4):
            raise AssertionError()
        print("dispatch arms", arms)
    else:
        (at, (kind, ref, add)), = obj.relocs[j].items()
        if not ((kind, add) == (1, 0) and t.read(va, len(b)) == b):
            raise AssertionError()
        if va == 0x6422948:
            if not (at == 0 and b == struct.pack("<QQ", 0, 37)):
                raise AssertionError()
            if not (obj.bytes(ref["st_shndx"]) == t.read(t.rel[va], 37) == b"struct UniqueKeyState with 2 elements"):
                raise AssertionError()
        else:
            if not (len(b) == 32 and at == 24 and "8Expected3fmt" in ref.name):
                raise AssertionError()
            if not ("14UniqueKeyState" in ref.name and t.rel[va+24] == 0x292c770):
                raise AssertionError()
            if not (0x292c770 in t.fde):
                raise AssertionError()
            print("visitor vtable", b.hex(), ref.name, hex(t.rel[va+24]))


def select(obj, n):
    f, = [f for f in obj.funcs if len(f[1]) == n and "VoteGlobalAction" in f[0]
          and "14UniqueKeyState" in f[0] and "7Address" in f[0]]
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
    for unit in ("00", "13"):
        p, q = v.unit(first, unit), v.unit(second, unit)
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("two equal objects", unit, v.sha(p.read_bytes()))
    obj, other = (v.state.Obj(v.unit(first, unit)) for unit in ("00", "13"))
    neg = select(v.state.Obj(v.unit(control, "00")), 3633)
    if not (any("8BTreeMap" in s.name and "4Drop4drop" in s.name for _, _, s, _ in neg[2])):
        raise AssertionError()
    print("without iterator exposure", len(neg[1]), v.sha(neg[1]), neg[0])
    selected = {a: select(obj, n) for a, (n, _) in CASES.items()}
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
            if not (b[0] == (0xe9 if caller == RESULT else 0xe8) and site+5+v.i32(b, 1) == a):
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
                data(t, obj, other, s, dest, fn)
            if dest in selected:
                if not (label.removeprefix(".text.") == selected[dest][0]):
                    raise AssertionError()
            if dest == 0x247fd40:
                if not ("8IntoIter" in label and "4Drop4drop" in label):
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
        if not (len(same_layout) == {READER: 1, DROP: 18, RESULT: 2}[a]):
            raise AssertionError()
        # matches() is anchored to a. For other starts use their own PC.
        exact = [p for p in same_layout if all(p+x+4+v.i32(t.read(p+x, 4), 0) == d
                 for (x, *_), d in zip(fields, EDGES[a], strict=True))]
        if not (exact == ([a, 0x1daa3e0] if a == RESULT else [a])):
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
