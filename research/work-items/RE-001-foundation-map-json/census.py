"""Check the JSON map visitors, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-map-json-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Visitor type marker, caller FDE, call site and ordered destinations in the ELF.
DATES = {0x278b290: 468, 0x27bdc40: 532}
PLAN = {
    0x278b290: ('AddCrossScaledVlm', 0x2d8ddd0, 0x2d8e019, [0x1db9c90, 0x1dba150, 0x64e6530, 0x2dac950, 0x64df4a0, 0x5f7454, 0x2e322d0, 0x64df4a0, 0x63f0a50]),
    0x27bdc40: ('Aqav2DayHistory', 0x2d72950, 0x2d72b85, [0x1db9c90, 0x1dbe340, 0x64e6950, 0x2dab170, 0x64df4a0, 0x5f7454, 0x2e322d0, 0x64df4a0, 0x63f0a50]),
    0x27b1750: ('StarUserState', 0x2d74530, 0x2d74779, [0x1db9350, 0x285f6c0, 0x22aa770, 0x64e68d0, 0x1d75420, 0x64df4a0, 0x2dae280, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x64df4a0, 0x63f0a50]),
    0x278d3e0: ('PxEmaTracker', 0x2d94580, 0x2d947c9, [0x1db9350, 0x1dbe640, 0x1dbdc50, 0x64e6580, 0x64df4a0, 0x2da9710, 0x5f7454, 0x2e322d0, 0x64df4a0, 0x63f0a50]),
    0x27c5680: ('NoVoter', 0x2d5fd50, 0x2d5ff85, [0x1db9350, 0x2831760, 0x24d26f0, 0x5f7454, 0x2e322d0, 0x64df4a0, 0x63f0a50]),
    0x27c0710: ('UserUsd', 0x2d8cfa0, 0x2d8d1d5, [0x1db94c0, 0x1dba450, 0x64e68b8, 0x2dac5b0, 0x23038a0, 0x64df4a0, 0x5f7454, 0x2e322d0, 0x277a5c0, 0x64df4c0, 0x23038a0, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x277d030, 0x63f0a50, 0x64df4c0]),
    0x278bce0: ('Perp', 0x2d7a5b0, 0x2d7a7f9, [0x1db9350, 0x1dbe640, 0x1d77620, 0x64e6548, 0x1d75420, 0x64df4a0, 0x2da3b70, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x64df4a0, 0x63f0a50]),
    0x2788380: ('EthEventId', 0x2d5d3b0, 0x2d5d5f9, [0x1db9590, 0x1dbc050, 0x64e64d0, 0x2dad9d0, 0x64df4a0, 0x5f7454, 0x2e322d0, 0x64df4a0, 0x63f0a50]),
    0x2799d90: ('UniqueKeyState', 0x2d83530, 0x2d83765, [0x64df508, 0x1db9bd0, 0x1dbd1f0, 0x64e66f0, 0x2305ec0, 0x64df4a0, 0x2d9a9f0, 0x5f7454, 0x2e322d0, 0x277c620, 0x64df4c0, 0x2305ec0, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x277d9c0, 0x63f0a50, 0x64df4c0]),
}
# Already represented by 0x3749060, 0x3735bf0 and 0x3755170 respectively.
WITNESSES = {
    0x278d3e0: "e5bd468d6a8c5f29d09f6467119e5a6ba203018aa2031b9db252db153583972f",
    0x27c0710: "ebcb928081a329631f62e8f902f42874acc538b78c6582608aaeb49be6b55cc8",
    0x27c5680: "68896f87b32f27b7f223833a6d0d8a546f0733872bbb180c595460171270d892",
}
CASES = sorted(set(PLAN) - WITNESSES.keys())
GOT = {**v.GOT, 0x64e6530: 0x43bbf00, 0x64e6950: 0x43bbc60, 0x64e68d0: 0x43bc9f0, 0x64e6580: 0x43bbe90,
       0x64e68b8: 0x43bbdb0, 0x64e6548: 0x43bbbf0, 0x64e64d0: 0x43bc210,
       0x64e66f0: 0x43bbd40}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = {0x278b290: 462, 0x27bdc40: 511, 0x2788380: 698, 0x278bce0: 614, 0x2799d90: 621, 0x27b1750: 891}[a], PLAN[a][0]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map JSON Rows::visit_map, {label} layout representative ({a:#x})",
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, independent map visitor with layout stand-ins",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def child(t, objects, label, dest):
    results = []
    for i, obj in enumerate(objects):
        for fn in obj.funcs:
            if fn[0] != label.removeprefix(".text."):
                continue
            code = fn[1]
            n = t.fde[dest]-dest
            if len(code) != n:
                results.append((i, len(code), n, False))
                continue
            rels = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fn[2]]
            stats = v.compare(code, t.read(dest, n), rels)
            results.append((i, len(code), n, stats["relocation_qualified"]))
    return results


def data(t, obj, sym, dest, owner):
    if dest == 0x64229e8:
        src, = owner.st.get_symbol_by_name(sym.name)
        return v.check_data(t, owner, None, src, dest)
    if not (dest == 0x5f7454):
        raise AssertionError()
    j, off, _ = obj.referent(sym, 0)
    if not (obj.bytes(j)[off:] == t.read(dest, 13) == b"duplicate key"):
        raise AssertionError()


def load(first, second):
    objects = []
    for i in range(16):
        p, q = (v.unit(root, f"{i:02}") for root in (first, second))
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("equal objects", i, v.sha(p.read_bytes()))
        objects.append(v.state.Obj(p))
    return objects


def main(first, second, control, date_a, date_b):
    if not (__debug__ and len({Path(x).resolve() for x in (first, second, control, date_a, date_b)}) == 5):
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
    regular = load(first, second)
    dates = load(date_a, date_b)
    before = v.state.Obj(v.unit(control, "03"))
    records, bodies, bindings = [], b"", {}
    for a in CASES + list(WITNESSES):
        objects = dates if a in DATES else regular
        obj = objects[3]
        marker, caller, site, edges = PLAN[a]

        def wanted(f):
            return ("visit_map" in f[0] and "4Rows" in f[0] and marker in f[0]
                    and (marker != "NoVoter" or "4Time" in f[0]) and "Spot" not in f[0] and "StrRead" in f[0])
        fn, = [f for f in filter(wanted, obj.funcs) if len(f[1]) == t.fde[a]-a]
        if a in DATES:
            baseline, = filter(wanted, regular[3].funcs)
            if not (len(baseline[1]) == DATES[a]):
                raise AssertionError()
            print("default vs threshold 90", marker, len(baseline[1]), len(fn[1]))
        else:
            print("before noinline", marker, [len(f[1]) for f in filter(wanted, before.funcs)])
            if not (not any(map(wanted, before.funcs))):
                raise AssertionError()
        name, code, fields, _, _ = fn
        n = len(code)
        if not (frames[a]["end"] == t.fde[a] == a+n):
            raise AssertionError()
        if not (t.sec[".text"][0] <= a < a+n <= t.sec[".text"][0]+t.sec[".text"][2]):
            raise AssertionError()
        print(hex(a), frames[a], name)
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
        for (x, k, s, add), dest in zip(fields, edges, strict=True):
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
                if not (resolved == GOT[dest] and resolved in frames):
                    raise AssertionError()
            elif dest == 0x63f0a50:
                if not (label == "_Unwind_Resume"):
                    raise AssertionError()
            elif dest not in frames:
                if not (k == 2):
                    raise AssertionError()
                data(t, obj, s, dest, objects[0])
            helpers = child(t, objects, label, resolved) if resolved in frames else []
            if dest in (0x1db9c90, 0x1dba150, 0x1dbe340, 0x64e6530, 0x64e6950,
                        0x1db9bd0, 0x1dbd1f0, 0x2305ec0, 0x277c620, 0x277d9c0,
                        0x1db9590, 0x1dbc050, 0x1dbdc50, 0x2831760, 0x24d26f0, 0x2e322d0):
                if not (any(row[-1] for row in helpers)):
                    raise AssertionError((hex(dest), helpers))
            print("child unit, source size, target size, qualified", helpers)
            print(hex(x), k, add, hex(dest), hex(resolved), label)
            refs.append(dict(symbol=label, destination=dest, resolved=resolved, helpers=helpers))
            rels.append(dict(offset=x, width=4, kind=k, addend=add))
        spans = list(zip([0]+[x+4 for x, *_ in fields], [x for x, *_ in fields]+[n]))

        def matches(b):
            return (len(b) == n and all(b[l:r] == code[l:r] for l, r in spans)
                    and all(a+x+4+v.i32(b, x) == d for (x, *_), d in zip(fields, edges, strict=True)))

        if not (matches(target) and not matches(t.read(a+1, n))):
            raise AssertionError()
        if not (not matches(target[:-1]) and not matches(target+b"\0")):
            raise AssertionError()
        same_layout = [p for p in t.bylen[n] if all(t.read(p+l, r-l) == code[l:r] for l, r in spans)]
        # matches() is anchored to a. For other starts use their own PC.
        exact = [p for p in same_layout if all(p+x+4+v.i32(t.read(p+x, 4), 0) == d
                 for (x, *_), d in zip(fields, edges, strict=True))]
        if not (exact == [a]):
            raise AssertionError(exact)
        print("same layout", [hex(p) for p in same_layout], "with all destinations", [hex(p) for p in exact])
        if a == 0x278b290:
            if not (0x27b5930 in same_layout):
                raise AssertionError()
            off = fields[1][0]
            if not (0x27b5930+off+4+v.i32(t.read(0x27b5930+off, 4), 0) == 0x1dbd750):
                raise AssertionError()
            for reader, expected in [(0x1dba150, 0x1f89700), (0x1dbd750, 0x1eecc90),
                                     (0x1dbe340, 0x1f018a0), (0x1dbd1f0, 0x1f38bd0)]:
                code_in = t.read(reader, t.fde[reader]-reader)
                call, = [i for i in range(len(code_in)-4) if code_in[i] == 0xe8
                         and reader+i+5+v.i32(code_in, i+1) == expected]
                print("nested reader", hex(reader+call), hex(expected))
        if a == 0x278bce0:
            # The Spot specialization also fits the body. Neither the ring
            # growth code nor the common error call distinguishes its type.
            spot, = [f for f in obj.funcs if "4Spot" in f[0] and "4Perp" in f[0]
                     and "visit_map" in f[0] and f[1] == code]
            if not (spot[0] != name and 0x278f8f0 in same_layout):
                raise AssertionError()
            if not (t.rel[0x64e65d0] == t.rel[0x64e6548]):
                raise AssertionError()
            print("alternative layout", spot[0])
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
        if a not in CASES:
            if not (v.sha(code) == WITNESSES[a]):
                raise AssertionError()
            print("witness only", hex(a))
            continue
        records.append(dict(start=a, end=a+n, frame=frames[a], callers=[[caller, site]], symbol=name,
                            source_offset=len(bodies), source_body_sha256=v.sha(code),
                            target_body_sha256=v.sha(target), relocations=rels, references=refs,
                            cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    if not (len({r["source_body_sha256"] for r in records}) == len(CASES)):
        raise AssertionError()
    info = json.dumps(dict(target_sha256=v.SHA, records=records), indent=2)+"\n"
    for name, b in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(*sys.argv[1:6])
