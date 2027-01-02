"""Check the JSON map visitors, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-link-json-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Visitor type marker, caller FDE, call site and ordered destinations in the ELF.
PLAN = {
    0x2789770: ('DelayedAction', 0x2d89740, 0x2d89975, [
        0x1db9350, 0x269ee40, 0x1e3d700, 0x64e64f8, 0x1d75420, 0x2d9e630, 0x22f9b80,
        0x64df4a0, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x2774f80,
        0x64df4c0, 0x2777430, 0x64df4c0, 0x22f9b80, 0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0]),
    0x278b6a0: ('StakingLink', 0x2d5b830, 0x2d5ba79, [
        0x1db9350, 0x285f6c0, 0x25d9d70, 0x64e64e8, 0x1d75420, 0x64df4a0, 0x2da34b0,
        0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x64df4a0, 0x63f0a50]),
}
CASES = [0x278b6a0]
GOT = {**v.GOT, 0x64e64f8: 0x43bbc60, 0x64e64e8: 0x43bc7c0}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = {0x2789770: 923, 0x278b6a0: 805}[a], PLAN[a][0]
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


maps = importlib.util.spec_from_file_location("maps", ROOT / PACKET.parent / "RE-001-foundation-map-json/census.py")
m = importlib.util.module_from_spec(maps)
maps.loader.exec_module(m)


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
    objects = m.load(first, second)
    before = v.state.Obj(v.unit(control, "03"))
    from paths import trace
    trace(v, t, objects, frames)
    records, bodies, bindings = [], b"", {}
    for a in PLAN:
        obj = objects[3]
        marker, caller, site, edges = PLAN[a]

        def wanted(f):
            return ("visit_map" in f[0] and "4Rows" in f[0] and marker in f[0]
                    and "StrRead" in f[0])
        fn, = filter(wanted, obj.funcs)
        baseline, = filter(wanted, before.funcs)
        print("flat drop control", marker, len(baseline[1]), len(fn[1]))
        if not (len(baseline[1]) == (974 if a == 0x2789770 else 805)):
            raise AssertionError()
        name, code, fields, _, _ = fn
        n = len(code)
        if not (caller <= site <= frames[caller]["end"]-5):
            raise AssertionError()
        b = t.read(site, 5)
        if not (b[0] == 0xe8 and site+5+v.i32(b, 1) == a):
            raise AssertionError()
        print(hex(caller), hex(site), b.hex())
        if a not in CASES:
            print("unregistered candidate", hex(a), name, v.sha(code), n, t.fde[a]-a)
            if not (n == 850 and t.fde[a]-a == 923):
                raise AssertionError()
            if not ("4Drop4drop" in fields[6][2].name):
                raise AssertionError()
            if not (t.read(0x27899fd, 1) == b"\xe8"):
                raise AssertionError()
            for x, k, sym, add in fields:
                print(hex(x), k, add, sym.name or obj.sections[sym["st_shndx"]].name)
            continue
        if not (frames[a]["end"] == t.fde[a] == a+n):
            raise AssertionError()
        if not (t.sec[".text"][0] <= a < a+n <= t.sec[".text"][0]+t.sec[".text"][2]):
            raise AssertionError()
        print(hex(a), frames[a], name)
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
                m.data(t, obj, s, dest, objects[0])
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if dest in (0x1db9350, 0x285f6c0, 0x25d9d70, 0x64e64e8, 0x2e322d0):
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
    main(*sys.argv[1:4])
