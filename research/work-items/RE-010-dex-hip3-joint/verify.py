"""RE-010 #3920. Check the seed and cleanup in one ThinLTO image."""
from collections import defaultdict
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
LINK = runpy.run_path(str(ITEMS/"RE-010-dex-hip3-linked/verify.py"))
DROP = runpy.run_path(str(ITEMS/"RE-010-dex-hip3-cleanup/verify.py"))
from tree import ELFFile, bp, digest, eh_frame_records, literal, read, relas, require, unwind

BOX, HIGH = LINK["BOX"], LINK["HIGH"]
functions, relative, resolve = DROP["functions"], DROP["relative"], DROP["resolve"]
ROOT, CLEAN = LINK["SEED"], DROP["ROOT"]
METHOD = 0x5616770


def compile_probe(dest, units):
    require((dest/"serde_core/src/de/value.rs").read_text(encoding="utf-8") == BOX["variant"](), "serde variant")
    deps = dest/"release/deps"
    out = dest/f"joint-{units}"
    out.mkdir(exist_ok=True)
    src = HERE/"seed.rs"
    if units == 4:
        control = "".join(line for line in src.read_text(encoding="utf-8").splitlines(True)
                          if "Set::append" not in line and ">::push_back" not in line)
        src = out/"control.rs"
        src.write_text(control, encoding="utf-8")
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "hip3_drop", "-Copt-level=3",
           "-Coverflow-checks=yes", f"-Ccodegen-units={units}", "-Cllvm-args=-threads=1",
           "-Csymbol-mangling-version=v0", "-Csave-temps", "-Clto=thin",
           "-Cllvm-args=-import-instr-limit=70", "-Clink-arg=-Wl,-Map="+str(out/"link.map"), "--emit=link", "--out-dir", str(out),
           "-L", f"dependency={deps}"]
    for name in ("alt_state_decode", "tikv_jemallocator", "serde", "rmp_serde"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        cmd.extend(["--extern", f"{name}={lib}"])
    subprocess.run(cmd+[str(src)], check=True)
    link = ELFFile(io.BytesIO((out/"hip3_drop").read_bytes()))
    seed, = [s for s in functions(link) if all(x in s.name for x in
             ("next_element_seed", "Copied", "10Hip3Schema", "3Box"))]
    return out, link, seed


def objects(out):
    result = defaultdict(list)
    placements = {}
    for row in (out/"link.map").read_text(encoding="utf-8").splitlines():
        if ".rcgu.o:(.text." in row:
            pc, _, size, _, spec = row.split(None, 4)
            path, sec = spec[:-1].split(":(")
            placements[Path(path).name, sec] = int(pc, 16), int(size, 16)
    for path in sorted(out.glob("hip3_drop.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        obj.placements = {sec: v for (file, sec), v in placements.items() if file == path.name}
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name and isinstance(sym["st_shndx"], int):
                result[sym.name].append((obj, obj.get_section(sym["st_shndx"]), sym))
    return result


def imports(elf):
    return {(r["r_offset"], r["r_info_type"]):
            elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
            for sec in (".rela.dyn", ".rela.plt")
            for r in elf.get_section_by_name(sec).iter_relocations() if r["r_info_type"] in (6, 7)}


def negative(dest, ref):
    out, link, seed = compile_probe(dest, 4)
    start = seed["st_value"]
    data = read(link, start, seed["st_size"], ".text")
    reached = resolve(data, start, 302)
    drops = {s["st_value"]: s for s in functions(link)
             if "13drop_in_placeNtNt" in s.name and "10Hip3Schema" in s.name}
    require(len(data) == 320 and len(drops) == 2 and drops[reached]["st_size"] == 359, "control edge")
    other, = set(drops)-{reached}
    require(drops[other].name == drops[reached].name and drops[other]["st_size"] == 351, "twin")
    defs = objects(out)
    for va, name, pc in [(ROOT, seed.name, start), (CLEAN, drops[other].name, other)]:
        (obj, sec, y), = [x for x in defs[name] if x[2]["st_size"] == ref[va]["frame"]["end"]-va]
        require(obj.placements[sec.name] == (pc, y["st_size"]), "control map")
        fields = [r for r, _ in HIGH["fields"](obj, sec)]
        require(digest(sec.data()) == ref[va]["source"] and bp.compare(
            sec.data(), read(link, pc, y["st_size"], ".text"), fields)["relocation_qualified"], "decoy")
    print("control: 320-byte seed reaches 359-byte copy, misses qualifying 351-byte namesake")


def collect(dest):
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == HIGH["SHA"], "target")
    print("node #115", digest(raw))
    node = ELFFile(io.BytesIO(raw))
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    ref = {int(k, 16): r for k, r in json.loads((DROP["HERE"]/"records.json").read_text(encoding="utf-8"))["functions"].items()}
    earlier = json.loads((LINK["HERE"]/"records.json").read_text(encoding="utf-8"))["functions"]
    for va in (ROOT, LINK["U8"], LINK["ERROR"], METHOD, 0x57a6f70):
        ref[va] = earlier[hex(va)]
    negative(dest, ref)
    out, link, seed = compile_probe(dest, 5)
    defs = objects(out)
    syms = list(functions(link))
    rel, local = relative(node), relative(link)
    external = [(e, imports(e)) for e in (node, link)]
    pending = [(ROOT, seed["st_value"], seed.name, None)]
    seen, records, constants = {}, {}, {}
    totals = [0]*4
    while pending:
        va, start, name, owner = pending.pop()
        if va in seen:
            require(seen[va] == (start, name), "inconsistent destination")
            continue
        seen[va] = start, name
        linked, = [s for s in syms if s.name == name and s["st_value"] == start]
        choices = defs[name]
        (obj, sec, sym), = choices if len(choices) == 1 else [x for x in choices if x[0] is owner]
        f = frames[va]
        n = f["end"]-va
        b = sec.data()
        require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
                linked["st_size"] == sym["st_size"] == len(b) == n, ("extent", hex(va)))
        require(obj.placements[sec.name] == (start, n), ("link map", hex(va)))
        t, final = read(node, va, n, ".text"), read(link, start, n, ".text")
        prior = ref[va]
        require(f == prior["frame"] and (digest(b), digest(t)) == (prior["source"], prior["target"]),
                ("prior", hex(va)))
        fields = list(HIGH["fields"](obj, sec))
        rows = [r for r, _ in fields]
        cmp = bp.compare(b, t, rows)
        require(cmp["relocation_qualified"] and bp.compare(b, final, rows)["relocation_qualified"], "text")
        require(not bp.compare(b, HIGH["flipped"](t, 0), rows)["relocation_qualified"], "entry")
        if va == ROOT:
            dst = resolve(final, start, 302)
            drop_name, = [s.name for s in syms if s["st_value"] == dst]
            twin, = [s for s in syms if s.name == drop_name and s["st_value"] != dst]
            altered = bytearray(final)
            struct.pack_into("<i", altered, 302, twin["st_value"]-start-306)
            expected = obj.placements[".text."+drop_name]
            require(expected == (dst, 351) and twin["st_size"] == 351 and
                    bp.compare(b, bytes(altered), rows)["relocation_qualified"] and
                    resolve(altered, start, 302) != expected[0], "same-size redirect")
            print("two 351-byte copies: redirect passes masking, fails local object placement")
        sites = ({i: int(a, 16) for i, _, a, _ in prior["edges"]} if "edges" in prior else
                 {int(i): a for i, a in prior.get("sites", {}).items()})
        edges = []
        for j, (r, item) in enumerate(fields):
            i, k, label = r["offset"], r["kind"], r["symbol"]
            require(not bp.compare(b, t, rows[:j]+rows[j+1:])["relocation_qualified"], "omission")
            require(r["addend"] == -4 and not r["symbol_offset"] and b[i:i+4] == bytes(4), "RELA")
            a, dst = resolve(t, va, i), resolve(final, start, i)
            require(sites.pop(i) == a, "node field")
            flipped = HIGH["flipped"](final, i)
            require(bp.compare(b, flipped, rows)["relocation_qualified"] and
                    resolve(flipped, start, i) != dst, "masked redirect")
            if a in ref:
                require(k == (2 if a == 0x57a6f70 else 4), "body")
                pending.append((a, dst, label.removeprefix(".text."), obj))
                role = "body"
            elif a in DROP["GOT"]:
                expected, role = DROP["GOT"][a]
                require(k == 9 and role in label and rel[a] == expected and
                        any(s.name == label and s["st_value"] == local[dst] for s in syms), "GOT")
            elif a in (0x64df508, 0x63f0a50):
                role = label
                for (elf, imp), pc in zip(external, (a, dst)):
                    if a == 0x64df508:
                        require(k == 9 and imp[pc, 6] == label == "memcpy", "import")
                    else:
                        thunk = read(elf, pc, 6, ".plt")
                        require(k == 4 and thunk[:2] == b"\xff\x25" and
                                imp[resolve(thunk, pc, 2), 7] == label == "_Unwind_Resume", "PLT")
            else:
                require(k == 2, "constant")
                if item is None:
                    (u, g, y), = defs[label]
                    off = y["st_value"]
                else:
                    u, g, off = obj, item, 0
                if a == 0x64a8db8:
                    role = "Expected"
                    entry = struct.pack("<4Q", 0, 0, 1, 0)
                    require(g.data() == read(node, a, 32, ".data.rel.ro") ==
                            read(link, dst, 32, ".data.rel.ro") == entry, role)
                    (pos, kind, add, method, _), = relas(u, g)
                    require((pos, kind, add, rel[a+24]) == (24, 1, 0, METHOD), "method")
                    pending.append((METHOD, local[dst+24], method.removeprefix(".text."), u))
                    constants[hex(a)] = [0, 0, 1, hex(METHOD)]
                elif a in (0x44f07a, 0x7d06df):
                    role = "literal"
                    size = 30 if a == 0x44f07a else 17
                    value = g.data()[off:off+size]
                    require(value == read(node, a, size, ".rodata") == read(link, dst, size, ".rodata"), role)
                    constants[hex(a)] = value.hex()
                else:
                    role = "Location"
                    path, line, col, base = literal(u, g, node, a, rel)
                    require(read(link, dst, 24, ".data.rel.ro") == struct.pack("<QQII", 0, len(path), line, col)
                            and read(link, local[dst], len(path), ".rodata") == path.encode(), role)
                    constants[hex(a)] = [path, line, col, base]
            edges.append([i, k, hex(a), role])
        require(not sites, "missing field")
        records[hex(va)] = dict(symbol=DROP["canonical"](name), frame=f, source=digest(b), target=digest(t),
                               comparison=cmp, edges=edges, unwind=unwind(node, f, name, obj, sec))
        values = [cmp["raw_equal_bytes"], n, cmp["non_relocation_bytes"], len(rows)]
        totals = [a+b for a, b in zip(totals, values)]
        print(hex(va), "raw", values[0], "of", n, "fixed", values[2], "fields", len(rows))
    require(len(set(pc for pc, _ in seen.values())) == len(seen) == 14 and seen.keys() == ref.keys(), "graph")
    print("raw, total, fixed, fields", totals)
    return dict(target_sha256=digest(raw), functions=records, constants=constants, totals=totals)


if __name__ == "__main__":
    dest = Path(sys.argv[1]).resolve()
    if "--build" in sys.argv:
        BOX["build"](dest)
    result = json.dumps(collect(dest), sort_keys=True, separators=(",", ":"))+"\n"
    if "--write" in sys.argv:
        (HERE/"records.json").write_text(result, encoding="utf-8")
    else:
        require(result == (HERE/"records.json").read_text(encoding="utf-8"), "report")
