"""RE-010 #3920. Follow Hip3Schema cleanup in one rustc link."""
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SEED = runpy.run_path("research/work-items/RE-010-dex-hip3-seed/verify.py")
HIGH = SEED["HIGH"]
from tree import ELFFile, bp, digest, eh_frame_records, literal, read, require, unwind

ROOT = 0x4df44d0
SET_DROP = 0x5242510
GOT = {**SEED["GOT"], 0x64df830: (0x1680c10, "unwrap_failed")}


def compile_drop(dest, units):
    deps = dest/"release/deps"
    out = dest/f"schema-{units}"
    out.mkdir(exist_ok=True)
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
           f"-Ccodegen-units={units}", "-Cllvm-args=-threads=1", "-Csymbol-mangling-version=v0",
           "-Csave-temps", "--emit=link", "--out-dir", str(out), "-L", f"dependency={deps}"]
    for name in ("alt_state_decode", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        cmd.extend(["--extern", f"{name}={lib}"])
    subprocess.run(cmd+["--crate-name", "hip3_drop", str(HERE/"drop.rs")], check=True)
    defs = {}
    for path in out.glob("hip3_drop.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for y in functions(obj):
            if not y["st_size"]:
                continue
            require(y.name not in defs, "duplicate definition")
            defs[y.name] = obj, obj.get_section(y["st_shndx"]), y
    key, = [n for n in defs if "drop_in_place" in n and "10Hip3Schema" in n]
    return ELFFile(io.BytesIO((out/"hip3_drop").read_bytes())), defs, key


def functions(elf):
    return (s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int))


def relative(elf):
    return {o: a for o, k, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}


def resolve(buf, start, offset):
    return start+offset+4+struct.unpack_from("<i", buf, offset)[0]


def canonical(name):
    # Crate disambiguators depend on the build path; their length also moves the v0 back-references.
    name = re.sub(r"B[0-9a-zA-Z]*_", "B_", re.sub(r"Cs[0-9a-zA-Z]+_", "Cs_", name))
    return re.sub(r"\.llvm\.\d+", ".llvm", name)


def collect(dest):
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == HIGH["SHA"], "node #115")
    node = ELFFile(io.BytesIO(raw))
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    prior = json.loads((SEED["HERE"]/"records.json").read_text())
    refs = {hex(ROOT): prior["functions"][hex(ROOT)], **prior["trees"]["records"],
            **prior["constructor"]["records"]}
    print("node #115", digest(raw), "Hip3Schema drop", hex(ROOT))
    _, control, key = compile_drop(dest, 3)
    bad = control[key][1].data()
    require(len(bad) == 360 and frames[ROOT]["end"] == ROOT+351, "CGU control")
    print("3 units", len(bad), "vs 351", digest(bad))
    link, defs, name = compile_drop(dest, 4)
    syms = {s.name: s for s in functions(link)}
    rel, local = relative(node), relative(link)
    for elf in (node, link):
        stub, = [r["r_offset"] for r in elf.get_section_by_name(".rela.plt").iter_relocations()
                 if r["r_info_type"] == 7 and
                 elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
        if elf is node:
            node_slot = stub
    pending = [(ROOT, name)]
    visited, records, data = {}, {}, {}
    totals = [0]*4
    while pending:
        va, name = pending.pop()
        if va in visited:
            require(visited[va] == name, "inconsistent callee")
            continue
        visited[va] = name
        obj, sec, y = defs[name]
        b = sec.data()
        f = frames[va]
        src = syms[name]["st_value"]
        require(y["st_value"] == 0 and y["st_size"] == len(b) == f["end"]-va ==
                syms[name]["st_size"], ("extent", hex(va)))
        t, final = read(node, va, len(b), ".text"), read(link, src, len(b), ".text")
        ref = refs[hex(va)]
        require((digest(b), digest(t)) == (ref["source"], ref["target"]), "prior comparison")
        fields = list(HIGH["fields"](obj, sec))
        rows = [r for r, _ in fields]
        cmp = bp.compare(b, t, rows)
        require(cmp["relocation_qualified"] and bp.compare(b, final, rows)["relocation_qualified"], "body")
        require(not bp.compare(b, HIGH["flipped"](t, 0), rows)["relocation_qualified"], "opcode")
        sites = {int(i): v for i, v in ref["sites"].items()}
        edges = []
        for j, (r, item) in enumerate(fields):
            i, kind, sym = r["offset"], r["kind"], r["symbol"]
            require(not bp.compare(b, t, rows[:j]+rows[j+1:])["relocation_qualified"], "omission")
            require(r["addend"] == -4 and not r["symbol_offset"] and b[i:i+4] == bytes(4), "field")
            v, dst = resolve(t, va, i), resolve(final, src, i)
            require(v == sites.pop(i), "node placement")
            if v in GOT:
                expected, token = GOT[v]
                require(kind == 9 and token in sym and rel[v] == expected and
                        local[dst] == syms[sym]["st_value"], "GOT")
                label = token
            elif v == 0x63f0a50:
                require(kind == 4 and sym == "_Unwind_Resume", "resume")
                for elf, pc, slot in ((node, v, node_slot), (link, dst, stub)):
                    thunk = read(elf, pc, 6, ".plt")
                    require(thunk[:2] == b"\xff\x25" and resolve(thunk, pc, 2) == slot, "PLT")
                label = sym
            elif v in (0x64a36e8, 0x64a37a8):
                require(kind == 2, "Location")
                path, line, col, base = literal(obj, item, node, v, rel)
                require(read(link, dst, 24, ".data.rel.ro") == struct.pack("<QQII", 0, len(path), line, col)
                        and read(link, local[dst], len(path), ".rodata") == path.encode(), "linked Location")
                data[hex(v)] = [path, line, col, base]
                label = "Location"
            else:
                callee = sym.removeprefix(".text.")
                require(kind == 4 and dst == syms[callee]["st_value"], "link target")
                pending.append((v, callee))
                label = "body"
            altered = HIGH["flipped"](final, i)
            require(bp.compare(b, altered, rows)["relocation_qualified"] and
                    resolve(altered, src, i) != dst, "masked redirect")
            edges.append([i, kind, hex(v), label])
        require(not sites, "missing field")
        records[hex(va)] = dict(symbol=canonical(name), frame=f, source=digest(b), target=digest(t),
                               comparison=cmp, edges=edges, unwind=unwind(node, f, name, obj, sec))
        values = [cmp["raw_equal_bytes"], len(t), cmp["non_relocation_bytes"], len(rows)]
        totals = [a+b for a, b in zip(totals, values)]
        print(hex(va), "raw", values[0], "of", values[1], "fixed", values[2], "fields", len(rows))
    require(records.keys() == refs.keys() and len(visited) == len(set(visited.values())) == 9, "graph")
    same = []
    for sym, (obj, sec, _) in defs.items():
        if digest(sec.data()) == records[hex(SET_DROP)]["source"]:
            (r, _), = HIGH["fields"](obj, sec)
            require(r["offset"] == 119 and r["kind"] == 4, "alias reference")
            target = r["symbol"].removeprefix(".text.")
            dst, = [a for a, n in visited.items() if n == target]
            if sym in syms:
                start = syms[sym]["st_value"]
                require(dst == 0x51dc470 and resolve(read(link, start, 139, ".text"), start, 119)
                        == syms[target]["st_value"], "alias link")
            else:
                require(dst == 0x51db960, "discarded scalar copy")
            same.append([canonical(sym), hex(dst), sym == visited[SET_DROP]])
    require(len(same) == 3 and sorted(a[1:] for a in same) ==
            [["0x51db960", False], ["0x51dc470", False], ["0x51dc470", True]], "alias control")
    print("three unplaced 139-byte copies, two iterator destinations, one reached symbol")
    print("raw, total, fixed, fields", totals)
    return dict(target_sha256=digest(raw), functions=records, locations=data, aliases=sorted(same),
                totals=totals, negative_sha256=digest(bad))


if __name__ == "__main__":
    dest = Path(sys.argv[1]).resolve()
    if "--build" in sys.argv:
        HIGH["compile_probe"](dest)
    result = json.dumps(collect(dest), sort_keys=True, separators=(",", ":"))+"\n"
    if "--write" in sys.argv:
        (HERE/"records.json").write_text(result)
    else:
        require(result == (HERE/"records.json").read_text(), "report")
