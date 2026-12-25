"""RE-010 #3920. Follow both direct edges in one ThinLTO link."""
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
BOX = runpy.run_path("research/work-items/RE-010-dex-hip3-boxed/census.py")
OLD = BOX["OLD"]
HIGH, SITES, GOT = OLD["HIGH"], OLD["SITES"], OLD["GOT"]
SEED, U8, ERROR = OLD["SEED"], OLD["U8"], OLD["ERROR"]
from tree import ELFFile, bp, digest, eh_frame_records, literal, read, relas, require, unwind


def compile_seed(dest):
    require((dest/"serde_core/src/de/value.rs").read_text() == BOX["variant"](), "source branch")
    deps = dest/"release/deps"
    out = dest/"linked-objects"
    out.mkdir(exist_ok=True)
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Csave-temps",
           "-Ccodegen-units=5", "-Cllvm-args=-threads=1", "-Clto=thin", "-Csymbol-mangling-version=v0",
           "--emit=link", "--out-dir", str(out), "-Cllvm-args=-import-instr-limit=70", "-L", f"dependency={deps}"]
    for name in ("serde", "rmp_serde", "alt_state_decode", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        cmd.extend(["--extern", f"{name}={lib}"])
    subprocess.run(cmd+["--crate-name", "seed", str(HERE/"seed.rs")], check=True)
    defs = {}
    for path in sorted(out.glob("seed.*.rcgu.o")):
        o = ELFFile(io.BytesIO(path.read_bytes()))
        for y in o.get_section_by_name(".symtab").iter_symbols():
            if y.name and isinstance(y["st_shndx"], int):
                defs[y.name] = o, o.get_section(y["st_shndx"]), y
    return defs


def collect(dest):
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == HIGH["SHA"], "node #115")
    elf = ELFFile(io.BytesIO(raw))
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    dyn = elf.get_section_by_name(".rela.dyn")
    relative = {o: a for o, k, a in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    memcpy, = [r for r in dyn.iter_relocations() if r["r_offset"] == 0x64df508]
    require(memcpy["r_info_type"] == 6 and
            elf.get_section_by_name(".dynsym").get_symbol(memcpy["r_info_sym"]).name == "memcpy", "import")
    defs = compile_seed(dest)
    linked = ELFFile(io.BytesIO((dest/"linked-objects/seed").read_bytes()))
    syms = {y.name: y for y in linked.get_section_by_name(".symtab").iter_symbols()
            if y.name and y["st_info"]["type"] == "STT_FUNC" and isinstance(y["st_shndx"], int)}
    joined, edges, expected = {}, [], {}
    earlier = json.loads((OLD["HERE"]/"records.json").read_text())["functions"]
    gaps = {0x4dfe280: 109, 0x5859b30: 278, 0x524cbb0: 206, 0x51db960: 938}
    key, = [n for n in defs if all(t in n for t in ("next_element_seed", "3Box", "Hip3Schema", "Copied"))]
    pending = {SEED: key}
    records, data, objects = {}, {}, {}
    print("node #115", digest(raw), "linked", hex(SEED))
    while pending:
        a, key = pending.popitem()
        o, s, y = defs[key]
        b, t = s.data(), read(elf, a, frames[a]["end"]-a, ".text")
        fields = list(HIGH["fields"](o, s))
        rows = [r for r, _ in fields]
        rec = dict(symbol=key, frame=frames[a], source=digest(b), target=digest(t), relocations=rows)
        records[hex(a)] = rec
        objects[a] = b
        require(y["st_info"]["type"] == "STT_FUNC" and y["st_value"] == 0
                and y["st_size"] == len(b), "symbol extent")
        rec["length"] = len(b)
        if a in (SEED, U8, ERROR, 0x4df44d0, 0x57a6f70, 0x5616770, *gaps):
            sym = syms[key]
            require(sym["st_size"] == len(b), "linked extent")
            start = sym["st_value"]
            linked_bytes = read(linked, start, len(b), ".text")
            require(bp.compare(linked_bytes, b, rows)["relocation_qualified"], "link bytes")
            joined[a] = start, linked_bytes
            expected[a] = key
        if a == SEED:
            require(b == (BOX["HERE"]/"bodies.bin").read_bytes(), "registered source")
        else:
            require(rec["source"] == earlier[hex(a)]["source"], ("previous object", hex(a)))
        if len(b) != len(t):
            require(gaps[a] == len(b), "unexpected gap")
            print(hex(a), "extent mismatch", len(b), len(t))
            continue
        cmp = rec["comparison"] = bp.compare(b, t, rows)
        print(hex(a), len(t), "raw", cmp["raw_equal_bytes"], "fixed", cmp["equal_non_relocation_bytes"],
              "/", cmp["non_relocation_bytes"])
        require(cmp["relocation_qualified"] == (a not in gaps), "qualification")
        if not cmp["relocation_qualified"]:
            require(a == 0x51db960 and cmp["equal_non_relocation_bytes"] == 140, "iterator")
            continue
        require(not bp.compare(b, HIGH["flipped"](t, 0), rows)["relocation_qualified"], "entry control")
        for j in range(len(rows)):
            require(not bp.compare(b, t, rows[:j]+rows[j+1:])["relocation_qualified"], "omitted field")
        rec["unwind"] = unwind(elf, frames[a], key, o, s)
        if a not in SITES:
            continue
        sites = SITES[a].copy()
        placed = bytearray(b)
        for r, item in fields:
            i, k, name = r["offset"], r["kind"], r["symbol"]
            base = sites.pop(i)
            require(r["addend"] == -4 and not r["symbol_offset"] and b[i:i+4] == bytes(4), "field")
            struct.pack_into("<i", placed, i, base-a-i-4)
            if base in GOT:
                d, token = GOT[base]
                require(k == 9 and relative[base] == d and token in name, "GOT")
                if name in defs and d not in objects:
                    pending[d] = name
            elif base in (0x64df508, 0x63f0a50):
                require((base, k, name) in ((0x64df508, 9, "memcpy"), (0x63f0a50, 4, "_Unwind_Resume")), "import")
            elif base in (0x649cef8, 0x64a8db8, 0x44f07a, 0x7d06df):
                require(k == 2, "data")
                if item is None:
                    u, g, symbol = defs[name]
                    delta = symbol["st_value"]
                else:
                    u, g, delta = o, item, 0
                if base == 0x649cef8:
                    data[hex(base)] = literal(u, g, elf, base, relative)
                elif base == 0x64a8db8:
                    require(g.data() == read(elf, base, 32, ".data.rel.ro") == struct.pack("<4Q", 0, 0, 1, 0), "vtable")
                    (offset, kind, add, method, _), = relas(u, g)
                    require((offset, kind, add, relative[base+24]) == (24, 1, 0, 0x5616770)
                            and "Hip3Schema" in method, "method")
                    pending[0x5616770] = method.removeprefix(".text.")
                    data[hex(base)] = [0, 0, 1, hex(relative[base+24])]
                else:
                    size = 30 if base == 0x44f07a else 17
                    payload = g.data()[delta:delta+size]
                    require(read(elf, base, size, ".rodata") == payload and
                            (b"invalid type" in payload if size == 30 else payload == b"struct Hip3Schema"), "text")
                    data[hex(base)] = payload.hex()
            else:
                require(k == (2 if base == 0x57a6f70 else 4), "function")
                pending[base] = name.removeprefix(".text.")
        require(not sites, "missing field")
        require(placed == t, "placement")
        rec["sites"] = SITES[a]
    require(records.keys() == earlier.keys() and len(records) == 16, "traversal")
    require(len(data) == 4 and data == json.loads((OLD["HERE"]/"records.json").read_text())["data"], "data")
    # Resolve the final link independently. The harness and node have different layouts.
    dynsym = linked.get_section_by_name(".dynsym")
    rel = {o: v for o, k, v in struct.iter_unpack("<QQq", linked.get_section_by_name(".rela.dyn").data())
           if k == 8}
    imports = {(r["r_offset"], r["r_info_type"]): dynsym.get_symbol(r["r_info_sym"]).name
               for section in (".rela.dyn", ".rela.plt")
               for r in linked.get_section_by_name(section).iter_relocations() if r["r_info_type"] in (6, 7)}
    linked_data = []
    for a in (SEED, U8, 0x4df44d0, ERROR, 0x5616770):
        start, buf = joined[a]
        for i, target in SITES[a].items():
            field, = [r for r in records[hex(a)]["relocations"] if r["offset"] == i]
            dst = start+i+4+struct.unpack_from("<i", buf, i)[0]
            if target not in joined:
                if target in GOT:
                    require(rel[dst] == syms[field["symbol"]]["st_value"], "linked GOT")
                elif target == 0x64df508:
                    require(imports[dst, 6] == "memcpy", "linked import")
                elif target == 0x63f0a50:
                    jump = read(linked, dst, 6, ".plt")
                    slot = dst+6+struct.unpack_from("<i", jump, 2)[0]
                    require(jump[:2] == b"\xff\x25" and imports[slot, 7] == "_Unwind_Resume", "linked PLT")
                elif target == 0x64a8db8:
                    require(read(linked, dst, 32, ".data.rel.ro") == struct.pack("<4Q", 0, 0, 1, 0)
                            and rel[dst+24] == joined[0x5616770][0], "linked Expected")
                elif target == 0x649cef8:
                    path, line, column, _ = data[hex(target)]
                    require(read(linked, dst, 24, ".data.rel.ro") == struct.pack("<QQII", 0, len(path), line, column)
                            and read(linked, rel[dst], len(path), ".rodata") == path.encode(), "linked Location")
                else:
                    text = bytes.fromhex(data[hex(target)])
                    require(read(linked, dst, len(text), ".rodata") == text, "linked literal")
                linked_data.append([a, i, target])
                continue
            require(field["symbol"].removeprefix(".text.") == expected[target], "edge symbol")
            require(dst == joined[target][0], "linked edge")
            bad = HIGH["flipped"](buf, i)
            require(bp.compare(bad, objects[a], records[hex(a)]["relocations"])["relocation_qualified"]
                    and start+i+4+struct.unpack_from("<i", bad, i)[0] != dst, "redirect control")
            edges.append([a, i, target])
            print("linked", hex(a), "+", i, "->", hex(target))
    require(len(edges) == 8 and len(linked_data) == 24, "edge count")
    print("linked references: 8 functions, 14 GOT, 6 imports, 4 data")
    writes = OLD["paths"](objects[SEED], objects[U8], objects[ERROR])
    require(writes == [[4, 4], [1, 4], [16, 16], [0, 1], [8, 8]], "stores")
    for rec in records.values():
        rec["symbol"] = re.sub(r"\.llvm\.\d+", ".llvm", BOX["canonical"](rec["symbol"]))
        for field in rec["relocations"]:
            field["symbol"] = re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", BOX["canonical"](field["symbol"]))
            field["symbol"] = re.sub(r"\.llvm\.\d+", ".llvm", field["symbol"])
    good = [r for r in records.values() if "unwind" in r]
    total = sum(r["length"] for r in good)
    raw_count = sum(r["comparison"]["raw_equal_bytes"] for r in good)
    fixed = sum(r["comparison"]["non_relocation_bytes"] for r in good)
    require((len(good), total, raw_count, fixed) == (12, 2195, 1902, 1883), "totals")
    print("12 qualified, 4 gaps, raw", raw_count, "of", total, "fixed", fixed, "fields", (total-fixed)//4)
    return json.dumps(dict(target_sha256=HIGH["SHA"], functions=records, linked_edges=edges, linked_data=linked_data,
                           data=data, writes=writes), sort_keys=True, separators=(",", ":"))+"\n"

if __name__ == "__main__":
    dest = Path(sys.argv[1]).resolve()
    if "--build" in sys.argv:
        BOX["build"](dest)
    report = collect(dest)
    if "--write" in sys.argv:
        (HERE/"records.json").write_text(report)
    else:
        require(report == (HERE/"records.json").read_text(), "report")
