"""RE-012 #3921. Follow the two nested margin collections on Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-012-info-annotation-collector-115/compare.py"))
q, timing = base["q"], base["timing"]
sha, require = q["sha"], q["require"]
relocs = timing["relocations"]
ALLOC, FREE, ERROR, COPY, RESUME = (base[k] for k in ("ALLOC", "FREE", "ERROR", "COPY", "RESUME"))
WINDOW_PREFIX = "node115-info-margin-rows-"
ROWS, VIEW, TIERS = 0x2EEC2D0, 0x2F138F0, 0x2EE67A0
ROOTS = {ROWS: "Project keyed margin tables for meta", TIERS: "Collect scaled lower bounds and leverage bytes"}
VIA = ("4view17", 9, 0x64E6DC8)
GROW = ("21do_reserve_and_handle", 4, 0x2EF3770)
ONE, MANY = ("ptr56drop", 4, 0x2EE75D0), ("ptr79drop", 4, 0x2EE7810)
UNWRAP = ("13unwrap_failed", 9, 0x64DF830)
LOCS = {0x6461708: (534, 47), 0x6461658: (161, 36)}
PANIC = [("anon.", 2, 0x6461708), UNWRAP, ("anon.", 2, 0x6461658), UNWRAP]
POOL = {0x451210: struct.pack("<IIII", 0x43300000, 0x45300000, 0, 0),
        0x450170: struct.pack("<dd", 2**52, 2**84), 0x4599A0: struct.pack("<d", 1e6)}
CONVERT = [(".LCPI", 2, va) for va in POOL]
COLLECT = "spec_from_iter_nested"
PLAN = {
    ROWS: (1675, COLLECT, [("4next17", 4, 0x2F07F60), VIA, ERROR, ALLOC, VIA, GROW,
                           *PANIC, ONE, MANY, RESUME, MANY, RESUME, ONE, RESUME]),
    VIEW: (383, "4view17", [ERROR, ALLOC, COPY, (COLLECT, 4, TIERS), ERROR, FREE, RESUME]),
    TIERS: (1354, COLLECT, [("4next17", 4, 0x2F07550), ERROR, ALLOC, *CONVERT, *CONVERT,
                            GROW, *CONVERT, *PANIC, ERROR, FREE, RESUME]),
    0x2F07F60: (516, "4next17", PANIC),
    0x2F07550: (516, "4next17", PANIC),
    ONE[2]: (53, ONE[0], [FREE, FREE]),
    MANY[2]: (144, MANY[0], [FREE, FREE]),
    GROW[2]: (142, GROW[0], [ERROR, ("11finish_grow", 4, 0x2EF3680), ERROR]),
    0x2EF3680: (233, "11finish_grow", [("_rjem_rallocx", 9, 0x64DF580),
                                     ("_rjem_realloc", 9, 0x64DF588),
                                     ("_rjem_mallocx", 9, 0x64DF590), ALLOC]),
}


def functions(folder):
    found = {}
    for path in sorted(folder.glob("top.rows*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = elf.get_section(sym["st_shndx"])
            require(sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"], "whole symbol")
            require(sym.name not in found, "ambiguous symbol")
            found[sym.name] = elf, sec
    return found


def collectors(objects):
    names = sorted((n for n in objects if COLLECT in n), key=lambda n: objects[n][1]["sh_size"])
    inner, outer = names
    return {ROWS: outer, TIERS: inner}


def constants(elf, sec):
    seen = {}
    for _, kind, name, add, sym in relocs(elf, sec.name):
        if not name.startswith(".LCPI"):
            continue
        addr = list(POOL)[int(name.split("_")[-1])]
        data = elf.get_section(sym["st_shndx"])
        require(kind == 2 and add == -4 and data.name == ".rodata.cst" + str(len(POOL[addr])), "pool type")
        value = data.data()[sym["st_value"]:][:len(POOL[addr])]
        seen.setdefault(addr, []).append(value)
    require(all(len(seen[a]) == 3 and len(set(seen[a])) == 1 for a in POOL), "three references")
    return {a: values[0] for a, values in seen.items()}


def bindings(node, objects, linked):
    graph = base["bindings"](node)
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    slots = {VIA[2]: VIEW, **dict.fromkeys(LOCS, 0x43A956)}
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "view and panic slots")
    path = node.read(0x43A956, 95, ".rodata")
    require(path == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/"
            b"library/alloc/src/collections/btree/navigate.rs", "panic source")
    for va in (0x2F07F60, 0x2F07550):
        elf, sec = objects[linked[va]]
        refs = [s for _, k, _, _, s in relocs(elf, sec.name) if k == 2]
        for sym, (addr, loc) in zip(refs, LOCS.items(), strict=True):
            require(sym.name == linked[addr], "shared Location symbol")
            data = elf.get_section(sym["st_shndx"])
            (off, kind, _, add, text), = relocs(elf, data.name)
            require((off, kind, add, sym["st_value"]) == (0, 1, 0, 0), "Location path field")
            require(elf.get_section(text["st_shndx"]).data()[text["st_value"]:][:95] == path, "object path")
            require(data.data() == node.read(addr, 24, ".data.rel.ro") ==
                    struct.pack("<QQII", 0, 95, *loc), "Location coordinates")
    require(constants(*objects[linked[TIERS]]) == POOL ==
            {a: node.read(a, len(b), ".rodata") for a, b in POOL.items()}, "conversion constants")
    return dict(shared=graph, relative=slots, panic_source=path.decode(), locations=LOCS,
                constants={hex(a): b.hex() for a, b in POOL.items()})


def graph(node, folder):
    objects = functions(folder)
    linked = collectors(objects)
    results = {}
    for va, plan in PLAN.items():
        name = linked[va]
        elf, sec = objects[name]
        require(plan[1] in name, "callee identity")
        row = base["compare"](node, elf, sec, va, plan)
        require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"], "exact CFI")
        row.update(symbol=name, instructions=len(node.instructions(va)))
        for field in row["fields"]:
            addr = int(field["dest"], 16)
            dest = VIEW if addr == VIA[2] else base["SLOTS"].get(addr, addr)
            if dest in PLAN or dest in LOCS:
                symbol = field["symbol"].removeprefix(".text.")
                require(linked.setdefault(dest, symbol) == symbol, "inconsistent internal edge")
            if addr not in LOCS and addr not in POOL and addr not in (COPY[2], RESUME[2]):
                field["target_fde"] = node.frame(dest)
        results[va] = row
    require(len(set(linked.values())) == len(linked), "aliased symbol")
    return results, bindings(node, objects, linked)


def controls(node, build, rows):
    # Keep the code and data tests independent. The wrong unit passes a text-only comparison.
    scale = functions(build / "scale")
    elf, sec = scale[collectors(scale)[TIERS]]
    require(sec.data().hex() == rows[TIERS]["raw"], "scale text control")
    scale_hash = sha(sec.data())
    changed = constants(elf, sec)
    require(changed == POOL | {0x4599A0: struct.pack("<d", 1e5)}, "wrong scale not detected")
    adapter = functions(build / "adapter")
    failures = {}
    for va, name in collectors(adapter).items():
        elf, sec = adapter[name]
        raw = sec.data()
        entry = dict(symbol=name, raw=raw.hex(), size=len(raw), fields=[r[:4] for r in relocs(elf, sec.name)])
        if va == ROWS:
            fields = rows[va]["fields"]
            for (off, kind, sym, add), field, (tag, _, _) in zip(entry["fields"], fields, PLAN[va][2], strict=True):
                require((off, kind, add) == (field["offset"], field["kind"], -4) and tag in sym, "adapter fields")
            placed = base["place"](va, raw, fields)
            diff = [i for i, (x, y) in enumerate(zip(placed, node.code(va), strict=True)) if x != y]
            require(len(diff) == 112 and diff[0] == 433, "adapter differs")
            entry["differences"] = diff
        else:
            require(len(raw) == 1341 and len(node.code(va)) == 1354, "tier adapter extent")
        failures[hex(va)] = entry
    return dict(adapter=failures, scale=dict(text_sha256=scale_hash, wrong_divisor=changed[0x4599A0].hex()))

def boundaries(node):
    anchors = {}
    for start, expected in [
        (0x2EED5F0, {0x2EED62E: "call 0x2eec2d0"}),
        (ROWS, {0x2EEC31B: "lea rdx, [rax + 0x48]", 0x2EEC33A: "mov ebx, dword ptr [rax]",
                0x2EEC340: "mov rcx, qword ptr [rdx + 0x38]", 0x2EEC448: "cmp rcx, 5",
                0x2EEC455: "imul rsi, rbx, 0x38", 0x2EEC459: f"movabs rax, {((2**63-1)//56):#x}",
                0x2EEC787: "mov ebp, dword ptr [rax]", 0x2EEC78D: "mov rdx, qword ptr [rcx + 0x38]"}),
        (TIERS, {0x2EE67E8: "lea rdx, [rax + 0x28]", 0x2EE686B: "cmp rsi, 5",
                 0x2EE687B: "shl r15, 4", 0x2EE68AF: "movzx ebp, byte ptr [rdx + 0x18]",
                 0x2EE6BD0: "movzx r12d, byte ptr [r8 + 0x18]", 0x2EE6BEC: "divsd xmm4, xmm3"}),
    ]:
        code = {i.address: i for i in node.instructions(start)}
        for va, op in expected.items():
            ins = code[va]
            require(ins.mnemonic + " " + ins.op_str == op, "instruction anchor")
            anchors[hex(va)] = [op, ins.bytes.hex()]
    for start, at in [(ROWS, 0x2EEC3A9), (TIERS, 0x2EE67F8)]:
        ops = [i for i in node.instructions(start) if i.address >= at][:3]
        require([i.op_str for i in ops] == ["qword ptr [r12], 0", "qword ptr [r12 + 8], 8",
                                            "qword ptr [r12 + 0x10], 0"], "empty Vec")
        anchors[hex(at)] = [i.bytes.hex() for i in ops]
    # Replay the SSE2 unsigned conversion with an independent integer-to-binary64 oracle.
    samples = {}
    for k in (0, 1, 999999, 1000000, 2**32-1, 2**32, 2**53-1, 2**53+1, 2**63, 2**64-1):
        lo, hi = struct.unpack("<II", struct.pack("<Q", k))
        a, b, _, _ = struct.unpack("<IIII", POOL[0x451210])
        x, y = struct.unpack("<dd", struct.pack("<IIII", lo, a, hi, b))
        u, v = struct.unpack("<dd", POOL[0x450170])
        scaled = ((x-u) + (y-v)) / struct.unpack("<d", POOL[0x4599A0])[0]
        require(scaled == float(k)/1e6, "unsigned lower bound")
        samples[str(k)] = scaled.hex()
    return dict(anchors=anchors, scaled=samples)


def census(build):
    node = q["Image"](q["NODE"])
    rows, links = graph(node, build / "rows")
    negative = controls(node, build, rows)
    records, blob = [], bytearray()
    for va in ROOTS:
        row = rows.pop(va)
        row.update(start=va, end=int(row["end"], 16), label=ROOTS[va], source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"))
        records.append(row)
        blob.extend(bytes.fromhex(row["raw"]))
    deps = HERE.parent / "RE-012-info-query-cleanup-115"
    prior = ROOT / "src/node115-info-margin-table-view/l/src"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", prior / "mtinfo.rs", prior / "l1map.rs",
             HERE / "rows.rs", HERE / "top.rs"]
    doc = dict(target_sha256=q["SHA"], records=records, helpers=list(rows.values()),
               bindings=links, boundaries=boundaries(node), negative=negative,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"])
    for group in (records, list(rows.values())):
        print(len(group), "bodies", sum(r["raw_equal"] for r in group), "raw",
              sum(len(r.get("relocations", r.get("fields"))) for r in group), "fields",
              sum(r["placed_equal"] for r in group), "placed")
    print("Exact CFI and LSDA call sites. Rejected wrong divisor, adapter, opcode and edge controls.")
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Full #115 FDE, meta margin map call path, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
