"""RE-012 #3921. Static capped-market name set and vector on Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(HERE.parent / "RE-012-info-margin-rows-115/census.py"))
base, q, relocs = (prior[k] for k in ("base", "q", "relocs"))
sha, require = q["sha"], q["require"]
ALLOC, ERROR, FREE, COPY, RESUME = (base[k] for k in ("ALLOC", "ERROR", "FREE", "COPY", "RESUME"))
WINDOW_PREFIX = "node115-info-capped-markets-"
SET, NAMES = 0x2EED380, 0x2EEC960
ROOTS = {SET: "BTreeSet of market names after cap test", NAMES: "Filter asset IDs and clone capped market names"}
GROW = prior["GROW"]
TEST = ("at_cap", 9, 0x64E5A78)
PDI = ("anon.", 2, 0x6461258)
OVERFLOW = [PDI, ("panic_const_mul_overflow", 9, 0x64DF870), PDI, ("panic_const_add_overflow", 9, 0x64DF520)]
DROP = ("Vec$LT$alloc..string..String", 4, 0x2EEE420)
CMP = ("memcmp", 9, 0x64DFB50)
OOM = ("handle_alloc_error", 9, 0x64DF490)
MOVE = ("memmove", 9, 0x64DF568)
PANIC = ("panicking5panic", 9, 0x64DF730)
PLAN = {
    SET: (256, "BTreeSet", [("SpecFromIter", 4, NAMES), ("bulk_build_from_sorted_iter", 4, 0x2F08DC0),
                            FREE, ("insertion_sort_shift_left", 4, 0x2EDA090),
                            ("driftsort_main", 9, 0x64E8B58), DROP, RESUME]),
    NAMES: (987, "SpecFromIter", [TEST, ALLOC, COPY, ALLOC, TEST, ALLOC, COPY, GROW,
                                  *OVERFLOW, *OVERFLOW, ERROR, ERROR, ERROR, FREE, FREE, RESUME,
                                  (DROP[0], 4, 0x2EE8BD0), RESUME]),
    0x2EEE420: (124, DROP[0], [FREE, FREE]),
    0x2EE8BD0: (124, DROP[0], [FREE, FREE]),
    0x2EDA090: (279, "insertion_sort_shift_left", [CMP, CMP]),
    0x2EEE500: (287, "driftsort_main", [ERROR, ALLOC, ("drift4sort", 4, 0x2ED2080), FREE, ERROR, DROP, RESUME]),
    0x2F08DC0: (213, "bulk_build_from_sorted_iter", [ALLOC, ("bulk_push", 4, 0x2ECEE00), OOM,
                                                   ("IntoIter", 4, 0x2EEABD0), RESUME,
                                                   ("panic_in_cleanup", 9, 0x64DF4C0)]),
    0x2EEABD0: (143, "IntoIter", [FREE, FREE]),
    0x2ECEE00: (2055, "bulk_push", [("bcmp", 9, 0x64DF9F8), FREE, ALLOC, ALLOC, ALLOC, FREE, FREE,
                                   MOVE, COPY, MOVE, COPY, OOM, ("anon.", 2, 0x6409F1),
                                   ("anon.", 2, 0x6460C20), PANIC, ("anon.", 2, 0x640A97),
                                   ("anon.", 2, 0x6460D10), PANIC, OOM, ("anon.", 2, 0x4585C0),
                                   ("anon.", 2, 0x6460C80), PANIC, OOM, ("anon.", 2, 0x6460C98),
                                   ("unwrap_failed", 9, 0x64DF830), FREE, FREE,
                                   ("drop_in_place", 4, 0x2ECB1F0), RESUME]),
    **{a: prior["PLAN"][a] for a in (GROW[2], 0x2EF3680)},
}


def objects(folder):
    obj = {}
    for path in sorted(folder.glob("top.rows.*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] not in ("STT_FUNC", "STT_OBJECT") or not sym["st_size"]:
                continue
            sec = elf.get_section(sym["st_shndx"])
            if sym["st_info"]["type"] == "STT_FUNC":
                require(sym["st_value"] == 0 and sym["st_size"] == len(sec.data()), "symbol extent")
            obj.setdefault(sym.name, []).append((elf, sec))
    return obj


def resolve(obj, name, owner=None):
    options = obj[name.removeprefix(".text.")]
    if len(options) > 1:
        options = [(e, s) for e, s in options if e is owner]
    pair, = options
    return pair


def trace(obj):
    elf, sec = resolve(obj, "at_limit")
    (off, kind, name, add, _), = relocs(elf, sec.name)
    require((off, kind, add) == (47, 4, -4), "set call")
    symbols = {SET: (name, *resolve(obj, name))}
    for va in (SET, NAMES, 0x2F08DC0, GROW[2]):
        _, e, s = symbols[va]
        for (_, _, sym, _, _), (_, _, dest) in zip(relocs(e, s.name), PLAN[va][2], strict=True):
            if dest == 0x64E8B58:
                dest = 0x2EEE500
            if dest in PLAN:
                symbols[dest] = (sym, *resolve(obj, sym, e))
    require(symbols.keys() == PLAN.keys(), "missing callee")
    return symbols


def data(node, obj, syms):
    slots = {0x64E5A78: 0x44883F0, 0x64E8B58: 0x2EEE500, 0x64DF520: 0x1681DA0, 0x64DF870: 0x1681DC0,
             0x6461258: 0x448F4E, 0x64DF490: 0x141E251, 0x64DF4C0: 0x1680CAB, 0x64DF730: 0x1680E60,
             0x64DF830: 0x1680C10, **{a: 0x4344F8 for a in [0x6460C20, 0x6460D10, 0x6460C80, 0x6460C98]}}
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data())}
    require(all(rel[a] == (8, v) for a, v in slots.items()), "relative slots")
    polls = {}
    for start, load, call, table, size, drop, poll in [
        (0x2968E70, 0x2968F76, 0x2968F89, 0x6443450, 72, 0x29E1040, 0x29820D0),
        (0x29820D0, 0x2982153, 0x2982175, 0x6442DC0, 56, 0x29E1380, 0x2979F50),
    ]:
        code = {i.address: i for i in node.instructions(start)}
        ins = code[load]
        require(ins.mnemonic == "lea" and ins.op_str.startswith("rax, [rip") and
                load + ins.size + ins.disp == table, "vtable load")
        require(code[load + ins.size].op_str == "qword ptr [rbx + 0x38], rax", "saved vtable")
        require(code[call].mnemonic == "call" and code[call].op_str == "qword ptr [rax + 0x18]", "poll")
        raw = node.read(table, 32, ".data.rel.ro")
        require(struct.unpack("<QQQQ", raw) == (0, size, 8, 0) and rel[table] == (8, drop)
                and rel[table + 24] == (8, poll), "future table bindings")
        polls[hex(start)] = dict(fde=node.frame(start), table=hex(table), size=size, raw=raw.hex(),
                                 load=hex(load), call=hex(call), drop=hex(drop), poll=hex(poll),
                                 code=node.read(load, call + code[call].size - load, ".text").hex())
    imports = {CMP[2]: "memcmp", MOVE[2]: "memmove", 0x64DF9F8: "bcmp"}
    for a, text in imports.items():
        k, v = rel[a]
        require((k & 0xffffffff, v) == (6, 0) and elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name == text,
                "ELF import")
    pool = {}
    for va in (NAMES, 0x2ECEE00):
        _, e, s = syms[va]
        for (_, k, name, _, ref), (_, _, dest) in zip(relocs(e, s.name), PLAN[va][2], strict=True):
            if k != 2:
                continue
            if ref["st_shndx"] == "SHN_UNDEF":
                owner, sec = resolve(obj, name)
            else:
                owner, sec = e, e.get_section(ref["st_shndx"])
            raw = sec.data()
            require(ref["st_value"] == 0, "data offset")
            if dest not in slots:
                require(node.read(dest, len(raw), ".rodata") == raw, "message")
                pool[hex(dest)] = raw.decode()
                continue
            (off, typ, text, add, path), = relocs(owner, sec.name)
            require((off, typ, add) == (0, 1, 0), "path pointer")
            file = (resolve(obj, text)[1] if path["st_shndx"] == "SHN_UNDEF"
                    else owner.get_section(path["st_shndx"]))
            source = file.data()[path["st_value"]:][:struct.unpack("<QQII", raw)[1]]
            record = node.read(dest, 24, ".data.rel.ro")
            target = node.read(slots[dest], struct.unpack("<QQII", record)[1], ".rodata")
            if dest == PDI[2]:
                require(target == b"l1/src/asset/pdi.rs" and source.endswith(b"rows.rs") and raw != record, "path gap")
            else:
                require(source == target and raw == record, "rust location")
            pool[hex(dest)] = [target.decode(), record.hex(), source.decode(), raw.hex()]
    return dict(relative=slots, polls=polls, imports=imports, pool=pool, common=base["bindings"](node))


def census(build):
    node = q["Image"](q["NODE"])
    obj = objects(build / "rows")
    syms = trace(obj)
    rows, helpers = {}, []
    for va, plan in PLAN.items():
        name, elf, sec = syms[va]
        require(plan[1] in name, "symbol")
        row = dict(base["compare"](node, elf, sec, va, plan), symbol=name)
        if va in ROOTS:
            rows[va] = row
        else:
            helpers.append(row)
    links = data(node, obj, syms)
    calls = {}
    for start, site, dest in [(0x2979F50, 0x2979FC0, 0x29D5120), (0x29D5120, 0x29D51AB, 0x2A4EA20),
                              (0x29D5120, 0x29D594C, 0x2A4EA20), (0x2A4EA20, 0x2A4EBE2, SET),
                              (0x2A4EA20, 0x2A4ED6F, SET), (0x2B80E80, 0x2B81488, SET)]:
        ins = list(node.instructions(start))
        j, = [j for j, i in enumerate(ins) if i.address == site]
        require(ins[j].mnemonic == "call" and ins[j].op_str == hex(dest), "caller")
        calls[hex(site)] = dict(fde=node.frame(start), dest=hex(dest), start=hex(ins[j-8].address),
                               raw=b"".join(i.bytes for i in ins[j-8:j+1]).hex())
    links["calls"] = calls
    alt = trace(objects(build / "changed"))
    changed = alt[NAMES][2].data()
    require(alt[SET][2].data() == syms[SET][2].data(), "same set")
    diff = [i for i, (x, y) in enumerate(zip(changed, syms[NAMES][2].data(), strict=True)) if x != y]
    print("10,001 control changes", diff)
    require(diff == [50,144,*range(157,164),210,422,482,*range(495,502),552], "radix control")
    negative = dict(raw=changed.hex(), differences=diff)
    blob = bytearray()
    for va, row in rows.items():
        raw = bytes.fromhex(row["raw"])
        require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"] + "00000000", "four trailing DW_CFA_nop bytes")
        mask = {i for f in row["fields"] for i in range(f["offset"], f["offset"]+4)}
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(raw)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                         enumerate(zip(node.code(a), raw, strict=True)))]
        require(matches == [va], "ambiguous body")
        require(base["place"](va, bytes([raw[0] ^ 1]) + raw[1:], row["fields"]) != node.code(va),
                "opcode control")
        print(hex(va), "unique among", len(spans), "same-size FDEs")
        row.update(start=va, end=int(row["end"], 16), label=ROOTS[va], source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=list(map(hex, matches)))
        blob.extend(raw)
    deps = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=list(rows.values()), helpers=helpers,
               bindings=links, negative=negative,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"], "checked CFI, LSDA, data and edge controls")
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
                            dependency="rust-alloc" if va == SET else None,
                            source_kind="Rust BTreeSet from_iter" if va == SET else "first-party clean-room rebuild",
                            boundary_basis="Full #115 FDE, capped market call path, rustc 1.95.0 symbol, CFI and LSDA",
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
