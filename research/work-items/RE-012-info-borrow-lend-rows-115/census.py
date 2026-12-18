"""RE-012 #3921. Static borrowLendUserState map on Linux node #115."""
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

WINDOW_PREFIX = "node115-info-borrow-lend-rows-"
MAP, ROWS, DEDUP = 0x2EED480, 0x2EEB140, 0x2EEA470
ROOTS = {MAP: "borrowLendUserState sorted hybrid position map",
         ROWS: "Project paired optional amounts for borrowLendUserState",
         DEDUP: "Vec dedup_by on 56-byte position rows, retain later payload"}
NEXT, GROW = 0x2F07550, prior["GROW"]
MOVE = ("memmove", 9, 0x64DF568)
OOM = ("handle_alloc_error", 9, 0x64DF490)
PANIC = ("panicking5panic", 9, 0x64DF730)
CHECK = ("check", 9, 0x64E4EC8)
PROJECT = ("project", 9, 0x64E6D30)
SORT = ("insertion_sort_shift_left", 4, 0x2EDA580)
PLAN = {
    MAP: (363, "L1Map", [("SpecFromIter", 4, ROWS), ("dedup_by", 4, DEDUP),
                         ("BTreeMap", 4, 0x2F085F0), ("shrink_to", 4, 0x2EE0AB0),
                         SORT, ("driftsort_main", 9, 0x64E8B60), FREE, RESUME]),
    ROWS: (1567, "SpecFromIter", [("4next17", 4, NEXT), CHECK, PROJECT, ERROR, ALLOC,
                                  GROW, CHECK, PROJECT, *prior["PANIC"], ERROR, FREE, RESUME]),
    DEDUP: (339, "dedup_by", []),
    0x2F085F0: (391, "BTreeMap", [("SpecFromIter", 4, 0x2EE6F90), ALLOC, ("bulk_push", 4, 0x2ECDBC0),
                                 FREE, SORT, OOM, ("driftsort_main", 9, 0x64E8B78), FREE, RESUME]),
    0x2EE6F90: (387, "SpecFromIter", [FREE, MOVE, GROW, COPY, RESUME, FREE, FREE, RESUME]),
    0x2ECDBC0: (2418, "bulk_push", [ALLOC, ALLOC, ALLOC, FREE, MOVE, MOVE, COPY, MOVE, COPY,
                                   ("anon.", 2, 0x6409F1), ("anon.", 2, 0x6460C20), PANIC, OOM,
                                   ("anon.", 2, 0x640A97), ("anon.", 2, 0x6460D10), PANIC, OOM,
                                   ("anon.", 2, 0x4585C0), ("anon.", 2, 0x6460C80), PANIC, OOM,
                                   ("anon.", 2, 0x6460C98), prior["UNWRAP"], FREE, FREE, RESUME]),
    0x2EE0AB0: (327, "shrink_to", [COPY, COPY, MOVE, ("_rjem_realloc", 9, 0x64DF588),
                                   ERROR, FREE, ("Guard", 4, 0x2EDEA10), RESUME]),
    0x2EDEA10: (128, "Guard", [MOVE, COPY]),
    SORT[2]: (223, SORT[0], []),
    **{a: prior["PLAN"][a] for a in (NEXT, GROW[2], 0x2EF3680)},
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
    e, sec = resolve(obj, "build")
    call, = [r for r in relocs(e, sec.name) if "L1Map" in r[2]]
    name = call[2]
    symbols = {MAP: (name, *resolve(obj, name))}
    for va in (MAP, ROWS, 0x2F085F0, 0x2EE6F90, 0x2EE0AB0, GROW[2]):
        _, e, s = symbols[va]
        for (_, _, sym, _, _), (_, _, dest) in zip(relocs(e, s.name), PLAN[va][2], strict=True):
            if dest in PLAN:
                pair = resolve(obj, sym, e)
                old = symbols.setdefault(dest, (sym, *pair))
                require(old[0] == sym or (dest == SORT[2] and pair[1].data() == old[2].data()),
                        "unexpected alias")
    require(symbols.keys() == PLAN.keys(), "missing callee")
    return symbols


def data(node, obj, syms):
    slots = {0x64E7088: 0x2F0EEB0, 0x64E6498: 0x369A210, 0x64E4EC8: 0x3C07600, 0x64E6D30: 0x2F0F090,
             0x64E8B60: 0x2EEEA80, 0x64E8B78: 0x2EEE750, 0x64DF490: 0x141E251,
             0x64DF730: 0x1680E60, 0x64DF830: 0x1680C10, **dict.fromkeys(prior["LOCS"], 0x43A956),
             **dict.fromkeys([0x6460C20, 0x6460D10, 0x6460C80, 0x6460C98], 0x4344F8)}
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data())}
    require(all(rel[a] == (8, v) for a, v in slots.items()), "relative slots")
    polls = {}
    for start, load, call, table, size, drop, poll in [
        (0x2980A60, 0x2980AE5, 0x2980B01, 0x6442B40, 48, 0x29EC2E0, 0x2979430),
    ]:
        code = {i.address: i for i in node.instructions(start)}
        ins = code[load]
        require(ins.mnemonic == "lea" and ins.op_str.startswith("rax, [rip") and
                load + ins.size + ins.disp == table, "vtable load")
        require(code[load + ins.size].op_str == "qword ptr [rbx + 8], rax", "saved vtable")
        require(code[call].mnemonic == "call" and code[call].op_str == "qword ptr [rax + 0x18]", "poll")
        raw = node.read(table, 32, ".data.rel.ro")
        require(struct.unpack("<QQQQ", raw) == (0, size, 8, 0) and rel[table] == (8, drop)
                and rel[table + 24] == (8, poll), "future table bindings")
        polls[hex(start)] = dict(fde=node.frame(start), table=hex(table), size=size, raw=raw.hex(),
                                 load=hex(load), call=hex(call), drop=hex(drop), poll=hex(poll),
                                 code=node.read(load, call + code[call].size - load, ".text").hex())
    imports = {MOVE[2]: "memmove"}
    for a, text in imports.items():
        k, v = rel[a]
        require((k & 0xffffffff, v) == (6, 0) and elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name == text,
                "ELF import")
    pool = {}
    for va in (ROWS, NEXT, 0x2ECDBC0):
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
            require(source == target and raw == record, "rust location")
            pool[hex(dest)] = [target.decode(), record.hex()]
    return dict(relative=slots, polls=polls, imports=imports, pool=pool, common=base["bindings"](node))


def compare(node, elf, sec, va, plan):
    if plan[2]:
        return base["compare"](node, elf, sec, va, plan)
    raw = sec.data()
    require(elf.get_section_by_name(".rela" + sec.name) is None, "unexpected RELA")
    require(len(raw) == plan[0] and raw == node.code(va), "raw equality")
    print(hex(va), len(raw), "raw equal")
    return dict(start=hex(va), end=hex(va+len(raw)), fde=node.frame(va), section=sec.name,
                raw=raw.hex(), target=raw.hex(), placed=raw.hex(), fields=[], raw_equal=len(raw),
                placed_equal=len(raw), raw_sha256=sha(raw), target_sha256=sha(raw),
                unwind=prior["timing"]["helper_frame"](node, elf, sec, va))


def gaps(node, obj, syms):
    result = {}
    for src, slot, va in [(None, None, 0x2F0EEB0), (MAP, 0x64E8B60, 0x2EEEA80),
                          (0x2F085F0, 0x64E8B78, 0x2EEE750)]:
        name = "build"
        if src:
            _, e, s = syms[src]
            name, = [f[2] for f, t in zip(relocs(e, s.name), PLAN[src][2], strict=True) if t[2] == slot]
        e, s = resolve(obj, name)
        raw, target = s.data(), node.code(va)
        require((len(raw), len(target)) == ((247, 239) if src else (473, 478)), "negative extents")
        result[hex(va)] = dict(symbol=name, fde=node.frame(va), raw=raw.hex(), target=target.hex(),
                               fields=[r[:4] for r in relocs(e, s.name)])
        print(hex(va), len(raw), "vs", len(target), "unmatched")
    return result


def census(build):
    node = q["Image"](q["NODE"])
    obj = objects(build / "rows")
    syms = trace(obj)
    rows, helpers = {}, []
    for va, plan in PLAN.items():
        name, elf, sec = syms[va]
        require(plan[1] in name, "symbol")
        row = dict(compare(node, elf, sec, va, plan), symbol=name)
        if va in ROOTS:
            rows[va] = row
        else:
            helpers.append(row)
    links = data(node, obj, syms)
    calls = {}
    for start, site, dest in [(0x2979430, 0x297949B, 0x29DDF70), (0x29DDF70, 0x29DDFEA, 0x2A47DB0),
                              (0x29DDF70, 0x29DE78E, 0x2A47DB0), (0x2A47DB0, 0x2A47F0A, 0x64E7088),
                              (0x2A47DB0, 0x2A4806B, 0x64E7088), (0x2F0EEB0, 0x2F0EECA, 0x64E6498),
                              (0x2F0EEB0, 0x2F0EEE2, 0x369D2C0), (0x2F0EEB0, 0x2F0F066, MAP)]:
        ins = list(node.instructions(start))
        j, = [j for j, i in enumerate(ins) if i.address == site]
        i = ins[j]
        require(i.mnemonic == "call" and (i.op_str == hex(dest) or
                ("[rip" in i.op_str and site + i.size + i.disp == dest)), "caller")
        calls[hex(site)] = dict(fde=node.frame(start), dest=hex(dest), start=hex(ins[j-8].address),
                               raw=b"".join(i.bytes for i in ins[j-8:j+1]).hex())
    links["calls"] = calls
    alt = trace(objects(build / "changed"))
    changed = alt[MAP][2].data()
    require(alt[ROWS][2].data() == syms[ROWS][2].data(), "same projection")
    diff = [i for i, (x, y) in enumerate(zip(changed, syms[MAP][2].data(), strict=True)) if x != y]
    print("63 control changes", diff)
    require(diff == [136] and changed[136] == 63 and node.code(MAP)[136] == 64, "switch control")
    negative = dict(raw=changed.hex(), differences=diff, unmatched=gaps(node, obj, syms))
    blob = bytearray()
    for va, row in rows.items():
        raw = bytes.fromhex(row["raw"])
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
    return (json.dumps(doc, indent=2) + "\n").encode(), bytes(blob)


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
                            dependency="rust-alloc" if va == DEDUP else None,
                            source_kind="Rust Vec dedup_by" if va == DEDUP else "first-party clean-room rebuild",
                            boundary_basis="Full #115 FDE, borrowLendUserState call path, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"]) if row["relocations"] else None))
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
