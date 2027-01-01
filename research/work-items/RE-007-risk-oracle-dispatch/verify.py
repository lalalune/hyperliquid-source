"""RE-007 #3916. Static Oracle MessagePack readers, Linux x86-64 #115."""
from collections import Counter
import json
from pathlib import Path
import re
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw

HERE = Path(__file__).resolve().parent
FIRST, SECOND = 0x1b2a7f0, 0x31d2240
TABLE = {FIRST: 0x57073c, SECOND: 0x6d6370}
FOLDS = {FIRST: {0x2470760}, SECOND: {0x392d960, 0x392cb90}}
GOT = {
    0x64e4118: 0x33e5730, 0x64e4120: 0x345b130, 0x64dfca8: 0x16815e0,
    0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df848: 0x1681e40,
    0x64df4c0: 0x1680cab,
}
KEYS = (b"pxs2", b"err_dur_guard", b"ror", b"msoe", b"lmpe", b"psro", b"pmpo", b"pmep", b"mpcg")


def name(r):
    return r["symbol"].removeprefix(".text.")


def build(root):
    units = {}
    for pattern in ("probe.probe.*rcgu.o", "probe.state.*rcgu.o"):
        for path in sorted(root.glob(pattern)):
            for sym, (code, fields) in elf.functions(path.read_bytes()).items():
                units.setdefault(sym, []).append((code, fields, path))
    reader, = [s for s, copies in units.items() if "9any_inner" in s and
               any("oracle_hip3..Oracle$GT$..deserialize..__Visitor" in name(r)
                   and "9visit_seq" in name(r) for r in copies[0][1])]
    parent, = units[reader]
    children = {}
    for i, r in enumerate(parent[1]):
        sym = name(r)
        if sym not in units or sym in children:
            continue
        copies = units[sym]
        choices = [c for c in copies if c[2] == parent[2]] or copies
        need(all(c[:2] == choices[0][:2] for c in choices), "ambiguous " + str(i))
        children[sym] = choices[0]
    return reader, parent, children


def dispatch(t, path, sym, table, va, starts):
    with path.open("rb") as f:
        obj = ELFFile(f)
        label = ".rodata." + sym
        tab = obj.get_section_by_name(".symtab")
        rel = list(obj.get_section_by_name(".rela" + label).iter_relocations())
        need(len(rel) == 478 and obj.get_section_by_name(label).data() == bytes(1912), "table")
        result = bytearray(1912)
        for start, end in ((0, 225), (225, 243), (243, 468), (468, 478)):
            targets = []
            for i in range(start, end):
                r = rel[i]
                section = tab.get_symbol(r["r_info_sym"])["st_shndx"]
                need(obj.get_section(section).name == ".text." + sym and
                     (r["r_offset"], r["r_info_type"]) == (4*i, 2), "PC32")
                target = va + r["r_addend"] - 4*(i-start)
                need(target in starts, "jump boundary")
                targets.append(target)
                struct.pack_into("<i", result, 4*i, va+r["r_addend"]-table-4*i)
            print("subtable", hex(table+4*start), end-start, "entries", len(set(targets)), "targets")
            if start == 468:
                print("field arms", *map(hex, targets))
                need(len(set(targets)) == 10, "field arms")
        raw = elf.rodata(t, table, len(result))
        need(result == raw, "table placement")
        return raw


def destinations(md, raw, va):
    for ins in md.disasm(raw, va):
        if "rip" in ins.op_str:
            yield ins.address + ins.size + ins.disp
        elif (ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x") and
              not va <= ins.operands[0].imm < va+len(raw)):
            yield ins.operands[0].imm


def place(body, rows, va, targets):
    linked, seen = bytearray(body), {}
    for i, (r, dest) in enumerate(zip(rows, targets, strict=True)):
        j = r["offset"]
        kind = 9 if dest in GOT or dest == 0x64df508 else 4 if (
            0x1400000 <= dest <= 0x63f0a50 and dest not in (0x24a7c50, 0x46dd7f0)) else 2
        addend = {3: 896, 5: 968, 7: 1868}.get(i + (va == SECOND), -4)
        need((r["width"], r["kind"], r["addend"], body[j:j+4]) ==
             (4, kind, addend, bytes(4)), "RELA " + str(i))
        base = dest - 4 - addend
        need(seen.setdefault(name(r), base) == base, "symbol binding")
        struct.pack_into("<i", linked, j, base + addend - va - j)
    folds = {x for x, n in Counter(seen.values()).items() if n > 1}
    need(len(seen) == 65 and folds == FOLDS[va], "alias")
    return bytes(linked), seen


def compare(t, node, md, va, sym, unit, again):
    body, rel, path = unit
    need(unit[:2] == again[:2], "repeat")
    raw = t.read(va, t.fde_extent(va))
    dest = list(destinations(md, raw, va))
    placed, bound = place(body, rel, va, dest)
    need(placed == raw, "placed text")
    stats = elf.bp.compare(body, raw, elf.strip(rel))
    need(stats["relocation_qualified"], "text")
    print(hex(va), len(body), "raw", stats["raw_equal_bytes"], "outside",
          stats["equal_non_relocation_bytes"], "RELA", Counter(r["kind"] for r in rel))
    print("source", body.hex())
    print("target", raw.hex())
    obj, dst = frame(path, sym), node.frame(va)
    need(obj == frame(again[2], sym), "repeat frame")
    print("FDE", hex(dst["fde"]), "LSDA", hex(dst["lsda_va"]), len(dst["sites"]), "sites")
    for key in ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters"):
        need(obj[key] == dst[key], key)
        print(key, obj[key].hex() if isinstance(obj[key], bytes) else obj[key])
    if va in TABLE:
        starts = {i.address for i in md.disasm(body, va)}
        table = dispatch(t, path, sym, TABLE[va], va, starts)
        need(table == dispatch(t, again[2], sym, TABLE[va], va, starts), "table repeat")
        print("table", hex(TABLE[va]), table.hex())
        for i in range(len(table)):
            bad = bytearray(table)
            bad[i] ^= 1
            need(table != bad, "table mutation")
    for i in range(len(rel)):
        changed = list(rel)
        changed[i] = dict(rel[i], addend=rel[i]["addend"]+1)
        try:
            place(body, changed, va, dest)
        except ValueError as exc:
            need(str(exc) == "RELA " + str(i), "wrong rejection")
        else:
            raise ValueError("changed addend")
    mask = {j for r in rel for j in range(r["offset"], r["offset"]+4)}
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        need(bad != placed and (i in mask or bad[i] != body[i]), "text mutation")
    for delta in (-1, 1):
        need(t.read(va+delta, len(raw)) != placed, "shift")
    print("rejected", len(raw)-len(mask), "outside", len(mask), "inside,",
          len(rel), "bad addends, both shifts")
    row = dict(start=va, end=va+len(body), target="node115", sha256=elf.TARGET_SHA256,
               symbol=sym, relocations=elf.resolve([dict(r) for r in rel], raw, va), source_body_sha256=elf.sha(body),
               target_body_sha256=elf.sha(raw), **stats)
    return row, bound, dest


def field_arms(t, md, va):
    table = TABLE[va]+1872
    arms = [table+n for n in struct.unpack("<10i", elf.rodata(t, table, 40))]
    calls = []
    for i, arm in enumerate(arms):
        branches = []
        for ins in md.disasm(t.read(arm, 96), arm):
            if ins.mnemonic in ("jne", "je"):
                branches.append(ins.operands[0].imm)
            if ins.mnemonic == "call":
                call = ins.operands[0].imm
                calls.append(call)
                break
        else:
            raise ValueError("missing field call")
        if i == 9:
            need(not branches and call == (0x19ccaf0 if va == FIRST else 0x31d5e50), "skip")
            print("skip", hex(arm), hex(call))
            continue
        duplicate, = branches
        refs = []
        for op in md.disasm(t.read(duplicate, 140), duplicate):
            if "rip" in op.op_str:
                refs.append(op.address+op.size+op.disp)
            if op.mnemonic == "call":
                break
        key = KEYS[i]
        need(elf.rodata(t, refs[0], len(key)) == key and 0x43351a in refs, "duplicate key")
        print("arm", i, key, hex(arm), "call", hex(call), "duplicate", hex(duplicate), hex(refs[0]))
    need(calls[6] == calls[7] and len(set(calls)) == 9, "shared price reader")


def data(t, ptr, va, dest):
    read = lambda a, n: elf.rodata(t, a, n)
    buf, desc, loc, num, seq, ref, drop = ((0, 37, 4, 2, 45, 14, 100) if va == FIRST
                                           else (30, 27, 3, 1, 36, 12, 89))
    for addr, literal in [(ptr[dest[buf]], b"failed to fill whole buffer"),
                          (ptr[dest[desc]], b"struct Oracle with 9 elements"),
                          (0x4325c4, b"\x0fmissing field `"), (0x43351a, b"\x11duplicate field `")]:
        need(read(addr, len(literal)) == literal, "literal")
        print(hex(addr), literal)
    need(read(dest[desc], 16) == struct.pack("<QQ", 0, 29), "struct descriptor")
    fmt = dest[desc+1]
    need(read(fmt, 24) == struct.pack("<QQQ", 0, 16, 8) and ptr[fmt+24] == 0x5c4f180, "Expected")
    print("vtable", hex(fmt), 16, 8, hex(ptr[fmt+24]))
    locations = [(621, 17), (569, 17), (574, 61), (588, 17)]
    location_base = dest[loc]
    for i, (line, col) in enumerate(locations):
        loc = location_base+24*i
        need(loc in dest and ptr[loc] == 0x43ca47 and
             read(loc, 24) == struct.pack("<QQII", 0, 61, line, col) and
             read(ptr[loc], 61).endswith(b"rmp-serde/src/decode.rs"), "location")
        print(hex(loc), line, col)
    for i, key in enumerate(KEYS):
        addr, = [a for a in set(dest) if a < 0x1400000 and read(a, len(key)) == key]
        need(dest.count(addr) == 1 + (i in (0, 2)), "key references")
        print(i, key, hex(addr), dest.count(addr))
    need(dest[num] == 0x64e4118 and dest[num+4] == 0x64e4120, "numeric slots")
    need(dest[seq] == (0x1842f80 if va == FIRST else 0x2fc9be0), "sequence visitor")
    need(dest[ref] == (0x1b258c0 if va == FIRST else 0x323a950) and
         dest.count(dest[ref]) == 2, "ReferenceOracle")
    need(dest[drop] == (0x18a4100 if va == FIRST else 0x302c6a0) and
         dest.count(dest[drop]) == 2, "Oracle cleanup")
    need(dest.count(0x459718) == 2 and read(0x459718, 8) == struct.pack("<d", 60.), "guard")


def helpers(t, a, b, bound, parent):
    shared = alternate = matched = 0
    need(a.keys() == b.keys(), "direct definitions")
    for target in sorted(FOLDS[parent]):
        left, right = [s for s in bound if bound[s] == target]
        need("BTreeMap" in left and "BTreeMap" in right and
             a[left][:2] == a[right][:2], "shared tree code")
        print("fold", hex(target), len(a[left][0]), "same rows", a[left][1] == a[right][1])
    for sym, (body, rows, _) in a.items():
        need((body, rows) == b[sym][:2], "helper repeat")
        va = GOT.get(bound[sym], bound[sym])
        raw = t.read(va, t.fde_extent(va))
        differences = None
        if len(raw) == len(body):
            result = elf.bp.compare(body, raw, elf.strip(rows))
            differences = result["non_relocation_difference_offsets"]
            if result["relocation_qualified"]:
                matched += 1
                for r in rows:
                    if name(r) in bound and r["kind"] in (2, 4, 9):
                        actual = int(elf.resolve([dict(r)], raw, va)[0]["resolved"], 16)
                        if actual == bound[name(r)]:
                            shared += 1
                        else:
                            need((va, actual, bound[name(r)]) in (
                                (0x1b43630, 0x1889800, 0x18a7b10),
                                (0x335e990, 0x30110e0, 0x3030230)) and
                                r["offset"] in (0x1a3, 0x403, 0x7db, 0x7ed), "alternate")
                            alternate += 1
                            print("alternate", hex(va), hex(r["offset"]), hex(actual),
                                  hex(bound[name(r)]))
        print("helper", hex(va), len(body), len(raw), elf.sha(body), elf.sha(raw), differences)
    expected = (32, 416) if parent == FIRST else (33, 313)
    need((matched, shared) == expected and len(a) == 38 and alternate == 4, "helpers")
    print("helpers", matched, len(a), "shared", shared, "alternate", alternate)


def stable(raw):
    ids = {}
    def token(m):
        return "#" + str(ids.setdefault(m.group(), len(ids))) + "#"
    def visit(x):
        if isinstance(x, list):
            return [visit(v) for v in x]
        if isinstance(x, dict):
            return {k: re.sub(r"17h[0-9a-f]{16}E|anon\.[0-9a-f]{32}\.\d+|\.llvm\.\d+", token, v)
                    if k == "symbol" else visit(v) for k, v in x.items()}
        return x
    return visit(json.loads(raw))


def main(root, write):
    t, node = elf.Target(), uw.load_target()
    print("node #115", elf.TARGET_SHA256, "python", sys.version.split()[0],
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for got, target in GOT.items():
        need(ptr[got] == target, "GOT")
        print("RELATIVE", hex(got), hex(target))
    with elf.TARGET.open("rb") as fd:
        obj = ELFFile(fd)
        for section, addr, kind, symbol in ((".rela.dyn", 0x64df508, 6, "memcpy"),
                                             (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")):
            rel, = [r for r in obj.get_section_by_name(section).iter_relocations() if r["r_offset"] == addr]
            need((rel["r_info_type"], obj.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name)
                 == (kind, symbol), "import")
            print(section, hex(addr), symbol)
    records, files = {}, {}
    for va, start, end, sites, builds in [
        (FIRST, 0x1beb080, 0x1bf03eb, [0x1bebdc8, 0x1becdcc], "ab"),
        (SECOND, 0x3274e70, 0x327a352, [0x3275723, 0x3276c53], "cd"),
    ]:
        need(start+t.fde_extent(start) == end, "caller extent")
        hits = [i.address for i in md.disasm(t.read(start, end-start), start)
                if i.mnemonic == "call" and i.op_str == hex(va)]
        need(hits == sites, "xref")
        for addr in hits:
            print("xref", hex(start), hex(addr), hex(va), t.read(addr-12, 17).hex())
        sym, a, left = build(root/builds[0])
        other, b, right = build(root/builds[1])
        need(sym == other, "same instantiation")
        row, bound, dest = compare(t, node, md, va, sym, a, b)
        data(t, ptr, va, dest)
        field_arms(t, md, va)
        for unit in (a, b):
            constant, = {name(r) for r, target in zip(unit[1], dest, strict=True)
                         if target == 0x459718}
            with unit[2].open("rb") as fd:
                obj = ELFFile(fd)
                value, = obj.get_section_by_name(".symtab").get_symbol_by_name(constant)
                offset = value["st_value"]
                need(obj.get_section(value["st_shndx"]).data()[offset:offset+8] ==
                     struct.pack("<d", 60.0), "compiled guard")
        print("guard 0x459718 f64 60.0, both builds")
        records[hex(va)] = row
        files[f"{va:x}.bin"] = a[0]
        helpers(t, left, right, bound, va)
    files["records.json"] = (json.dumps(records, indent=2, sort_keys=True)+"\n").encode()
    for filename, content in files.items():
        if write:
            (HERE/filename).write_bytes(content)
        saved = (HERE/filename).read_bytes()
        if filename == "records.json":
            need(stable(saved) == stable(content), filename)
        else:
            need(saved == content, filename)
        print(filename, elf.sha(saved))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
