"""RE-007 #3916. Static SpotClearinghouse MessagePack readers, Linux x86-64 #115."""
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
FIRST, SECOND = 0x197a6c0, 0x31b5450
TABLE = {FIRST: 0x4f0734, SECOND: 0x6cdfb8}
DROP = {FIRST: 0x18a7e30, SECOND: 0x30306c0}
GOT = {
    0x64e3040: 0x3498030, 0x64e3048: 0x33f2fe0, 0x64dfca8: 0x16815e0,
    0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df848: 0x1681e40,
    0x64df4c0: 0x1680cab,
}
KEYS = (b"meta", b"user_states", b"daily_exchange_scaled_and_raw_vlms", b"token_to_genesis",
        b"token_to_max_supply", b"token_fees_collected", b"native_token",
        b"spot_dusting_opted_out_users", b"evm_transfer_escrows", b"eec", b"eebl",
        b"token_to_pending_evm_contract", b"pmr", b"soh")


def name(r):
    return r["symbol"].removeprefix(".text.")


def build(root):
    units = {}
    for pattern in ("probe.probe.*rcgu.o", "probe.state.*rcgu.o"):
        for path in sorted(root.glob(pattern)):
            for sym, (code, fields) in elf.functions(path.read_bytes()).items():
                units.setdefault(sym, []).append((code, fields, path))
    reader, = [s for s, copies in units.items() if "9any_inner" in s and
               any("SpotClearinghouse$GT$..deserialize..__Visitor" in name(r)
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
        need(len(rel) == 483 and obj.get_section_by_name(label).data() == bytes(1932), "table")
        result = bytearray(1932)
        for start, end in ((0, 225), (225, 243), (243, 468), (468, 483)):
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
                need(len(set(targets)) == 15, "field arms")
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
        addend = {3: 896, 20: 968, 22: 1868}.get(i, -4) if va in TABLE else -4
        need((r["width"], r["kind"], r["addend"], body[j:j+4]) ==
             (4, kind, addend, bytes(4)), "RELA " + str(i))
        base = dest - 4 - addend
        need(seen.setdefault(name(r), base) == base, "symbol binding")
        struct.pack_into("<i", linked, j, base + addend - va - j)
    need(len(seen) == len(set(seen.values())) == (91 if va in TABLE else 28), "alias")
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


def data(t, ptr, va, dest):
    read = lambda a, n: elf.rodata(t, a, n)
    for addr, literal in [(ptr[dest[0]], b"failed to fill whole buffer"),
                          (ptr[dest[11]], b"struct SpotClearinghouse with 14 elements"),
                          (0x4325c4, b"\x0fmissing field `"), (0x43351a, b"\x11duplicate field `")]:
        need(read(addr, len(literal)) == literal, "literal")
        print(hex(addr), literal)
    need(read(dest[11], 16) == struct.pack("<QQ", 0, 41), "struct descriptor")
    fmt = dest[12]
    need(read(fmt, 24) == struct.pack("<QQQ", 0, 16, 8) and ptr[fmt+24] == 0x5c4f180, "Expected")
    print("vtable", hex(fmt), 16, 8, hex(ptr[fmt+24]))
    locations = [(621, 17), (569, 17), (574, 61), (588, 17)]
    for i, (line, col) in enumerate(locations):
        loc = dest[5]+24*i
        need(loc in dest and ptr[loc] == 0x43ca47 and
             read(loc, 24) == struct.pack("<QQII", 0, 61, line, col) and
             read(ptr[loc], 61).endswith(b"rmp-serde/src/decode.rs"), "location")
        print(hex(loc), line, col)
    for i, key in enumerate(KEYS):
        addr, = [a for a in set(dest) if a < 0x1400000 and read(a, len(key)) == key]
        need(dest.count(addr) == 1 + (i in (0, 1, 3, 4, 5, 7, 8, 11)), "key references")
        print(i, key, hex(addr), dest.count(addr))
    need(dest[2] == 0x64e3040 and dest[21] == 0x64e3048, "numeric slots")
    need(dest[15] == (0x18689f0 if va == FIRST else 0x2ff0360), "sequence visitor")
    need(dest[232] == DROP[va] and dest.count(DROP[va]) == 2, "cleanup calls")


def helpers(t, a, b, bound):
    shared = alternate = matched = 0
    need(len(a) == 60 and a.keys() == b.keys(), "direct definitions")
    for sym, (body, rows, _) in a.items():
        need((body, rows) == b[sym][:2], "helper repeat")
        va = GOT.get(bound[sym], bound[sym])
        raw = t.read(va, t.fde_extent(va))
        differences = None
        for r in rows:
            if r["kind"] == 22:
                need(va in (0x17fbf60, 0x2f802b0) and r["offset"] == 19 and
                     struct.unpack_from("<i", raw, 19)[0] == -1104, "TLS")
                r["relaxation"] = "gottpoff-ie-le"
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
                            alternate += 1
                            print("alternate", hex(va), hex(r["offset"]), hex(actual),
                                  hex(bound[name(r)]))
        print("helper", hex(va), len(body), len(raw), elf.sha(body), elf.sha(raw), differences)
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
        (FIRST, 0x1ac8460, 0x1ace15a, [0x1ac8ae3, 0x1ac92d2], "ab"),
        (SECOND, 0x332c430, 0x333208d, [0x332cd98, 0x332dc2e], "cd"),
    ]:
        need(start+t.fde_extent(start) == end, "caller extent")
        for child, count in ((va, 2), (DROP[va], 7)):
            hits = [i.address for i in md.disasm(t.read(start, end-start), start)
                    if i.mnemonic == "call" and i.op_str == hex(child)]
            need(len(hits) == count and (child != va or hits == sites), "xref")
            for addr in hits:
                print("xref", hex(start), hex(addr), hex(child), t.read(addr-12, 17).hex())
        sym, a, left = build(root/builds[0])
        other, b, right = build(root/builds[1])
        need(sym == other, "same instantiation")
        row, bound, dest = compare(t, node, md, va, sym, a, b)
        data(t, ptr, va, dest)
        records[hex(va)] = row
        files[f"{va:x}.bin"] = a[0]
        drop = name(a[1][232])
        need("drop_in_place$LT$state..spot_evm..SpotClearinghouse$GT$" in drop, "drop")
        if va == SECOND:
            addr = DROP[va]
            result, targets, _ = compare(t, node, md, addr, drop, left[drop], right[drop])
            for key in targets.keys() & bound.keys():
                need(targets[key] == bound[key], "cleanup shared symbol")
            print("shared drop symbols", len(targets.keys() & bound.keys()))
            records[hex(addr)] = result
            files[f"{addr:x}.bin"] = left[drop][0]
        helpers(t, left, right, bound)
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
