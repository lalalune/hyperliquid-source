"""RE-007 #3916. Compare node #115 ReferenceOracle any_inner and jump tables."""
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
VA = 0x1b258c0
TABLE = 0x56f7d8
# Per-use addresses. Table references point at the start of each subtable.
DEST = (
    0x641ccb0, 0x56f7d8, 0x64e40f8, 0x56fb5c, 0x641f9b0, 0x56fba4, 0x64e4100, 0x56ff70,
    0x1bf2220, 0x56ff28, 0x251dc50, 0x64dfca8, 0x251dda0, 0x251cda0, 0x56ff70, 0x56ff70,
    0x19b9fe0, 0x19ccaf0, 0x1c0c170, 0x1b43630, 0x64df4a0, 0x2471a30, 0x1bf2220, 0x641f360,
    0x641ce90, 0x17fbb40, 0x641ccb0, 0x1868330, 0x19b9fe0, 0x5cb9cd, 0x24a7c50, 0x4325c4,
    0x18be120, 0x251bbf0, 0x64df508, 0x641f360, 0x641ce90, 0x17fbb40, 0x641ccb0, 0x64dfca8,
    0x251b470, 0x189f500, 0x5cb9d0, 0x24a7c50, 0x4325c4, 0x18be120, 0x1c0c170, 0x247a6c0,
    0x641f360, 0x641ce90, 0x17fbb40, 0x64df4a0, 0x2471a30, 0x64df4a0, 0x2475b90, 0x64df4a0,
    0x247a6c0, 0x247ce70, 0x24fb480, 0x64df4a0, 0x251eff0, 0x5cb9d3, 0x24a7c50, 0x4325c4,
    0x18be120, 0x18a9250, 0x247ce70, 0x64df4a0, 0x247ce70, 0x24fb480, 0x64df4a0, 0x24fb480,
    0x64df4a0, 0x251b470, 0x641ccb0, 0x641f9f8, 0x64df520, 0x1b43630, 0x2475b90, 0x18a7b40,
    0x64df508, 0x64df4a0, 0x641ccb0, 0x5cb9cd, 0x24a7c50, 0x43351a, 0x18be120, 0x5cb9d3,
    0x24a7c50, 0x43351a, 0x18be120, 0x5cb9d0, 0x24a7c50, 0x43351a, 0x18be120, 0x459efc,
    0x24a7c50, 0x43351a, 0x18be120, 0x641f9b0, 0x64df848, 0x641f9f8, 0x64df848, 0x641f9c8,
    0x64df848, 0x641f9b0, 0x64df520, 0x641f9f8, 0x641f9f8, 0x64df520, 0x641f9c8, 0x64df848,
    0x641f9c8, 0x64df520, 0x641f9b0, 0x64df520, 0x641f9c8, 0x64df520, 0x641f9e0, 0x64df848,
    0x18a7b40, 0x18845d0, 0x18845d0, 0x18aa6a0, 0x18a9250, 0x64df4a0, 0x18991a0, 0x18a9250,
    0x18845d0, 0x64df4c0, 0x64df4a0, 0x63f0a50, 0x189f500, 0x18991a0, 0x64df4c0, 0x189f500,
    0x189f500, 0x64df4c0, 0x18a7b10, 0x18aa6a0, 0x18a9250, 0x18991a0, 0x63f0a50, 0x64df4c0,
)
GOT = {
    0x64e40f8: 0x3480ac0, 0x64e4100: 0x341e7d0, 0x64dfca8: 0x16815e0,
    0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df848: 0x1681e40,
    0x64df4c0: 0x1680cab,
}
HELPERS = (2, 6, 8, 10, 12, 13, 16, 17, 18, 19, 21, 25, 27, 30, 32, 33, 40,
           41, 47, 54, 57, 58, 60, 65, 79, 121, 123, 126, 138)
ADDS = {3: 896, 5: 968, 7: 1940, 9: 1868, 14: 1940, 15: 1940}


def name(row):
    return row["symbol"].removeprefix(".text.")


def build(root):
    units = {}
    for pattern in ("probe.probe.*rcgu.o", "probe.alt_state_decode-*rcgu.o"):
        for p in sorted(root.glob(pattern)):
            for sym, (code, fields) in elf.functions(p.read_bytes()).items():
                units.setdefault(sym, []).append((code, fields, p))
    sym, = [s for s, copies in units.items() if "9any_inner" in s and
            any("ReferenceOracle$GT$..deserialize..__Visitor" in name(r)
                and "9visit_seq" in name(r) for r in copies[0][1])]
    (code, fields, obj), = units[sym]
    helpers = {}
    for i in HELPERS:
        copies = units[name(fields[i])]
        choices = [c for c in copies if c[2] == obj] or copies
        need(all(c[:2] == choices[0][:2] for c in choices), "ambiguous " + str(i))
        helpers[i] = choices[0][:2]
    (drop,) = units[name(fields[79])]
    need(name(fields[79]) == name(fields[120]) and
         [fields[i]["offset"] for i in (79, 120)] == [0x1f67, 0x23d8], "drop calls")
    return sym, code, fields, obj, helpers, drop[2]


def place(body, rows):
    linked, seen = bytearray(body), {}
    for i, (r, dest) in enumerate(zip(rows, DEST, strict=True)):
        j = r["offset"]
        symbol = name(r)
        kind = 9 if dest in GOT or dest == 0x64df508 else 4 if (
            0x1400000 <= dest <= 0x63f0a50 and dest != 0x24a7c50) else 2
        addend = ADDS.get(i, -4)
        need((r["width"], r["kind"], r["addend"], body[j:j+4]) ==
             (4, kind, addend, bytes(4)), "RELA " + str(i))
        base = dest - 4 - addend
        need(seen.setdefault(symbol, base) == base, "inconsistent symbol")
        struct.pack_into("<i", linked, j, base + addend - VA - j)
    need(len(seen) == len(set(seen.values())) == 50, "binding cardinality")
    return bytes(linked)


def tables(t, path, sym, label, starts):
    with path.open("rb") as f:
        obj = ELFFile(f)
        section = obj.get_section_by_name(label)
        need(section.data() == bytes(1964), "empty jump table operands")
        tab = obj.get_section_by_name(".symtab")
        rel = list(obj.get_section_by_name(".rela"+label).iter_relocations())
        need(len(rel) == 491, "dispatch count")
        result = bytearray(1964)
        for start, end in ((0,225), (225,243), (243,468), (468,486), (486,491)):
            targets = []
            for i in range(start, end):
                r = rel[i]
                section = tab.get_symbol(r["r_info_sym"])["st_shndx"]
                need(obj.get_section(section).name == ".text."+sym and
                     (r["r_offset"], r["r_info_type"]) == (4*i, 2), "jump target")
                target = VA + r["r_addend"] - 4*(i-start)
                need(target in starts, "jump boundary")
                targets.append(target)
                struct.pack_into("<i", result, 4*i, VA+r["r_addend"]-TABLE-4*i)
            print("subtable", hex(TABLE+4*start), end-start, "entries", len(set(targets)), "targets")
        raw = elf.rodata(t, TABLE, len(result))
        need(result == raw, "table placement")
        return raw


def data(t, fields):
    read = lambda va, n: elf.rodata(t, va, n)
    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", read(sec["addr"], sec["size"])) if k == 8}
    for a, b in {**GOT, 0x641ccb0: 0x5c8728, 0x641f360: 0x5cb9d6, 0x641cea8: 0x5c4f180}.items():
        need(ptr[a] == b, "RELATIVE")
        print("RELATIVE", hex(a), hex(b))
    for i in (2, 6):
        need("7any_num" in name(fields[i]) and "ReadRefReader" in name(fields[i]), "numeric visitor")
    for va, text in ((0x5c8728, b"failed to fill whole buffer"), (0x5cb9cd, b"ktmutlroc"),
                     (0x5cb9d6, b"struct ReferenceOracle with 4 elements"), (0x459efc, b"pxdg"),
                     (0x4325c4, b"\x0fmissing field `"), (0x43351a, b"\x11duplicate field `")):
        need(read(va, len(text)) == text, "literal")
        print(hex(va), text)
    need(read(0x641ce90, 24) == struct.pack("<QQQ", 0, 16, 8), "Expected vtable")
    for va, line, column in ((0x641f9b0,621,17), (0x641f9c8,569,17),
                             (0x641f9e0,574,61), (0x641f9f8,588,17)):
        need(ptr[va] == 0x43ca47 and read(va,24) == struct.pack("<QQII",0,61,line,column)
             and read(0x43ca47,61).endswith(b"rmp-serde/src/decode.rs"), "location")
        print(hex(va), "decode.rs", line, column)
    with elf.TARGET.open("rb") as f:
        node = ELFFile(f)
        for section, slot, kind, symbol in ((".rela.dyn",0x64df508,6,"memcpy"),
                                             (".rela.plt",0x64ee178,7,"_Unwind_Resume")):
            rel, = [r for r in node.get_section_by_name(section).iter_relocations() if r["r_offset"] == slot]
            need((rel["r_info_type"], node.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name)
                 == (kind, symbol), "import")
            print(section, hex(slot), symbol)


def stable_aliases(raw):
    table = {}
    def ident(m):
        return "#" + str(table.setdefault(m.group(), len(table))) + "#"
    def backrefs(symbol):
        if "7any_num" not in symbol:
            return symbol
        # Rust v0 offsets count from the byte just after _R. The first
        # crate's disambiguator length also moves the later references.
        prefix = re.search(r"NtCs[A-Za-z0-9]+_16alt_state_decode", symbol).start() - 2
        refs = [3, prefix, prefix + 2]
        alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        def check_ref(m):
            offset = 0
            for digit in m[1]:
                offset = 62 * offset + alphabet.index(digit)
            need(refs and offset + 1 == refs.pop(0), "v0 backreference")
            return "B@_"
        result = re.sub(r"Cs[A-Za-z0-9]+_|B([0-9a-zA-Z]+)_",
                        lambda m: check_ref(m) if m[1] else m.group(), symbol)
        need(not refs, "v0 reference count")
        return result
    def visit(x):
        if isinstance(x, list):
            return [visit(v) for v in x]
        if isinstance(x, dict):
            return {k: re.sub(r"17h[0-9a-f]{16}E|anon\.[0-9a-f]{32}\.\d+|\.llvm\.\d+|Cs[A-Za-z0-9]+_(?=16alt_state_decode|9rmp_serde|10serde_core)", ident, backrefs(v))
                    if k == "symbol" else visit(v) for k, v in x.items()}
        return x
    return visit(json.loads(raw))


def main(root, write):
    t, node = elf.Target(), uw.load_target()
    print("node #115", elf.TARGET_SHA256, "python", sys.version.split()[0],
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    caller = 0x1b2a7f0
    need(caller+t.fde_extent(caller) == 0x1b2dc0a, "Oracle caller")
    sites = [i.address for i in md.disasm(t.read(caller, t.fde_extent(caller)), caller)
             if i.mnemonic == "call" and i.op_str == hex(VA)]
    need(sites == [0x1b2acaf, 0x1b2c0d4], "two caller sites")
    for site in sites:
        print("caller", hex(site), t.read(site-27, 32).hex())
    sym, body, rel, path, helpers, drop_obj = build(root/"a")
    other, repeated, rows, again, controls, repeat_obj = build(root/"b")
    need((sym, body, rel, helpers) == (other, repeated, rows, controls), "repeat")
    raw = t.read(VA, t.fde_extent(VA))
    placed = place(body, rel)
    need(len(raw) == 9885 and placed == raw, "placed text")
    stats = elf.bp.compare(body, raw, elf.strip(rel))
    need(stats["relocation_qualified"] and stats["raw_equal_bytes"] == 9341, "text")
    print(hex(VA), len(body), "raw", stats["raw_equal_bytes"], "outside",
          stats["equal_non_relocation_bytes"], "RELA", Counter(r["kind"] for r in rel))
    print("source", body.hex())
    print("target", raw.hex())
    obj, dst = frame(path, sym), node.frame(VA)
    need(obj == frame(again, sym), "repeat frame")
    print("FDE", hex(dst["fde"]), "LSDA", hex(dst["lsda_va"]))
    for key in ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters"):
        need(obj[key] == dst[key], key)
        print(key, obj[key].hex() if isinstance(obj[key], bytes) else obj[key])
    starts = {i.address for i in md.disasm(body, VA)}
    table = tables(t, path, sym, name(rel[1]), starts)
    need(table == tables(t, again, sym, name(rows[1]), starts), "repeated dispatch")
    print("table", hex(TABLE), table.hex())
    data(t, rel)
    bound = {name(r): dest-4-r["addend"] for r, dest in zip(rel, DEST, strict=True)}
    alternate, shared = [], 0
    for i, (child, fields) in helpers.items():
        addr = GOT.get(DEST[i], DEST[i])
        captured = t.read(addr, t.fde_extent(addr))
        result = elf.bp.compare(child, captured, elf.strip(fields))
        diffs = result["non_relocation_difference_offsets"]
        need(len(diffs) == (14 if i == 21 else 0), "helper " + str(i))
        print("helper", i, hex(addr), len(child), result["raw_equal_bytes"], len(fields), diffs)
        print("source", child.hex())
        print("target", captured.hex())
        if not diffs:
            for r in elf.resolve(fields, captured, addr):
                if name(r) in bound:
                    if int(r["resolved"], 16) != bound[name(r)]:
                        need((i, bound[name(r)], int(r["resolved"], 16)) ==
                             (19, 0x18a7b10, 0x1889800), "shared callee")
                        alternate.append(r["offset"])
                    else:
                        shared += 1
                    print("shared", hex(addr), hex(r["offset"]), r["resolved"])
    need(shared == 210 and alternate == [0x1a3, 0x403, 0x7db, 0x7ed], "shared sites")
    child, fields = helpers[138]
    addr = 0x1889800
    captured = t.read(addr, t.fde_extent(addr))
    result = elf.bp.compare(child, captured, elf.strip(fields))
    need(result["relocation_qualified"], "alternate cleanup")
    destinations = [int(r["resolved"], 16) for r in elf.resolve(fields, captured, addr)]
    need(destinations == [0x2471a30, 0x64df4a0], "alternate destinations")
    print("alternate", hex(addr), captured.hex(), "shared", shared, "alternate sites", alternate)
    for i in range(len(rel)):
        changed = [dict(r) for r in rel]
        changed[i]["addend"] += 1
        try:
            place(body, changed)
        except ValueError as exc:
            need(str(exc) == "RELA " + str(i), "wrong rejection")
        else:
            raise ValueError("changed addend")
    print("rejected", len(rel), "modified addends")
    mask = {j for r in rel for j in range(r["offset"], r["offset"]+4)}
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        need(bad != placed and (i in mask or bad[i] != body[i]), "text mutation")
    for i in range(len(table)):
        bad = bytearray(table)
        bad[i] ^= 1
        need(table != bad, "table mutation")
    for delta in (-1, 1):
        need(t.read(VA+delta, len(raw)) != placed, "shift")
    print("rejected", len(raw)-len(mask), "outside", len(mask), "inside, 1964 table flips and both shifts")
    drop = 0x18a7b40
    drop_sym = name(rel[79])
    code, fields = helpers[79]
    twin = Path("research/work-items/RE-007-risk-reference-oracle-json-drop/drop.bin")
    need(code == twin.read_bytes(), "same pre-link cleanup")
    captured = t.read(drop, t.fde_extent(drop))
    drop_stats = elf.bp.compare(code, captured, elf.strip(fields))
    need(drop_stats["relocation_qualified"] and len(captured) == 544, "drop")
    targets = (0x247ce70, 0x24fb480, 0x64df4a0, 0x64df4a0, 0x2441210,
               0x64df4a0, 0x24500a0, 0x2471a30, 0x64df4a0, 0x64df4a0,
               0x18a9250, 0x18aa6a0, 0x18a7b10, 0x63f0a50, 0x64df4c0)
    linked = bytearray(code)
    for r, destination in zip(fields, targets, strict=True):
        j = r["offset"]
        need((r["width"], r["kind"], r["addend"], code[j:j+4]) ==
             (4, 9 if destination in GOT else 4, -4, bytes(4)), "drop field")
        struct.pack_into("<i", linked, j, destination - 4 - drop - j)
    need(linked == captured, "placed cleanup")
    for delta in (-1, 1):
        need(linked != t.read(drop+delta, len(code)), "drop boundary")
    drop_frame = frame(drop_obj, drop_sym)
    dst = node.frame(drop)
    need(drop_frame == frame(repeat_obj, drop_sym), "repeated cleanup frame")
    print("cleanup", hex(drop), "FDE", hex(dst["fde"]), "LSDA", hex(dst["lsda_va"]))
    for key in ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters"):
        need(drop_frame[key] == dst[key], "cleanup " + key)
        print(key, drop_frame[key].hex() if isinstance(drop_frame[key], bytes) else drop_frame[key])
    drop_row = dict(start=drop, end=drop+len(code), target="node115", sha256=elf.TARGET_SHA256,
                    symbol=drop_sym, relocations=elf.resolve(fields, captured, drop),
                    source_body_sha256=elf.sha(code), target_body_sha256=elf.sha(captured), **drop_stats)
    row = dict(start=VA, end=VA+len(body), target="node115", sha256=elf.TARGET_SHA256,
               symbol=sym, relocations=elf.resolve(rel, raw, VA), source_body_sha256=elf.sha(body),
               target_body_sha256=elf.sha(raw), **stats)
    record = (json.dumps({hex(VA): row, hex(drop): drop_row}, indent=2, sort_keys=True)+"\n").encode()
    for filename, data_bytes in [("decoder.bin", body), ("records.json", record)]:
        if write:
            (HERE/filename).write_bytes(data_bytes)
        saved = (HERE/filename).read_bytes()
        if filename == "records.json":
            need(stable_aliases(saved) == stable_aliases(data_bytes), filename)
        else:
            need(saved == data_bytes, filename)
        print(filename, elf.sha(saved))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
