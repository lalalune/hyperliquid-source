"""Follow the compiler and #115 edges separately, starting at the two vote iterators."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import struct
import sys

from build import HERE, MODES, ROOT, SEED

sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw

ROOTS = ((0x26707F0, 0x1CF7452), (0x364FDA0, 0x356F382))
TT = 0x11DE
TABLES = ((0xFB, 0, 113), (0x2DF, 452, 18), (0x53D, 524, 6))
OPEN = {0x4D5: "outcome", 0x11EE: "key-drop", 0x11FB: "value-drop", 0x1B6A: "value-drop"}
check = uw.require


def dest(code, base, pos):
    return base + pos + 4 + struct.unpack_from("<i", code, pos)[0]


def section(img, name):
    h = img.secs[name]
    return img.data[h["offset"]:h["offset"] + h["size"]]


def imports(img):
    symbols = list(img._symtab(".dynsym", ".dynstr"))
    result = {}
    for name in (".rela.dyn", ".rela.plt"):
        for at, info, add in struct.iter_unpack("<QQq", section(img, name)):
            kind = info & 0xffffffff
            if kind in (6, 7):
                check(add == 0 and at not in result, "import slot")
                result[at] = (kind, symbols[info >> 32][0])
    return result


class Unit:
    def __init__(self, directory):
        self.functions = defaultdict(list)
        self.data = defaultdict(list)
        roots = []
        for path in sorted(directory.glob("vga_probe.*.rcgu.o")):
            obj = uw.Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                item = (obj, sec, off, size)
                for name in names:
                    self.functions[name].append(item)
                if any("DedupSortedIter" in n and "4next" in n for n in names) and size == 7036:
                    roots.append(item)
            for name, _, sec, off, size in obj.syms:
                if sec and obj.text(name):
                    self.data[obj.text(name)].append((obj, sec, off, size))
        self.root, = roots
        body, fields = self.root[0].body(*self.root[1:])
        check(body == (HERE.parent / SEED / "candidate.bin").read_bytes(), "parent compiler bytes")
        check(len(fields) == 57 and sum(w for _, w in fields) == 228, "parent fields")

    def callee(self, symbol):
        item, = self.functions[symbol]
        return item

    def location(self, symbol):
        (obj, sec, pos, size), = self.data[symbol]
        check(size == 24, "Location size")
        kind, j, add = obj.relocations(sec)[pos]
        check((kind, add) == (1, 0), "Location path relocation")
        _, _, index, start, width = obj.syms[j]
        length, line, col = struct.unpack_from("<QII", obj.section(sec), pos + 8)
        check(index != 0 and 0 < length <= width, "Location path")
        return obj.section(index)[start:start + length], line, col


def parts(item):
    obj, sec, off, size = item
    body, fields = obj.body(sec, off, size)
    links = {pos - off: r for pos, r in obj.relocations(sec).items() if off <= pos < off + size}
    check(fields == tuple((p, 4) for p in sorted(links)), "relocation widths")
    check(all(body[p:p+4] == bytes(4) for p in links), "populated object field")
    return body, fields, links


def comparison(img, item, addr):
    obj, sec, off, size = item
    frame = img.frame(addr)
    body, fields, links = parts(item)
    if frame["range"] != size:
        return None
    native = img.body(addr, size)
    mask = {p + j for p in links for j in range(4)}
    diff = [i for i in range(size) if i not in mask and body[i] != native[i]]
    check(not uw.differences(obj.frame(sec, off), frame), f"unwind {addr:#x}")
    check(obj.relaxed(sec, off, body, native), "unexpected relaxation")
    return diff


def switches(img, item, start, code, tables=TABLES):
    obj, sec, off, _ = item
    seen = []
    indexes = set()
    for field, base, count in tables:
        kind, j, add = obj.relocations(sec)[off + field]
        _, _, table, origin, _ = obj.syms[j]
        check(kind == 2 and origin + add + 4 == base, "table displacement")
        indexes.add(table)
        address = dest(code, start, field)
        for i in range(count):
            position = base + 4 * i
            ty, sym, value = obj.relocations(table)[position]
            _, _, block_section, block_start, _ = obj.syms[sym]
            check(ty == 2 and block_section == sec, "switch reference")
            # The relocation is relative to the entry. The CPU adds the table base.
            entry = block_start + value - 4 * i - off
            pos = img._offset(".rodata", address + 4 * i)
            expected = address + struct.unpack_from("<i", img.data, pos)[0] - start
            check(0 <= entry < len(code) and entry == expected, f"switch {start:#x} {field} {i}")
            seen.append(entry)
    table, = indexes
    size = sum(n for _, _, n in tables)
    check(obj.section(table) == bytes(size * 4) and len(obj.relocations(table)) == size, "table size")
    if tables == TABLES:
        check(seen[36] == 0x7EA and seen[89] == 0x298, "vector and TT arms")
    return seen


def nested_fields(img, unit, item, addr, dynamic):
    body, _, fields = parts(item)
    code = img.body(addr, len(body))
    counts = Counter()
    for i, (kind, j, add) in fields.items():
        symbol = item[0].symbol(j)
        target = dest(code, addr, i)
        check(add == -4, "iterator addend")
        if kind == 9 and symbol == "bcmp":
            check(dynamic[target] == (6, symbol), "comparison import")
            counts["bcmp"] += 1
        elif kind == 9:
            check(symbol.endswith("6option13unwrap_failed") and img.slots[target] == "0x1680c10",
                  "unwrap failure")
            counts["unwrap"] += 1
        else:
            check(kind == 2, "iterator field type")
            pos = img._offset(".data.rel.ro", target)
            n, line, col = struct.unpack_from("<QII", img.data, pos + 8)
            at = img._offset(".rodata", int(img.slots[target], 16))
            check(unit.location(symbol) == (img.data[at:at+n], line, col), "navigation Location")
            counts["location"] += 1
    return counts


def side_edges(img, dynamic, unit, item, addr, i, mapped):
    # The validator comparison calls the same OutcomeDeployOperation
    # comparison as the parent. The row drop calls both of its drops.
    code = img.body(addr, item[3])
    if i in (0xAC9, 0xAE2, 0x1800, 0x18F8):
        nested_fields(img, unit, item, addr, dynamic)
        return
    if i == 0x28F:
        switches(img, item, addr, code, ((0x3E, 0, 7),))
        shared = {0x107: 0x4D5}
    else:
        check(i == 0x1B52, "unexpected callee")
        shared = {8: 0x11EE, 30: 0x11FB, 48: 0x1B6A, 56: 0x1B72, 62: 0x1B5A}
    _, _, links = parts(item)
    for pos, (kind, symbol, add) in links.items():
        if i == 0x28F and pos == 0x3E:
            continue
        target = dest(code, addr, pos)
        name = item[0].symbol(symbol)
        if i == 0x28F and pos in (0x70, 0x96):
            check((kind, name, add) == (9, "bcmp", -4) and dynamic[target] == (6, name), "validator import")
        else:
            parent = shared[pos]
            check((kind, name, add, target) == mapped[parent], "shared callee")
    check(all(pos in links for pos in shared), "missing cleanup edge")


def dispatch(code, entries):
    # Traverse direct successors of each outer arm until the shared
    # match/mismatch exits. A call returns to its fallthrough instruction.
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {row.address: row for row in md.disasm(code, 0)}
    owners = []
    for number, entry in enumerate(entries[:113]):
        todo, visited = [entry], set()
        while todo:
            pc = todo.pop()
            if pc in visited or pc in (0x11EA, 0x1B1B):
                continue
            visited.add(pc)
            op = ins[pc]
            if op.mnemonic.startswith("j") and op.operands[0].type == capstone.CS_OP_IMM:
                todo.append(op.operands[0].imm)
            if op.mnemonic not in ("jmp", "ret", "ud2"):
                todo.append(pc + op.size)
        if TT - 1 in visited:
            check(0x11C7 in visited, "other TT map")
            owners.append(number)
    check(owners == [89], "direct switch path to TT")
    for pc, args in ((0x11BE, "rdi, [rsp + 0x38]"), (0x11C3, "rsi, [r14 + 0x38]"),
                     (0x11D4, "rdi, [rsp + 0x58]"), (0x11D9, "rsi, [r14 + 0x58]")):
        check(ins[pc].mnemonic == "lea" and ins[pc].op_str == args, "TT map arguments")


def controls(img, unit, start):
    # Mutations are confined to the in-memory compiler relocation records.
    item = unit.root
    obj, sec, off, size = item
    code = img.body(start, size)
    field = obj.relocations(sec)[off + 0xFB]
    table = obj.syms[field[1]][2]
    entries = obj.relocations(table)
    count = 0
    for pos in entries:
        kind, j, add = entries[pos]
        entries[pos] = (kind, j, add + 1)
        try:
            switches(img, item, start, code)
        except ValueError as exc:
            check(str(exc).startswith("switch "), "wrong switch failure")
            count += 1
        finally:
            entries[pos] = (kind, j, add)
    check(count == 137, "missed table mutation")
    # Route the scalar site to the neighbouring string-key comparator.
    links = obj.relocations(sec)
    alternate = unit.callee(obj.symbol(links[off + 0x11C8][1]))
    check(comparison(img, alternate, dest(code, start, TT)) is None, "crossed TT edge")
    print(hex(start), count, "bad switch addends rejected, crossed TT edge rejected")


def audit(img, dynamic, unit, start, caller, mode, lines):
    item = unit.root
    code = img.body(start, 7036)
    call = img.body(caller, 5)
    check(call[0] == 0xe8 and dest(call, caller, 1) == start, "bulk push caller")
    diff = comparison(img, item, start)
    check(len(diff) == 26 and all(0x810 <= pos < 0x8B6 for pos in diff), "parent differences")
    entries = switches(img, item, start, code)
    _, _, links = parts(item)
    if mode == "scalar":
        dispatch(code, entries)
    mapped = {i: (k, item[0].symbol(j), a, dest(code, start, i)) for i, (k, j, a) in links.items()}
    maps, direct, inner, mismatches, fields = {}, {}, {}, {}, {}
    sites = 0
    first_raw, inner_raw = {}, {}
    for i, (kind, j, add) in sorted(links.items()):
        symbol = item[0].symbol(j)
        address = dest(code, start, i)
        if kind == 2:
            check(i in {f for f, _, _ in TABLES}, "unaccounted table")
            continue
        check(add == -4, "parent addend")
        if kind == 9:
            if symbol.endswith("panic_in_cleanup"):
                check(img.slots[address] == "0x1680cab", "panic destination")
            else:
                check(symbol in {"memcpy", "memmove", "bcmp"} and dynamic[address] == (6, symbol),
                      "parent import")
            continue
        check(kind == 4 and code[i - 1] == 0xe8, "expected direct call")
        if symbol == "_Unwind_Resume":
            pos = img._offset(".plt", address)
            check(img.data[pos:pos + 2] == b"\xff\x25", "resume trampoline")
            check(dynamic[dest(img.data, address - pos, pos + 2)] == (7, symbol), "resume import")
            continue

        callee = unit.callee(symbol)
        length = img.frame(address)["range"]
        first = comparison(img, callee, address)
        is_map = "L1Map" in symbol and "PartialEq" in symbol
        detail = "-"
        if first is None:
            mismatches[i] = (address, length, callee[3])
            if mode != "original" or not is_map:
                check(i in OPEN, "unexpected unmatched helper")
                detail = OPEN[i]
        else:
            check(not first, "fixed callee mismatch")
            sites += 1
            direct[address] = length
            first_raw[address] = sum(x == y for x, y in zip(parts(callee)[0], img.body(address, length)))
        if is_map:
            maps[i] = address
            if mode == "original":
                check(first is None, "original unexpectedly matches")
                continue
            check(first == [], "map equality")
            data, _, edges = parts(callee)
            (pos, (ty, target, adjustment)), = edges.items()
            label = callee[0].symbol(target)
            check((ty, adjustment, data[pos-1]) == (4, -4, 0xe8) and "6l1_map5equal" in label,
                  "iterator edge")
            child = unit.callee(label)
            pointer = dest(img.body(address, length), address, pos)
            second = comparison(img, child, pointer)
            need_diff = 161 if mode == "iterator" and i == TT else 0
            check(second is not None and len(second) == need_diff, "iterator body")
            if i == TT:
                check(pointer == (0x26C01B0 if start == ROOTS[0][0] else 0x4537AC0), "scalar comparison")
                length_offset = 0x272 if mode == "iterator" else 0x21A
                check(struct.unpack_from("<I", parts(child)[0], 0xAF)[0] == length_offset, "node length")
            fields[pointer] = nested_fields(img, unit, child, pointer, dynamic)
            inner[pointer] = child[3]
            inner_raw[pointer] = sum(x == y for x, y in zip(parts(child)[0], img.body(pointer, child[3])))
            detail = f"map +{pos:#x} -> {pointer:#x} ({child[3]})"
        elif first == [] and mode == "scalar":
            side_edges(img, dynamic, unit, callee, address, i, mapped)
        if mode == "scalar":
            lines.append(f"{start:#x}\t{i:#x}\t{address:#x}\t{length}\t{callee[3]}\t"
                         f"{'range' if first is None else 'equal'}\t{detail}")
    check(len(set(maps.values())) == len(maps) == 13 and TT in maps, "map calls")
    if mode == "original":
        print(mode, hex(start), "same parent, 26 fixed differences, matched call sites", sites)
        check(sites == 6 and len(mismatches) == 17, "original call count")
        return
    check(sites == 19 and len(direct) == 18 and set(mismatches) == set(OPEN), "direct calls")
    check(len(inner) == 11 and sum(inner.values()) == 19673, "iterator copies")
    check(maps[TT] == (0x2E39550 if start == ROOTS[0][0] else 0x3D23030), "TT.s")
    if mode == "scalar":
        raw = (sum(x == y for x, y in zip(parts(item)[0], code)), sum(first_raw.values()), sum(inner_raw.values()))
        check(raw == ((6804, 6451, 19281) if start == ROOTS[0][0] else (6805, 6464, 19281)), "raw counts")
        print(hex(start), "raw parent/direct/inner", raw)
    totals = sum(fields.values(), Counter())
    check(totals == Counter(bcmp=10, location=44, unwrap=44), "iterator operands")
    print(mode, hex(start), "switches", len(entries), "matched call sites", sites,
          "distinct direct", len(direct), sum(direct.values()), "bytes",
          "iterator bodies", len(inner), sum(inner.values()), "bytes",
          "iterator fields", sorted(totals.items()), "TT fixed differences", 161 if mode == "iterator" else 0)


def report(path):
    img = uw.load_target()
    dyn = imports(img)
    lines = ["root\tfield\tdestination\ttarget_size\tprobe_size\tfixed_code_and_unwind\tdetail"]
    for mode in MODES:
        unit = Unit(path / mode / "target/release/deps")
        for start, caller in ROOTS:
            audit(img, dyn, unit, start, caller, mode, lines)
            if mode == "scalar":
                controls(img, unit, start)
    return ("\n".join(lines) + "\n").encode()


def check_manifest():
    names = ("README.md", "audit.py", "build.py", "edges.tsv", "offline.log")
    text = "".join(f"{sha256((HERE / n).read_bytes()).hexdigest()}  {n}\n" for n in names)
    check((HERE / "MANIFEST.sha256").read_bytes() == text.encode(), "vote map manifest")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builds", type=Path)
    args = parser.parse_args()
    check_manifest()
    check(report(args.builds) == (HERE / "edges.tsv").read_bytes(), "call records")
    print("46 call-site records verified. Both parents remain partial.")
