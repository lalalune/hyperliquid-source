"""RE-010 #3919. Static comparison of the question-registration caller."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = spec_from_file_location("event", HERE.parent / "RE-010-i3919-exchange-event-append/census.py")
event = module_from_spec(spec)
spec.loader.exec_module(event)
c, require = event.c, event.require
START, END = 0x2c5d0f0, 0x2c5d4ae
SLOTS = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df730: 0x1680e60,
         0x64df830: 0x1680c10, 0x64e7df8: 0x3c08a60, 0x64e7e00: 0x3c07ba0, 0x64df4c0: 0x1680cab,
         0x64efa28: 0x5cad7b0, 0x64df4a0: 0x635de30}
VEC = 0x2c8a810
NAMES = {START: "4exch6create17", event.PARTIAL: event.NAMES[event.PARTIAL],
         event.EVENT: event.NAMES[event.EVENT], VEC: "Vec$LT$exch..Record$GT$$GT$17"}
FIELDS = [
    (0x5c, 9, "validate", 0x64e7df8), (0x19d, 9, "apply", 0x64e7e00),
    (0x2cc, 4, "do_reserve_and_handle", 0x231e050),
    (0x36d, 4, "4exch7process17", 0x241a3c0),
    (0x399, 4, NAMES[event.PARTIAL], event.PARTIAL),
    (0x3a6, 4, NAMES[VEC], VEC), (0x3ae, *event.RESUME),
    (0x3b4, *event.PANIC), (0x3ba, *event.PANIC),
]


def build(directory, probe):
    # Resolve local section references as well as normal function symbols.
    names = {}

    def observe(elf, table, sym, sec):
        if not any(pattern in sym.name for pattern in NAMES.values()):
            return
        fields = {}
        for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
            ref = table.get_symbol(r["r_info_sym"])
            if ref["st_info"]["type"] == "STT_SECTION":
                require(not ref.name and not ref["st_value"], "section reference")
                fields[r["r_offset"]] = elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")
        names[sym.name] = fields

    functions, frames = event.build(directory, probe, NAMES, observe)
    for symbol, _, ops in functions.values():
        for i, (o, k, a, name) in enumerate(ops):
            if not name:
                ops[i] = o, k, a, names[symbol][o]
    return functions, frames


def check_copy(code):
    # Model the two actual sequences independently. Validate the entire
    # memory footprint, register effects and absence of intervening ops.
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RSP, X86_REG_XMM0, X86_REG_RAX
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    ins = list(engine.disasm(code, START + 0x1a9))
    require(len(ins) == 14 and sum(x.size for x in ins) == len(code), "14 complete moves")
    order = []
    for load, store in zip(ins[::2], ins[1::2]):
        dst, src = load.operands
        out, reg = store.operands
        require(src.type == out.type == X86_OP_MEM and dst.type == reg.type == X86_OP_REG, "moves")
        d = out.mem.disp
        width, tmp, read, write = ((8, X86_REG_RAX, "mov", "mov") if d == 96 else
                                   (16, X86_REG_XMM0, "movups", "movaps"))
        require(all(m.mem.base == X86_REG_RSP and not m.mem.index and not m.mem.segment
                    for m in (src, out)), "stack relative")
        require(src.mem.disp == d+0xb8 and dst.reg == reg.reg == tmp
                and dst.size == reg.size == src.size == out.size == width
                and (load.mnemonic, store.mnemonic) == (read, write), "move pair")
        order.append(d)
    require(sorted(order) == list(range(0, 104, 16)), "row coverage")
    return order


def caller(im, functions, rows):
    name, body, ops = functions[START]
    require(im.exact_fde(START) == (START, END) and len(body) == END-START, "caller extent")
    pos = im.offset(START)
    target = im.blob[pos:pos+len(body)]
    require(len(ops) == len(FIELDS), "call count")
    placed = bytearray(body)
    masks = []
    for (off, k, a, symbol), (o, kind, role, dest) in zip(ops, FIELDS, strict=True):
        require((off, k, a) == (o, kind, -4) and role in symbol, "call relocation")
        if dest in functions:
            require(symbol == functions[dest][0], "exact helper")
        require(body[o:o+4] == bytes(4), "unplaced operand")
        struct.pack_into("<i", placed, o, dest - START - o - 4)
        require(placed[o:o+4] == target[o:o+4], "bound operand")
        masks.append(dict(offset=o, width=4, kind=k, addend=a))
    # Count all differences, including those with the same net memory effects.
    diff = [i for i in range(len(target)) if placed[i] != target[i]]
    metrics = c.compare(body, target, masks)
    lo, hi = 0x1a9, 0x203
    require(diff and min(diff) >= lo and max(diff) < hi, "residual confined to row transfer")
    a, b = check_copy(body[lo:hi]), check_copy(target[lo:hi])
    require(a == sorted(a) and b == a[::-1], "opposite copy schedules")
    controls = 0
    for bad in (target[lo:hi-1], target[lo:hi]+b"\x90", target[lo:hi].replace(
            struct.pack("<I", 0x118), struct.pack("<I", 0x110), 1)):
        try:
            check_copy(bad)
        except (ValueError, AssertionError):
            controls += 1
    require(controls == 3, "copy mutation accepted")
    outside = [i for i in range(len(body)) if all(not o <= i < o+4 for o, *_ in ops)]
    copies = {"source": [], "target": []}
    for row in rows:
        if row["end"] - row["start"] != len(body):
            continue
        p = im.offset(row["start"])
        for label, code in [("source", body), ("target", target)]:
            if all(im.blob[p+i] == code[i] for i in outside):
                copies[label].append(row["start"])
    require(copies == {"source": [], "target": [START]}, "caller twin")
    print(hex(START), len(body), "raw", metrics["raw_equal_bytes"], "outside",
          metrics["equal_non_relocation_bytes"], "/", len(outside), "placed residual", len(diff))
    print("copy offsets", a, b, "rejected", controls, "copies", copies)
    return dict(symbol=name, source=body.hex(), target=target.hex(), placed=placed.hex(),
                metrics=metrics, differences=diff, relocations=ops, destinations=FIELDS,
                source_order=a, target_order=b, copies=copies)


def inspect(im, functions, frames):
    rows = c.eh_frame_records(im.blob)[1]
    data = caller(im, functions, rows)
    details = {}
    free = (9, "_rjem_sdallocx", 0x64df4a0)
    record = (4, "drop_in_place$LT$exch..Record$GT$", 0x22feb40)
    fields = {**event.FIELDS, VEC: [(49, *record), (94, *free), (145, *record),
                                    (176, *free), (184, *event.RESUME), (190, *event.PANIC)]}
    sizes = {START: (48, 34), VEC: (28, 15)}
    for start in (START, VEC, event.PARTIAL, event.EVENT):
        row, = [r for r in rows if r["start"] == start]
        if start == START:
            detail = {}
        elif start == VEC:
            detail = event.check(im, start, functions, [row], fields)
            detail["all_vec_bindings"] = vector_twins(im, functions[start], rows)
        else:
            detail = event.check(im, start, functions, rows, fields)
        detail["source"] = functions[start][1].hex()
        detail["frames"] = event.frames(im, start, row, *frames[start], sizes=sizes.get(start))
        details[hex(start)] = detail
    return data, details


def vector_twins(im, func, rows):
    _, body, ops = func
    outside = [i for i in range(len(body)) if all(not o <= i < o+4 for o, *_ in ops)]
    found = {}
    for row in rows:
        address = row["start"]
        if row["end"] - address != len(body):
            continue
        p = im.offset(address)
        if all(im.blob[p+i] == body[i] for i in outside):
            dest = [address+o+4+struct.unpack_from("<i", im.blob, p+o)[0] for o, *_ in ops]
            print("vec copy", hex(address), [hex(d) for d in dest])
            found[hex(address)] = dest
    require(len(found) == 6 and sum(d[0] == 0x22feb40 for d in found.values()) == 3, "Vec twins")
    return found


APPLICATION = HERE.parent / "RE-010-i3919-exchange-question-apply"
spec = spec_from_file_location("application", APPLICATION / "verify.py")
app = module_from_spec(spec)
spec.loader.exec_module(app)
TREES = (0x39247e0, 0x3924af0)
DROPS = (0x38f0be0, 0x392f8e0)


def candidate(directory, width):
    # Use the preceding locked workspace, only changing the second key.
    probe = directory / "probe"
    shutil.copytree(APPLICATION / "probe", probe)
    for file, prefix in (("Cargo.toml", ROOT), ("base/src/lib.rs", HERE.parent)):
        path = probe / file
        path.write_text(path.read_text().replace("../../../../", str(prefix)+"/"))
    source = probe / "exch/src/lib.rs"
    if width != 16:
        text = source.read_text().replace("BTreeSet<(u64, u64)>", "BTreeSet<Key>")
        source.write_text(text + "\n#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]\n"
                          + "#[repr(transparent)]\npub struct Key(u" + str(width*8) + ");\n")
    definitions = {}

    def collect(elf, table, sym, sec):
        if ("BTreeMap" not in sym.name and "clone_subtree" not in sym.name
                and sym.name != "apply" and app.FIELDS[app.START][0][2] not in sym.name):
            return
        rel = elf.get_section_by_name(".rela"+sec.name)
        ops = []
        for r in rel.iter_relocations() if rel else ():
            ref = table.get_symbol(r["r_info_sym"])
            name = ref.name
            if not name:
                require(ref["st_info"]["type"] == "STT_SECTION" and not ref["st_value"], "section symbol")
                name = elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")
            ops.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
        require(not sym["st_value"] and sym["st_size"] == sec.data_size, "helper extent")
        body = sym.name, sec.data(), ops
        require(definitions.setdefault(sym.name, body) == body, "inconsistent definitions")

    names = {**app.NAMES, app.CLONE: app.FIELDS[app.START][0][2]}
    funcs, _ = event.build(directory / "target", probe, names, collect)
    result = {addr: definitions[funcs[addr][0]] for addr in names}
    require(result[app.START][2][0][3] == result[app.CLONE][0], "apply -> clone")
    for i, addr in enumerate(TREES):
        name = result[app.CLONE][2][4+i][3]
        require("clone_subtree" in name, "subtree role")
        result[addr] = definitions[name]
        ops = result[addr][2]
        require(ops[0][3] == ops[2][3] == name, "recursive calls")
        require(ops[-4][3] == ops[-3][3] and "BTreeMap" in ops[-3][3], "drop edges")
        result[DROPS[i]] = definitions[ops[-3][3]]
    require(result[TREES[0]][0] != result[TREES[1]][0], "two instantiations")
    if width == 8:
        # Recover the two distinct symbols from the caller before selecting frames.
        _, frames = event.build(directory / "target", probe, {a: result[a][0] for a in TREES})
        return result, frames, tree_data(directory / "target", result[TREES[0]])
    return result, None, None


def tree_data(directory, function):
    """Read string contents or Location and its R_X86_64_64 path reference."""
    names = {name for _, kind, _, name in function[2] if kind == 2}
    out = {}
    for obj in sorted((directory / "release/deps").glob("exch.exch.*rcgu.o")):
        with obj.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if not isinstance(sym["st_shndx"], int):
                    continue
                section = elf.get_section(sym["st_shndx"])
                name = sym.name or section.name
                if name not in names:
                    continue
                require(not sym["st_value"], "local data offset")
                rel = elf.get_section_by_name(".rela"+section.name)
                path = None
                if rel:
                    r, = rel.iter_relocations()
                    require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0), "path")
                    ref = table.get_symbol(r["r_info_sym"])
                    data = elf.get_section(ref["st_shndx"]).data()
                    path = data[ref["st_value"]:][:ref["st_size"] or len(data)]
                entry = section.data(), path
                require(out.setdefault(name, entry) == entry, "conflicting data")
    require(names == out.keys(), "missing subtree data " + str(names-out.keys()))
    return out


def check_data(im, functions, frames, data, results, rel):
    rows = c.eh_frame_records(im.blob)[1]
    for address in TREES:
        row, = [r for r in rows if r["start"] == address]
        record = results[hex(address)]
        record["frames"] = event.frames(im, address, row, *frames[address], sizes=(76, 63))
        notes = {}
        for (o, k, a, name), dest in zip(functions[address][2], record["destinations"], strict=True):
            if k != 2:
                continue
            raw, path = data[name]
            p = im.offset(dest)
            if path is None:
                require(len(raw) in (32, 48) and im.blob[p:p+len(raw)] == raw, "panic text")
                notes[o] = raw.decode()
            else:
                pointer, n, line, column = struct.unpack("<QQII", raw)
                require(pointer == 0 and raw == im.blob[p:p+24], "Location data")
                q = im.offset(rel[dest])
                require(len(path) in (n, n+1) and path[:n] == im.blob[q:q+n], "Location path")
                notes[o] = [rel[dest], path[:n].decode(), line, column]
            print(hex(address), "data", o, hex(dest), notes[o])
        record["data"] = notes


def trees(im, built, width):
    result = {}
    for start, (symbol, body, ops) in built.items():
        _, end = im.exact_fde(start)
        pos = im.offset(start)
        target = im.blob[pos:pos+end-start]
        masks = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in ops]
        metrics = c.compare(body, target, masks) if len(body) == len(target) else None
        diff = metrics["non_relocation_difference_offsets"] if metrics else None
        record = dict(symbol=symbol, source=body.hex(), target=target.hex(), operands=ops, comparison=metrics)
        print("key", width, hex(start), len(body), "vs", len(target), "outside differences",
              None if diff is None else len(diff))
        if start in (app.START, app.CLONE, TREES[0], DROPS[0]):
            require(diff == [], "stable outer frame or first tree")
        if start == TREES[1]:
            require(len(body) == {4: 772, 8: 773, 16: 870}[width], "second clone extent")
        if start == DROPS[1]:
            require((len(body), None if diff is None else len(diff)) ==
                    {4: (730, 55), 8: (730, 14), 16: (849, None)}[width], "second drop residual")
            if width == 8:
                # Identify both ordering differences without accepting them as matches.
                require(diff == [i+j for i in (67, 428) for j in (0, 1, 2, 3, 5, 6, 7)],
                        "drop residual changed")
                for off in (67, 428):
                    require(body[off:off+8].hex() == "b8000000004889df"
                            and target[off:off+8].hex() == "4889dfb800000000", "independent moves")
        if start in TREES and len(body) == len(target):
            free = DROPS[TREES.index(start)]
            dests = [start, 0x64df480, start, 0x64df480, 0x64df480, 0x6465098, 0x797d67,
                     0x4585c0, 0x64650b0, 0x64df730, 0x4585c0, 0x6465080, 0x64df730, 0x64df490,
                     0x646f260, 0x64df830, 0x64df490, 0x64650c8, 0x64df830, 0x64df490,
                     0x64df4a0, free, free, 0x63f0a50, 0x64df4c0]
            linked = bytearray(body)
            for (o, k, a, name), dest in zip(ops, dests, strict=True):
                kind = 4 if dest in (start, free, 0x63f0a50) else (9 if dest >= 0x64df000 else 2)
                require(k == kind and a == -4 and linked[o:o+4] == bytes(4), "subtree field")
                struct.pack_into("<i", linked, o, dest-start-o-4)
            require(linked == target, "subtree placement")
            other = TREES[1-TREES.index(start)]
            for o, k, a, name in ops:
                bad = linked.copy()
                bad[o] ^= 1
                require(bad != target, "changed field")
                if name == symbol:
                    struct.pack_into("<i", bad, o, other-start-o-4)
                    require(bad != target, "accepted other recursive destination")
            record["destinations"] = dests
            print("subtree placed", len(linked), "fields", len(dests))
        if start in (app.CLONE, app.START):
            fields = (app.CLONE_FIELDS if start == app.CLONE else app.FIELDS)[start]
            placed = bytearray(body)
            for (o, k, a, name), (off, typ, role, dest) in zip(ops, fields, strict=True):
                require((o, k, a) == (off, typ, -4) and role in name, "outer field")
                struct.pack_into("<i", placed, o, dest-start-o-4)
            require(placed == target, "outer placement")
            record["destinations"] = fields
        result[hex(start)] = record
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    rel = im.relative()
    require(all(rel[k] == v for k, v in SLOTS.items()), "GOT slots")
    parent, site = 0x2c5fa80, 0x2c60434
    at = im.offset(site)
    require(im.exact_fde(parent) == im.fde(site) and im.blob[at] == 232 and
            site+5+struct.unpack_from("<i", im.blob, at+1)[0] == START, "parent E8")
    doc = dict(target_sha256=c.TARGET, slots=SLOTS, parent=im.fde(site), site=site,
               context=im.blob[at-32:at+32].hex(), trees={})
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        funcs, frames = build(d/"first", HERE/"probe")
        require((funcs, frames) == build(d/"second", HERE/"probe"), "two caller builds")
        print("two clean caller builds agree")
        doc["caller"], doc["unwind_and_helpers"] = inspect(im, funcs, frames)
        for width in (8, 4, 16):
            data = candidate(d/str(width), width)
            if width == 8:
                require(data == candidate(d/"repeat", width), "two application builds")
                print("two clean 8-byte application builds agree")
            doc["trees"][width] = trees(im, data[0], width)
            if width == 8:
                check_data(im, *data, doc["trees"][width], rel)
    raw = json.dumps(doc, indent=2, sort_keys=True)+"\n"
    path = HERE / "comparison.json"
    if args.save:
        path.write_text(raw)
    require(path.read_text() == raw, "archived comparison")


if __name__ == "__main__":
    main()
