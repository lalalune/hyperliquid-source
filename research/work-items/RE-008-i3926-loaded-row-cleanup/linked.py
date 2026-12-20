"""Bind the compiled vector's actual unwind callees in the probe link and #115."""
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as elf  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402

VECTOR, ROW, EACH, LIST = 0x5824570, 0x57DBF80, 0x5B50990, 0x57DD6F0
RESUME, FREE, PANIC, FAIL = 0x63F0A50, 0x64DF4A0, 0x64DF4C0, 0x64DF498
ARC, MALLOC, INVALID = 0x64E4CB8, 0x64DF480, 0x64E7F78
# PC-relative bindings in compiler relocation order, including calls to
# external dependency code. These are observed addresses in node #115.
PLAN = {
    VECTOR: [0x5821250, MALLOC, 0x64DF508, 0x64EBB98, EACH, FREE, 0x64B0FF0, 0x64DF848,
             FAIL, FREE, RESUME, ROW, PANIC, LIST, RESUME, PANIC],
    0x5821250: [0x935BDC, 0x64E6C38, INVALID, INVALID],
    0x58225C0: [0x935C24, INVALID, INVALID],
    0x5822700: [],
    0x59633B0: [0x5963650, FAIL],
    0x5963650: [0x64DF580, 0x64DF588, 0x64DF590, MALLOC],
    EACH: [FREE, 0x5B1FC50, 0x5B231B0, 0x5B231B0, PANIC, 0x5B16900, RESUME, PANIC],
    ROW: [FREE, 0x57E26F0, ARC, FREE, 0x57E36F0, PANIC, FREE, RESUME, PANIC],
    LIST: [EACH, FREE, FREE, RESUME],
    0x5B16900: [FREE, 0x5B1FC50, 0x5B231B0, 0x5B231B0, RESUME, PANIC],
    0x5A8E7C0: [FREE, FREE],
}
for parent, buffers, timeout, option, votes in [
    (0x57E26F0, 0x57E36F0, 0x57E1D60, 0x57E4BA0, 0x57DACB0),
    (0x5B1FC50, 0x5B231B0, 0x5B1E320, 0x5B25910, 0x5B14C20),
]:
    PLAN[parent] = [timeout, FREE, 0x51DDA90, 0x51DDA90, option, RESUME, PANIC]
    PLAN[buffers] = [ARC, FREE, FREE, RESUME, PANIC]
    PLAN[timeout] = [FREE, 0x51DDA90, 0x524E570, FREE, votes, RESUME, PANIC]
    PLAN[option] = [FREE, 0x51DDA90]
    PLAN[votes] = [0x524E570, FREE]
GAPS = {0x51DDA90, 0x524E570}
SLOTS = {
    ARC: ("9drop_slow", 0x5A8E7C0), 0x64EBB98: ("8grow_one", 0x59633B0),
    0x64E6C38: ("varint_decode_u64_slow", 0x58225C0), INVALID: ("invalid_varint_discriminant", 0x5822700),
    FREE: ("_rjem_sdallocx", 0x635DE30), MALLOC: ("_rjem_malloc", 0x6355830),
    0x64DF580: ("_rjem_rallocx", 0x635A790), 0x64DF588: ("_rjem_realloc", 0x635A7A0),
    0x64DF590: ("_rjem_mallocx", 0x63577F0), FAIL: ("12handle_error", 0x141E264),
    PANIC: ("16panic_in_cleanup", 0x1680CAB), 0x64DF848: ("panic_const_sub_overflow", 0x1681E40),
}
TABLES = {0x935BDC: [102, 126, 114, 181], 0x935C24: [103, 129, 116, 268]}


def read(image, name, addr, size):
    start = image._offset(name, addr)
    image._offset(name, addr + size - 1)
    return image.data[start:start+size]


def imported(image, name, section, kind):
    syms = list(image._symtab(".dynsym", ".dynstr"))
    sec = image.secs[section]
    entries = image.data[sec["offset"]:sec["offset"] + sec["size"]]
    value, = [at for at, info, add in struct.iter_unpack("<QQq", entries) if
              info & 0xffffffff == kind and not add and syms[info >> 32][0] == name]
    return value


def imports(image):
    return imported(image, "memcpy", ".rela.dyn", 6), imported(image, "_Unwind_Resume", ".rela.plt", 7)


def data_at(image, va, dst, location):
    if dst in TABLES:
        cells = struct.unpack("<4i", read(image, ".rodata", location, 16))
        require([location + k - va for k in cells] == TABLES[dst], "varint table")
    else:
        path = b"z_forks/bincode-fork/src/de/decoder.rs"
        ptr = int(image.slots[location], 16)
        require(dst == 0x64B0FF0 and read(image, ".rodata", ptr, len(path)) == path and
                read(image, ".data.rel.ro", location, 24) == struct.pack("<QQII", 0, len(path), 93, 13),
                "refund Location")


def rel32(image, va, off):
    return va + off + 4 + struct.unpack("<i", image.body(va+off, 4))[0]


def bind(image, imported_slots, va, off, kind, sym, dst, linked=False):
    """Validate a single actual operand in one of the two linked ELFs."""
    value = rel32(image, va, off)
    if not linked:
        require(value == dst, "different #115 referent")
    memcpy, resume = imported_slots
    if dst == RESUME:
        op, disp = struct.unpack("<2si", read(image, ".plt", value, 6))
        require(kind == 4 and sym == "_Unwind_Resume" and op == b"\xff\x25" and
                value + 6 + disp == resume, "resume import")
    elif dst == 0x64DF508:
        require(kind == 9 and sym == "memcpy" and value == memcpy, "copy import")
    elif dst in SLOTS:
        role, target = SLOTS[dst]
        require(kind == 9 and role in sym, "slot role")
        image._offset(".got", value)
        if not linked:
            require(image.slots[value] == hex(target) and target in image.fdes, "slot target")
        else:
            require(image.slots[value] == sym or
                    (sym in image.symbols and image.names.get(image.symbols[sym]) == image.slots[value]),
                    "linked slot")
        return target
    elif dst in PLAN or dst in GAPS:
        require(kind == 4 and image.body(va+off-1, 1) in (b"\xe8", b"\xe9"), "callee opcode")
        require(value == image.symbols[sym] if linked else value in image.fdes, "direct symbol")
        return dst
    else:
        require(kind == 2, "data reference type")
        data_at(image, va, dst, value)
    return None


def functions(folder):
    for path in sorted(folder.glob("node.*.o")):
        if not any(f"node.{name}." in path.name for name in ("node", "messages", "arc", "bincode_fork")):
            continue
        o = elf.Object(path.read_bytes())
        for names, i, off, n in o.functions():
            if not off and n == len(o.section(i)):
                yield o, i, names


def root(entries):
    row, = [(o, i, s) for o, i, names in entries for s in names if "15decode_vec_with" in s and "6Loaded" in s]
    return row


def child(entries, o, i, off):
    _, ref, _ = o.relocations(i)[off]
    name = o.symbol(ref)
    sec = o.syms[ref][2]
    if sec:
        require(any(o is u and idx == sec and name in names for u, idx, names in entries), "section")
        return o, sec, name
    result, = [(u, j, name) for u, j, names in entries if name in names]
    return result


def metrics(image, va, obj, i):
    code = obj.section(i)
    require(len(code) == image.frame(va)["range"], "FDE length")
    fields = []
    for off, (kind, _, add) in sorted(obj.relocations(i).items()):
        require(kind in (2, 4, 9) and add == -4 and code[off:off+4] == bytes(4), "compiler field")
        fields.append(dict(offset=off, width=4, type=kind, addend=add))
    return compare(code, image.body(va, len(code)), fields)


def place(code, fields, va):
    """Place only the unlinked section's PC-relative fields at their observed VAs."""
    buf = bytearray(code)
    for pos, dst in fields:
        require(code[pos:pos+4] == bytes(4), "nonzero compiler field")
        struct.pack_into("<i", buf, pos, dst-va-pos-4)
    return bytes(buf)


def inspect(target, folder):
    entries = list(functions(folder))
    link = elf.Image((folder / "node").read_bytes())
    imports_here, imports_target = imports(link), imports(target)
    todo = [(VECTOR, root(entries))]
    seen, rows, gaps = {}, [], []
    new = None
    while todo:
        va, (obj, i, symbol) = todo.pop(0)
        pc = link.symbols[symbol]
        if va in seen:
            require(seen[va] == pc, "one node address has two compiled referents")
            continue
        seen[va] = pc
        raw = obj.section(i)
        frame = obj.frame(i, 0)
        stats = metrics(target, va, obj, i)
        status = elf.cause(frame, target.frame(va))
        require(metrics(link, pc, obj, i)["relocation_qualified"], "local link changed fixed code")
        info = dict(start=hex(va), raw=raw.hex(), sha256=digest(raw), extent=len(raw),
                    fixed_misses=stats["non_relocation_difference_offsets"], unwind=status)
        if va in GAPS:
            require(not stats["relocation_qualified"], "revisit unmatched helper")
            gaps.append(info)
            continue
        require(stats["relocation_qualified"] and status == "equal" and
                elf.cause(link.frame(pc), target.frame(va)) == "equal", f"body or unwind {va:#x}")
        edges, fill = [], []
        for (pos, (kind, ref, _)), dst in zip(sorted(obj.relocations(i).items()), PLAN[va], strict=True):
            sym = obj.symbol(ref)
            actual = bind(target, imports_target, va, pos, kind, sym, dst)
            require(bind(link, imports_here, pc, pos, kind, sym, dst, True) == actual, "role")
            if actual in PLAN or actual in GAPS:
                todo.append((actual, child(entries, obj, i, pos)))
            fill.append((pos, dst))
            edges.append([pos, kind, hex(dst)])
        placed = place(raw, fill, va)
        require(placed == target.body(va, len(raw)), "placed bytes")
        if va == ROW:
            require("6Loaded" in symbol and "drop_in_place" in symbol and
                    "6Parent" in child(entries, obj, i, 41)[2] and
                    "3Vec" in child(entries, obj, i, 190)[2], "row contents")
            new = placed
        rows.append(dict(info, fields=edges, raw_equal_bytes=stats["raw_equal_bytes"],
                         fixed_equal_bytes=stats["equal_non_relocation_bytes"], placed_sha256=digest(placed)))
    require(seen.keys() == set(PLAN) | GAPS and len(set(seen.values())) == len(seen), "reachable graph")
    print("probe VAs", *(f"{a:#x}->{seen[a]:#x}" for a in (VECTOR, ROW, LIST, EACH)))
    return new, rows, gaps


def negative(target, folder):
    entries = list(functions(folder))
    obj, i, _ = root(entries)
    require(metrics(target, VECTOR, obj, i)["relocation_qualified"], "default reader")
    unit, sec, name = child(entries, obj, i, 675)
    raw = unit.section(sec)
    stats = metrics(target, ROW, unit, sec)
    misses = stats["non_relocation_difference_offsets"]
    require("6Loaded" in name and len(misses) == 245, "default cleanup changed")
    return dict(raw=raw.hex(), fields=sorted(unit.relocations(sec)), fixed_misses=misses)
