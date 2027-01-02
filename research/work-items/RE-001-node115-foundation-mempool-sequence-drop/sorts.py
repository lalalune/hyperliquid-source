"""RE-001 #3906. Bind the two address-map sorts reached from 0x376b890."""
from collections import defaultdict
from io import BytesIO
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
from verify import VISITOR, COLLECT, VECTOR, OUTER, state, compare, frames, symname

TREE = 0x387ac80
PIVOT, SMALL = 0x4361840, 0x438efc0
# Caller, relocation offset, entry slot, entry, drift, quicksort slot, quicksort
PATHS = [
    (COLLECT, 394, 0x64e8510, 0x36f2410, 0x3e313e0, 0x64e9c80, 0x42d9620),
    (TREE, 350, 0x64e53b8, 0x36ee460, 0x3e44cf0, 0x64e9de0, 0x42e7170),
]
EXTERNAL = {0x64df508: (6, "memcpy"), 0x64dfb50: (6, "memcmp"),
            0x64ee178: (7, "_Unwind_Resume")}
RUNTIME = {
    0x64df498: (0x141e264, "raw_vec::handle_error"),
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df4c0: (0x1680cab, "panic_in_cleanup"),
    0x64df6b8: (0x1680e80, "panic_fmt"),
    0x64df570: (0x16817e0, "slice_index_fail"),
    0x64dfb58: (0x1686060, "panic_on_ord_violation"),
}


def imports(t):
    elf = ELFFile(BytesIO(t.raw))
    found = {}
    for name in (".rela.dyn", ".rela.plt"):
        section = elf.get_section_by_name(name)
        symbols = elf.get_section(section["sh_link"])
        for off in range(section["sh_offset"], section["sh_offset"] + section["sh_size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", t.raw, off)
            if slot in EXTERNAL:
                if not (slot not in found and addend == 0):
                    raise AssertionError()
                found[slot] = (info & 0xffffffff, symbols.get_symbol(info >> 32).name)
    if not (found == EXTERNAL):
        raise AssertionError()
    if not (t.read(0x63f0a50, 2) == b"\xff\x25" and frames["rel"](t, 0x63f0a52) == 0x64ee178):
        raise AssertionError()
    print("dynamic", [(hex(x), *found[x]) for x in sorted(found)])


def panic(t, obj, sym, dest):
    sec = sym["st_shndx"]
    b = obj.bytes(sec)
    if not (sym["st_value"] == 0 and b == t.read(dest, len(b))):
        raise AssertionError()
    if dest == 0x7c95f1:
        if not (b == b"mid > len" and not obj.relocs.get(sec)):
            raise AssertionError()
        return b
    line, column = {0x64840d0: (77, 31), 0x64840e8: (71, 23)}[dest]
    if not (struct.unpack("<QQII", b) == (0, 95, line, column)):
        raise AssertionError()
    (x, (kind, path, add)), = obj.relocs[sec].items()
    if not ((x, kind, path["st_value"], add) == (0, 1, 0, 0)):
        raise AssertionError()
    file = obj.bytes(path["st_shndx"])
    if not (t.rel[dest] == 0x440d59 and file == t.read(0x440d59, 95) + b"\0"):
        raise AssertionError()
    if not (file.endswith(b"/library/core/src/slice/sort/stable/quicksort.rs\0")):
        raise AssertionError()
    return b, file


def walk(t, directory):
    objects = defaultdict(list)
    for path in sorted((directory / "release/deps").glob("alt_evm_decode_bin-*.alt_evm_decode-*.rcgu.o.rcgu.o")):
        obj = state.Obj(path)
        for fn in obj.funcs:
            objects[fn[0]].append((obj, fn))
    root, = [p for n in objects if all(tag in n for tag in
             ("4Rows", "SeqDeserializer", "visit_seq", "TransactionSigned", "7Address"))
             for p in objects[n]]
    rows, edges, data = {}, {}, {}

    def edge(a, pair, offset, dest, slot=None):
        obj, fn = pair
        kind = 9 if slot else 4
        sym, = [s for x, k, s, add in fn[2] if (x, k, add) == (offset, kind, -4)]
        addr = frames["rel"](t, a+offset)
        if not (addr == (slot or dest)):
            raise AssertionError()
        if slot:
            if not (t.rel[slot] == dest):
                raise AssertionError()
        key = symname(obj, sym)
        child, = [p for p in objects[key] if p[0] is obj] or objects[key]
        ok, row = compare(t, dest, *child)
        if not (ok):
            raise AssertionError()
        if dest in rows:
            # Distinct closure names can select the same complete function.
            old = rows[dest]
            if not (old[:2] == row[:2] and old[3:] == row[3:]):
                raise AssertionError()
        else:
            rows[dest] = row
        edges[a, offset] = dest
        return child

    if not (compare(t, VISITOR, *root)[0]):
        raise AssertionError()
    coll = edge(VISITOR, root, 457, COLLECT)
    tree = edge(COLLECT, coll, 231, TREE)
    for i, (a, x, slot, entry, drift, qslot, quick) in enumerate(PATHS):
        caller = [coll, tree][i]
        if not (t.read(a+x-2, 2) == b"\xff\x15"):
            raise AssertionError()
        start = edge(a, caller, x, entry, slot)
        other = PATHS[1-i]
        if not (("from_unique_rows" if i == 0 else "BTreeMap") in rows[entry][2]):
            raise AssertionError()
        # Redirect the parent to the other valid entry. The byte test passes.
        native = bytearray(t.read(a, t.fde[a]-a))
        struct.pack_into("<i", native, x, other[2]-a-x-4)
        if not (state.byte_progress.compare(caller[1][1], bytes(native),
                                           state.rows_for(caller[1]))["relocation_qualified"]):
            raise AssertionError()
        changed = a+x+4+struct.unpack_from("<i", native, x)[0]
        if not (t.rel[changed] == other[3] != entry):
            raise AssertionError()
        d = edge(entry, start, 191, drift)
        edge(entry, start, 205, VECTOR)
        edge(entry, start, 303, OUTER)
        for offset in (401, 1153, 1267, 1755):
            q = edge(drift, d, offset, quick, qslot)
        edge(quick, q, 969, quick, qslot)
        edge(quick, q, 1601, drift)
        small = edge(quick, q, 65, SMALL)
        pivot = edge(quick, q, 274, PIVOT)
        for offset in (76, 102, 132):
            edge(PIVOT, pivot, offset, PIVOT)
        for addr, (obj, fn) in [(entry, start), (drift, d), (quick, q),
                                (SMALL, small), (PIVOT, pivot)]:
            for off, kind, sym, add in fn[2]:
                if (addr, off) in edges:
                    continue
                target = frames["rel"](t, addr+off)
                if kind == 2:
                    data[target] = panic(t, obj, sym, target)
                elif kind == 4:
                    if not (target == 0x63f0a50 and sym.name == "_Unwind_Resume"):
                        raise AssertionError()
                elif target in EXTERNAL:
                    if not (EXTERNAL[target] == (6, sym.name)):
                        raise AssertionError()
                else:
                    dest, role = RUNTIME[target]
                    if not (t.rel[target] == dest and dest in t.fde):
                        raise AssertionError()
                    if not (role in state.demangle([sym.name])[0]):
                        raise AssertionError()
    for addr in (COLLECT, TREE, OUTER, VECTOR):
        del rows[addr]
    if not (len(rows) == 8 and len(data) == 3):
        raise AssertionError()
    for j in (3, 4, 6):
        left, right = (rows[p[j]] for p in PATHS)
        if not (left[4] == right[4] and left[5] != right[5]):
            raise AssertionError()
    return rows, edges, data


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 3:
        raise ValueError("provide two split builds with assertions enabled")
    first, second = map(Path, sys.argv[1:])
    if not (first.resolve() != second.resolve()):
        raise AssertionError()
    t = state.Target()
    print("node115", state.SHA)
    imports(t)
    rows, edges, data = walk(t, first)
    if not ((rows, edges, data) == walk(t, second)):
        raise AssertionError()
    print("field VAs and callees", [(hex(a+x), hex(d)) for (a,x), d in sorted(edges.items())])
    print("data", [(hex(a), data[a]) for a in sorted(data)])
    for a in sorted(rows):
        print(*rows[a])
    print("functions hashes bytes raw outside fields", len(rows), len({r[4] for r in rows.values()}),
          *(sum(r[i] for r in rows.values()) for i in (3, 6, 7, 8)))
