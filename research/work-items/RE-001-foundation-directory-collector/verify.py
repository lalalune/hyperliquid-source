"""Place the node #115 listing collector from Rust ET_REL objects and independent witnesses."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/bole_rate115.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require
from elf_index import sections


FIND, SET, COLLECT = 0x1501F40, 0x15B57A0, 0x153FE90
PRED, SEARCH, DROP, SET_DROP, IO_DROP = 0x150BD10, 0x1531B10, 0x1539340, 0x15BF2C0, 0x150C590
CIE, RESUME = 0x103D604, 0x63F0A50
WINDOWS = {COLLECT: 1592, FIND: 432, SET: 274, PRED: 186, SEARCH: 754, DROP: 124, SET_DROP: 124, IO_DROP: 209}
FRAMES = {
    IO_DROP: (0x104BB24, 84, 0x176294, 16),
    COLLECT: (0x104F654, 84, 0x179254, 56), FIND: (0x104B030, 68, 0x175C20, 20),
    SET: (0x105755C, 60, 0x17F444, 20), PRED: (0x104BA20, 52, 0x17621C, 32),
}
PLAIN_FRAMES = {SEARCH: 0xCB4648, DROP: 0xCB4D44, SET_DROP: 0xCBA454}
GOT = {
    "raw_vec12handle_error": 0x141E264, "_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635DE30,
    "memchr14memchr_aligned": 0x16818B0, "index16slice_index_fail": 0x16817E0,
    "stable14driftsort_main": 0x152D390, "roots6is_dir": 0x1500A60,
    "roots8Prepared6output": 0x1536720, "fs8metadata": 0x5C9C810,
    "Once4call": 0x5C87D50, "panicking16panic_in_cleanup": 0x1680CAB,
}
DIRECT = {
    "5shlex5bytes6Quoter4join": 0x15B0450, "anyhow..Error$GT$4from": 0x14CCA10,
    "map25BTreeMap$LT$K$C$V$C$A$GT$27bulk_build_from_sorted_iter": 0x1539DE0,
    "25insertion_sort_shift_left": 0x14C6D40, "reserve21do_reserve_and_handle": 0x14CAC50,
}
FILES = ("find", "set", "collector", "cache")


def only(items):
    item, = items
    return item


def stable(name):
    # Rust crate and codegen-unit promotion suffixes affect names only.
    name = re.sub(r"\.Lanon\.[\da-f]{32}\.", ".Lanon.", name)
    return re.sub(r"17h[\da-f]{16}E$", "", name.split(".llvm.")[0])


@dataclass(frozen=True)
class Symbol:
    name: str
    section: str
    value: int
    size: int
    kind: int


class Object:
    """Preserve both the target section and the value for anonymous constants."""
    def __init__(self, raw):
        require(struct.unpack_from("<HH", raw, 16) == (1, 62), "x86-64 ET_REL")
        sec = sections(raw)
        self.layout = {s["name"]: s for s in sec}
        self.data = {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sec}
        self.symbols = []
        names = self.data[".strtab"]
        for idx, info, _, n, value, size in struct.iter_unpack("<IBBHQQ", self.data[".symtab"]):
            name = names[idx:names.index(0, idx)].decode()
            section = sec[n]["name"] if 0 < n < len(sec) else ""
            self.symbols.append(Symbol(name or section, section, value, size, info & 15))

    def operands(self, section):
        for pos, info, addend in struct.iter_unpack("<QQq", self.data.get(".rela" + section, b"")):
            yield pos, info & 0xFFFFFFFF, addend, self.symbols[info >> 32]

    def method(self, marker):
        sym = only(s for s in self.symbols if s.kind == 2 and marker in s.name and s.section)
        require(sym.section == ".text." + sym.name and sym.value == 0 and
                sym.size == len(self.data[sym.section]), "complete function symbol")
        return sym


def negative_controls(raw, linked, target, fields):
    require(linked == target, "whole-body mismatch")
    changed = bytearray(linked)
    changed[0] ^= 1
    require(not compare(changed, target, fields)["relocation_qualified"], "opcode control")
    for item in fields:
        changed = bytearray(linked)
        off = item["offset"]
        v, = struct.unpack_from("<i", linked, off)
        struct.pack_into("<i", changed, off, v + 8)
        require(compare(changed, target, fields)["relocation_qualified"] and changed != target,
                "redirect control")
    restored = bytearray(linked)
    for item in fields:
        restored[item["offset"]:item["offset"] + 4] = bytes(4)
    require(restored == raw, "non-relocation edit")
    return dict(opcode_rejected=1, redirects_rejected=len(fields), reversible=True)


def read(image, va, n):
    for addr, size in WINDOWS.items():
        require(va >= addr + size or va + n <= addr, "subject read during placement")
    p = image.offset(va)
    return image.blob[p:p + n]


class Inputs:
    """Resolve references from the pinned ELF, independent of the measured instructions."""

    def __init__(self, image):
        self.image = image
        self.rel = image.relative()
        self.witnesses = {}
        self.locations = {}
        self.dependencies = {}
        for entry in json.loads((HERE / "dependencies.json").read_bytes()):
            a, b = entry["start"], entry["end"]
            require(image.exact_fde(a) == (a, b), entry["id"])
            self.dependencies[a] = entry["target_body_sha256"]
            if a not in WINDOWS:
                require(digest(read(image, a, b-a)) == self.dependencies[a], entry["id"])
        require(set(GOT.values()) | set(DIRECT.values()) | {0x5CAD7B0, 0x155FD80, 0x1568980, 0x1568DE0}
                | (set(WINDOWS) - {COLLECT}) == set(self.dependencies), "missing helper")
        got = image.named[".got"]
        self.slots = {a: only(k for k, v in self.rel.items()
                              if v == a and got["address"] <= k < got["address"] + got["size"])
                      for a in GOT.values()}
        self.imports = {}
        for table, kind in ((".rela.dyn", 6), (".rela.plt", 7)):
            s = image.named[table]
            for p, info, add in struct.iter_unpack("<QQq", read(image, s["address"], s["size"])):
                if info & 0xFFFFFFFF != kind:
                    continue
                off = image.named[".dynsym"]["address"] + 24 * (info >> 32)
                index, = struct.unpack("<I", read(image, off, 4))
                name = read(image, image.named[".dynstr"]["address"] + index, 16).split(b"\0")[0]
                if name in ((b"memcpy", b"bcmp") if kind == 6 else (b"_Unwind_Resume",)):
                    require(not add and name.decode() not in self.imports, "ambiguous dynamic import")
                    self.imports[name.decode()] = p
        require(self.anchor(RESUME, "ff25") == self.imports["_Unwind_Resume"], "PLT entry")
        for addr, sites in {
            SEARCH: (0x1532BC9, 0x1532D08), DROP: (0x1532EC8, 0x153328E),
            SET_DROP: (0x15B55D5, 0x15B59C5), 0x14CAC50: (0x14C3493,),
            0x1539DE0: (0x15B5555, 0x15B5945), 0x14C6D40: (0x15B55AD, 0x15B599D),
            0x15B0450: (0x1500ED6, 0x1502A51), 0x14CCA10: (0x150119E, 0x1502AD5),
            0x150C590: (0x1500AD3, 0x1500B70),
        }.items():
            require(all(self.anchor(site, "e8") == addr for site in sites), "sibling call")
        require(self.anchor(0x1500F1A, "ff15") == self.slots[0x1536720] and
                self.anchor(0x15B55C2, "ff15") == self.slots[0x152D390], "sibling indirect call")
        self.arguments = self.anchor(0x1500B2D, "488d05")
        self.vtable = self.anchor(0x1500B48, "488d0d")
        self.once = self.anchor(0x1500B4F, "4c8d05")
        require(self.anchor(0x1500B09, "8b05") == self.arguments + 24 and
                self.anchor(0x1500B41, "488d3d") == self.arguments + 24, "argument cache state")

    def anchor(self, va, prefix):
        op = bytes.fromhex(prefix)
        raw = read(self.image, va, len(op) + 4)
        require(raw.startswith(op), f"witness at {va:#x}")
        dest = va + len(raw) + struct.unpack_from("<i", raw, len(op))[0]
        self.witnesses[hex(va)] = dict(raw=raw.hex(), destination=dest)
        return dest

    def literal(self, obj, symbol):
        sec = symbol.section
        require(sec == ".rodata.cst4" and obj.layout[sec]["flags"] == 0x12
                and symbol.value == 0 and symbol.size == 4, "SHF_MERGE constant")
        self.word = obj.data[sec]
        require(self.word == b"find" and not list(obj.operands(sec)), "command token")
        # Adjacent four-byte objects at 0x459f3c and 0x459f48 bracket the unclaimed interval.
        require(read(self.image, 0x459F3C, 4) == b"/\0\0\0" and
                read(self.image, 0x459F48, 4) == b"null", "neighboring literals")
        self.word_va = only(p for p in range(0x459F40, 0x459F48, 4)
                            if read(self.image, p, 4) == self.word)
        return self.word_va

    def location(self, obj, symbol, is_pattern):
        sec = symbol.section
        require(sec.startswith(".data.rel.ro"), "Location section")
        record = obj.data[sec]
        p, k, add, path = only(obj.operands(sec))
        require((p, k) == (0, 1), "Location pointer")
        zero, length, line, col = struct.unpack("<QQII", record)
        off = path.value + add
        filename = obj.data[path.section][off:off + length + 1]
        require(zero == 0 and len(filename) == length + 1 and filename.endswith(b"\0"),
                "filename extent")
        if is_pattern:
            require(filename.endswith(b"/library/core/src/str/pattern.rs\0") and
                    (line, col) == (461, 55), "search coordinates")
            # The first such core Location in the base grouping. Other crates contain
            # duplicates outside this interval. The collector and search share one symbol.
            addr = only(k for k, v in self.rel.items() if 0x63F0000 <= k < 0x6400000
                        and read(self.image, k, 24) == record
                        and read(self.image, v, length + 1) == filename)
        else:
            require(filename.endswith(b"/library/std/src/sync/once.rs\0") and
                    (line, col) == (219, 20), "Once coordinates")
            addr = self.once
        va = self.rel[addr]
        require(read(self.image, addr, 24) == record and read(self.image, va, length + 1) == filename,
                "Location bytes")
        self.locations[hex(addr)] = dict(filename=filename[:-1].decode(), path_va=va, line=line,
                                         column=col, data=record.hex())
        return addr

    def cache(self, obj, symbol):
        sec = symbol.section
        raw = obj.data[sec]
        if "ARGUMENTS" in symbol.name:
            addr = self.arguments
            require(raw == struct.pack("<QQQQ", 0, 0, 0, 3), "LazyLock initial state")
            tags = [(0, "call_once", 0x1568DE0)]
        else:
            addr = self.vtable
            require(raw == struct.pack("<QQQQQ", 0, 8, 8, 0, 0), "Once vtable layout")
            tags = [(24, "vtable.shim", 0x1568980), (32, "call_once_force", 0x155FD80)]
        require(raw == read(self.image, addr, len(raw)), "cache data mismatch")
        for (off, kind, a, func), (pos, marker, va) in zip(obj.operands(sec), tags, strict=True):
            require((off, kind, a) == (pos, 1, 0) and marker in func.name and
                    self.rel[addr + off] == va, "cache function pointer")
        return addr


def symbols(objs):
    find, tree, vector, cache = objs
    sym = {FIND: find.method("4base2fu4find17h"), PRED: find.method("8call_mut17h")}

    def operand(obj, owner, marker):
        return only(s for _, _, _, s in obj.operands(sym[owner].section) if marker in s.name)

    # Follow the exact promoted symbol. Multiple SpecFromIter instances coexist.
    sym[SET] = tree.method(operand(find, FIND, "set..BTreeSet").name)
    sym[COLLECT] = vector.method(operand(tree, SET, "SpecFromIter").name)
    for owner, caller, va in ((tree, SET, SET_DROP), (vector, COLLECT, DROP)):
        drop = operand(owner, caller, "drop_in_place$LT$alloc..vec..Vec$LT$alloc..string..String")
        sym[va] = owner.method(drop.name.removeprefix(".text."))
    callbacks = [s.name for _, _, _, s in vector.operands(sym[COLLECT].section)
                 if "8call_mut17h" in s.name]
    require(callbacks == [sym[PRED].name] * 2, "collector predicate identity")
    sym[IO_DROP] = find.method("drop_in_place$LT$std..io..error..Error")
    cleanup = [s.name for _, _, _, s in find.operands(sym[PRED].section)
               if "drop_in_place$LT$std..io..error..Error" in s.name]
    require(cleanup == [sym[IO_DROP].name] * 2, "I/O drop identity")
    sym[SEARCH] = vector.method(operand(vector, COLLECT, "CharSearcher").name)
    require(operand(vector, SEARCH, ".data.rel.ro") == operand(vector, COLLECT, ".data.rel.ro"),
            "shared panic Location")
    return sym, cache


def from_cache(cache, operand):
    # LLVM promotes the shared cache and Once records across codegen units.
    require(not operand.section, "expected a promoted cache symbol")
    return only(s for s in cache.symbols if s.section and s.name == operand.name)


def place(refs, obj, start, symbols, cache):
    sym = symbols[start]
    raw = obj.data[sym.section]
    output = bytearray(raw)
    fields = []
    for p, kind, a, operand in obj.operands(sym.section):
        require(kind in (2, 4, 9) and raw[p:p+4] == bytes(4), "compiler field")
        label = stable(operand.name)
        require(a == -4 or (a == 20 and start == PRED and "ARGUMENTS" in label),
                "relocation addend")
        if kind == 9:
            if label in ("bcmp", "memcpy"):
                referent = label
                dest = refs.imports[label]
            else:
                referent = only(va for marker, va in GOT.items() if marker in label)
                dest = refs.slots[referent]
        elif kind == 4:
            if label == "_Unwind_Resume":
                dest = RESUME
            elif operand.name.removeprefix(".text.") in {s.name for s in symbols.values()}:
                dest = only(va for va, s in symbols.items() if
                            operand.name.removeprefix(".text.") == s.name)
            else:
                dest = only(va for marker, va in DIRECT.items() if marker in label)
            referent = dest
        elif start == FIND:
            dest = refs.literal(obj, operand)
            label, referent = ".rodata.cst4", "find"
        elif start == PRED:
            record = from_cache(cache, operand)
            if len(cache.data[record.section]) in (32, 40):
                dest = refs.cache(cache, record)
                label = "ARGUMENTS" if dest == refs.arguments else "Once vtable"
                referent = dest + a + 4
            else:
                dest = refs.location(cache, record, False)
                label, referent = "Location", refs.rel[dest]
        else:
            require(start in (SEARCH, COLLECT), "unexpected location owner")
            dest = refs.location(obj, operand, True)
            label, referent = "Location", refs.rel[dest]
        struct.pack_into("<i", output, p, dest + a - (start + p))
        fields.append(dict(offset=p, kind=kind, addend=a, symbol=label, symbol_va=dest,
                           destination=dest + a + 4, referent=referent, encoded=output[p:p+4].hex()))
    return raw, bytes(output), fields


def plain_unwind(image, obj, sym, start):
    # These functions have only a zR CIE and no exception table.
    fde, cie = PLAIN_FRAMES[start], 0xCA6ED8
    eh = obj.data[".eh_frame"]
    pos = only(p for p, k, a, s in obj.operands(".eh_frame")
               if (k, a, s.name) == (2, 0, sym.section)) - 8
    parent = pos + 4 - struct.unpack_from("<I", eh, pos + 4)[0]
    common = eh[parent:parent + 24]
    require(common == read(image, cie, 24), "plain CIE mismatch")
    size = struct.unpack_from("<I", eh, pos)[0] + 4
    rec = bytearray(eh[pos:pos + size])
    require(size == (80 if start == SEARCH else 76) and rec[16] == 0 and
            int.from_bytes(rec[12:16], "little") == WINDOWS[start], "plain FDE extent")
    struct.pack_into("<Ii", rec, 4, fde + 4 - cie, start - (fde + 8))
    target = read(image, fde, size)
    require(rec == target, "plain FDE mismatch")
    return dict(fde=fde, cie=cie, lsda=None, linked_fde_hex=rec.hex(), target_fde_hex=target.hex(),
                fde_equal=True, lsda_hex=None, cie_hex=common.hex())


def unwind(image, obj, sym, start):
    fde, size, lsda, length = FRAMES[start]
    eh = obj.data[".eh_frame"]
    rel = {p: (k, a, s.name) for p, k, a, s in obj.operands(".eh_frame")}
    pos = only(p for p in rel if rel[p] == (2, 0, sym.section)) - 8
    name = ".gcc_except_table." + sym.name
    require(rel[pos + 17] == (2, 0, name), "LSDA fixup")
    cie = pos + 4 - struct.unpack_from("<I", eh, pos + 4)[0]
    require(rel[cie + 19] == (2, 0, "DW.ref.rust_eh_personality") and
            image.relative()[0x64EFA28] == 0x5CAD7B0, "CIE personality")
    common = bytearray(eh[cie:cie + 32])
    struct.pack_into("<i", common, 19, 0x64EFA28 - (CIE + 19))
    require(common == read(image, CIE, 32), "CIE mismatch")
    n = struct.unpack_from("<I", eh, pos)[0] + 4
    record = bytearray(eh[pos:pos+n])
    require(struct.unpack_from("<I", record, 12)[0] == WINDOWS[start] and record[16] == 4,
            "FDE extent")
    struct.pack_into("<I", record, 4, fde + 4 - CIE)
    struct.pack_into("<i", record, 8, start - (fde + 8))
    struct.pack_into("<i", record, 17, lsda - (fde + 17))
    target = read(image, fde, size)
    require(record == target, "FDE mismatch")
    table = obj.data[name]
    require(not list(obj.operands(name)) and len(table) == length and
            table == read(image, lsda, length), "LSDA mismatch")
    return dict(fde=fde, cie=CIE, lsda=lsda, linked_fde_hex=record.hex(), target_fde_hex=target.hex(),
                fde_equal=record == target, lsda_hex=table.hex(), cie_hex=common.hex())

EXPECTED_README_MD_SHA256 = 'c3dab4adc1ab145712c14fa526a541cb6d23556c248f23e7c86e523f1ec681a3'

def readme_md_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_README_MD_SHA256 else 'README.md'


def verify(image, objects):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md', 'rb').read()):
        raise AssertionError('README.md exact mismatch')
    refs = Inputs(image)
    methods, cache = symbols(objects)
    owner = {FIND: 0, SET: 1, COLLECT: 2, PRED: 0, SEARCH: 2, DROP: 2, SET_DROP: 1, IO_DROP: 0}
    counts = {FIND: 9, SET: 7, COLLECT: 23, PRED: 11, SEARCH: 4, DROP: 2, SET_DROP: 2, IO_DROP: 5}
    pending = {}
    frames = {}
    for va, size in WINDOWS.items():
        obj, sym = objects[owner[va]], methods[va]
        require(image.exact_fde(va) == (va, va + size) and sym.size == size, "complete extent")
        pending[va] = place(refs, obj, va, methods, cache)
        require(len(pending[va][2]) == counts[va], "operand count")
        check = unwind if va in FRAMES else plain_unwind
        frames[va] = check(image, obj, sym, va)
    # Only now read any of the eight function bodies.
    rows, linked_code = [], bytearray()
    for addr, (raw, linked, fields) in pending.items():
        offset = image.offset(addr)
        target = image.blob[offset:offset + len(raw)]
        if addr != COLLECT:
            require(digest(target) == refs.dependencies[addr], "prior helper identity")
        controls = negative_controls(raw, linked, target, fields)
        rows.append(dict(start=addr, end=addr+len(raw), target_file_offset=offset,
                         symbol=stable(methods[addr].name), source_offset=len(linked_code),
                         compiler_body_sha256=digest(raw), source_body_sha256=digest(linked),
                         target_body_sha256=digest(target), comparison=compare(raw, target, fields),
                         linked_comparison=compare(linked, target, []), relocations=[],
                         compiler_fields=fields, unwind=frames[addr], controls=controls))
        linked_code.extend(linked)
    data = dict(address=refs.word_va, size=len(refs.word), target_file_offset=image.offset(refs.word_va),
                section=".rodata", source_section=".rodata.cst4", source_offset=0,
                source_body_sha256=digest(refs.word),
                target_body_sha256=digest(read(image, refs.word_va, len(refs.word))))
    # The earlier unboxed build produced the right wrapper but a different
    # error drop ABI. Its separate one-unit predicate supplies a positive control.
    old = [Object(bytes.fromhex((HERE / "control" / f).read_text()))
           for f in ("find.hex", "predicate.hex")]
    control = old[0].method("8call_mut17h")
    other = old[1].method("7is_file28_")
    bad = old[0].data[control.section]
    require(control.size == 188 and bytes.fromhex("3d00800000") in bad and
            any("fs8metadata" in s.name for _, _, _, s in old[0].operands(control.section)),
            "unboxed predicate control")
    require(old[0].data[old[0].method("4base2fu4find17h").section] == pending[FIND][0] and
            old[1].data[other.section] == pending[PRED][0], "earlier compiler controls")
    alternative = dict(size=control.size, compiler_sha256=digest(bad), target_size=WINDOWS[PRED],
                       exact=False, wrapper_raw_equal=True, one_unit_predicate_raw_equal=True)
    return dict(target_sha256=SHA256, records=rows, data=[data], locations=refs.locations,
                witnesses=refs.witnesses, imports=refs.imports, unboxed_control=alternative), \
        bytes(linked_code), refs.word


def fresh(folder):
    # Choose definitions by their symbols and caller references, never by byte score.
    items = []
    for path in sorted(folder.glob("faprobe.base*.o")):
        raw = path.read_bytes()
        items.append((raw, Object(raw)))

    def containing(marker):
        return only((b, o, s) for b, o in items for s in o.symbols
                    if marker in s.name and s.kind == 2 and s.section)

    main, obj, find = containing("4base2fu4find17h")
    tree_name = only(s.name for _, _, _, s in obj.operands(find.section) if "set..BTreeSet" in s.name)
    tree, obj, aset = containing(tree_name)
    vec_name = only(s.name for _, _, _, s in obj.operands(aset.section) if "SpecFromIter" in s.name)
    collector, _, _ = containing(vec_name)
    cache = only(raw for raw, obj in items if any("9ARGUMENTS17h" in s.name and s.section
                                                  for s in obj.symbols))
    return [main, tree, collector, cache]


def archived():
    return [bytes.fromhex((HERE / (label + ".hex")).read_text()) for label in FILES]


def replay(folder=None):
    raw = fresh(folder) if folder else archived()
    report, code, literal = verify(load_image(), list(map(Object, raw)))
    require(report == json.loads((HERE / "comparison.json").read_bytes()) and
            code == bytes.fromhex((HERE / "linked.hex").read_text()) and
            literal == bytes.fromhex((HERE / "word.hex").read_text()), "record drift")
    for entry in report["records"]:
        n = entry["end"] - entry["start"]
        frame = entry["unwind"]
        print(f"0x{entry['start']:x} raw {entry['comparison']['raw_equal_bytes']}/{n}, "
              f"{len(entry['compiler_fields'])} placed, {n} exact linked bytes, "
              f"{entry['controls']['redirects_rejected']} redirects rejected"
              + (", CIE/FDE/LSDA equal" if frame["lsda"] else ", CIE/FDE equal"))
    print("0x459f44 entire .rodata.cst4 equals find, no relocations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, nargs="?")
    replay(parser.parse_args().build)
