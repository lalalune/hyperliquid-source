"""RE-007 #3916. Read compiler object relocations, #115 text, bindings and CFI."""
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-004-quote-enable-115"))
from census import DIGEST, ROOT, compare, fde_extents, frame, place, sha, word

PRUNE, WRITE = 0x3BF6520, 0x3BF9360
SDALLOC, RESUME, CLEAN, ONCE = 0x64DF4A0, 0x63F0A50, 0x64DF4C0, 0x64DF9F0
CELL = 0x64F01C0
# Each row is the expected symbol role and *base* VA, before applying A-P.
# The two state checks have an addend of +20 (cell + 24, minus 4).
ROOTS = {
    PRUNE: [
        ("13from_par_iter", 0x3C6D7B0), ("check_par_filter_map_res", 0x64E95E8),
        ("dying_next", 0x39094E0), ("11swap_remove", 0x4715D00),
        ("_rjem_sdallocx", SDALLOC), ("dying_next", 0x3905A40),
        ("_rjem_sdallocx", SDALLOC), ("dying_next", 0x390E190),
        ("_rjem_sdallocx", SDALLOC), ("dying_next", 0x39094E0),
        ("drop_in_place$LT$main..Map$LT$main..Key", 0x46EE9D0), ("panic_in_cleanup", CLEAN),
        ("drop_in_place$LT$main..Map$LT$u32", 0x3D0F040),
        ("drop_in_place$LT$main..Iter", 0x3D02C90), ("_Unwind_Resume", RESUME),
        ("panic_in_cleanup", CLEAN), ("panic_in_cleanup", CLEAN),
    ],
    WRITE: [
        ("10insert_mut", 0x4547210), ("5entry17h", 0x3CCCB60), ("10or_default", 0x3F18CA0),
        ("10user_entry", 0x3CD71F0), ("12insert_entry", 0x370EAE0),
        ("5GUARD", CELL), ("5GUARD", CELL), ("5GUARD", CELL),
        (".data.rel.ro.", 0x63FE250), (".data.rel.ro.", 0x63FE278),
        ("4Once4call", ONCE), ("anon.", 0x7C624D), ("anon.", 0x647DC88),
        ("expect_failed", 0x64DF770),
    ],
}
# Destinations of the additional matched definitions, in object RELA order.
SUPPORT = {
    0x46EE9D0: [SDALLOC, 0x39094E0], 0x3D0F040: [SDALLOC, 0x390E190],
    0x3D02C90: [SDALLOC, 0x39094E0],
    0x46DC2D0: [0x7DB7F2, 0x41CA900, 0x41CA780, 0x447168, 0x64DF6E8, 0x64E0918,
                SDALLOC, 0x64FFE80, 0x6411220, 0x6411248, ONCE, 0x6411220, 0x6411248,
                ONCE, SDALLOC, RESUME],
    0x3CCCB60: [0x3DCAA40, 0x392FCF0, 0x4555B00, 0x388A2D0, 0x392FCF0,
                0x4590EF0, SDALLOC, SDALLOC, RESUME, RESUME],
    0x3CD71F0: [0x3DC8FD0, 0x3905690, 0x4553FD0, 0x38966A0, SDALLOC, 0x3905690,
                0x64DFB50, RESUME, RESUME],
    0x370EAE0: [0x34CC660, 0x64DF480, 0x64DF490, 0x4585C0, 0x6465080, 0x64DF730],
}
MISSES = {0x3C6D7B0: 396, 0x39094E0: 938, 0x4715D00: 932, 0x3905A40: 938,
          0x390E190: 958, 0x4547210: 253, 0x3F18CA0: 430}
RELATIVE = {
    0x64E7910: PRUNE, 0x64E95E8: 0x46DC2D0, SDALLOC: 0x635DE30, CLEAN: 0x1680CAB,
    0x64E7D28: 0x3BFA400, 0x64E7D38: WRITE, 0x64E7D40: 0x3BFBEF0,
    ONCE: 0x5C87D50, 0x64DF770: 0x1680BD0, 0x64E0918: 0x64F06C0, 0x64DF6E8: 0x141E3A0,
    0x64DF480: 0x6355830, 0x64DF490: 0x141E251, 0x64DF730: 0x1680E60,
    0x64EFA28: 0x5CAD7B0, CELL: 0x1568DE0, 0x63FE268: 0x1568980, 0x63FE270: 0x155FD80,
    0x6411238: 0x1774C80, 0x6411240: 0x1774BF0,
}
SITES = {
    PRUNE: (0x64E7910, (0x2BE44FF, 0x54AECA3, 0x54BB52F)),
    WRITE: (0x64E7D38, (0x55C9809, 0x55CA5F9, 0x2C56249)),
}


def decoded(b, start):
    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    engine.detail = True
    ins = list(engine.disasm(b, start))
    if not (sum(i.size for i in ins) == len(b)):
        raise AssertionError()
    return ins


def symbol(elf, r):
    sym = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    return sym.name or elf.get_section(sym["st_shndx"]).name


def printable(name):
    # Only for output. Resolve the complete symbol spelling before abbreviating
    # compiler-local disambiguators that change across dependency checkout roots.
    name = re.sub(r"\.llvm\.\d+$", "", name)
    return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", name)


class Built:
    def __init__(self, folder):
        self.defs = {}
        self.objects = {}
        for path in sorted(folder.glob("*.rcgu.o")):
            if not path.name.startswith(("main.main.", "main.pfm.", "genesis.genesis.")):
                continue
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            if not (elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"):
                raise AssertionError()
            for s in elf.get_section_by_name(".symtab").iter_symbols():
                idx = s["st_shndx"]
                if not isinstance(idx, int) or not s["st_size"]:
                    continue
                if s["st_info"]["type"] == "STT_FUNC":
                    self.defs.setdefault(s.name, [])
                    self.defs[s.name].append((elf, idx, s))
                if s["st_info"]["type"] == "STT_OBJECT":
                    self.objects.setdefault(s.name, []).append((elf, idx, s))

    def function(self, name):
        name = name.removeprefix(".text.")
        (e, idx, s), = self.defs[name]
        sec = e.get_section(idx)
        if not (s["st_value"] == 0 and sec.data_size == s["st_size"] and sec["sh_flags"] & 4):
            raise AssertionError()
        rel = e.get_section_by_name(".rela" + sec.name)
        if not (rel["sh_info"] == idx):
            raise AssertionError()
        fields = [dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                       width=4, symbol=symbol(e, r)) for r in rel.iter_relocations()]
        return sec.data(), fields

    def data(self, caller, name):
        (e, _, _), = self.defs[caller.removeprefix(".text.")]
        sec = e.get_section_by_name(name)
        if sec is None:
            (e, idx, s), = self.objects[name]
            sec = e.get_section(idx)
            off, size = s["st_value"], s["st_size"]
            if not (off + size <= sec.data_size):
                raise AssertionError()
        else:
            off, size = 0, sec.data_size
        rel = e.get_section_by_name(".rela" + sec.name)
        refs = {}
        for r in rel.iter_relocations() if rel else ():
            if not off <= r["r_offset"] < off + size:
                continue
            if not (r["r_info_type"] == 1 and r["r_offset"] + 8 <= off + size):
                raise AssertionError()
            refs[r["r_offset"]-off] = (symbol(e, r), r["r_addend"])
        return sec.data()[off:off+size], refs, e

    def unwind(self, name, a, f):
        name = name.removeprefix(".text.")
        (e, idx, _), = self.defs[name]
        eh = e.get_section_by_name(".eh_frame").data()
        rel = {r["r_offset"]: r for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()}

        def pc32(off):
            r = rel[off]
            if not (r["r_info_type"] == 2 and r["r_addend"] == 0):
                raise AssertionError()
            return symbol(e, r)

        pc, = [p for p in rel if symbol(e, rel[p]) == e.get_section(idx).name]
        if not (pc32(pc) == ".text." + name):
            raise AssertionError()
        pos = pc - 8
        cpos = pos + 4 - word(eh, pos + 4)
        obj, cie = frame(eh, pos), frame(eh, cpos)
        linked, linked_cie = frame(IMAGE, f["fde"]), frame(IMAGE, f["cie"])
        if not (word(obj, 12) == f["end"] - a):
            raise AssertionError()
        if not (f["fde"] + 8 + word(linked, 8) == a):
            raise AssertionError()
        if not (f["fde"] + 4 - word(linked, 4) == f["cie"]):
            raise AssertionError()
        table = b""
        if f["lsda"] is None:
            if not (cie == linked_cie and obj[12:] == linked[12:]):
                raise AssertionError()
        else:
            if not (pc32(cpos + 19) == "DW.ref.rust_eh_personality"):
                raise AssertionError()
            if not (pc32(pos + 17) == ".gcc_except_table." + name):
                raise AssertionError()
            if not (cie[:19] == linked_cie[:19] and cie[23:] == linked_cie[23:]):
                raise AssertionError()
            if not (f["cie"] + 19 + word(linked_cie, 19) == 0x64EFA28):
                raise AssertionError()
            if not (f["fde"] + 17 + word(linked, 17) == f["lsda"]):
                raise AssertionError()
            if not (obj[12:17] == linked[12:17] and obj[21:] == linked[21:]):
                raise AssertionError()
            table = e.get_section_by_name(pc32(pos + 17)).data()
            if not (table == read(f["lsda"], len(table))):
                raise AssertionError()
        return dict(obj_fde=obj.hex(), target_fde=linked.hex(), obj_cie=cie.hex(),
                    target_cie=linked_cie.hex(), lsda=table.hex())


def read(a, size):
    off, = ELF.address_offsets(a, size)
    return IMAGE[off:off+size]


def bindings():
    rel = ELF.get_section_by_name(".rela.dyn")
    ptr = {p: v for p, k, v in struct.iter_unpack("<QQq", rel.data()) if k == 8}
    for p, v in RELATIVE.items():
        if not (ptr[p] == v and (v in FDES or v == 0x64F06C0)):
            raise AssertionError()
    for section, p, kind, name in ((".rela.dyn", 0x64DFB50, 6, "memcmp"),
                                    (".rela.plt", 0x64EE178, 7, "_Unwind_Resume")):
        for site, info, add in struct.iter_unpack("<QQq", ELF.get_section_by_name(section).data()):
            if site == p:
                if not (info & 0xffffffff == kind and add == 0):
                    raise AssertionError()
                if not (ELF.get_section_by_name(".dynsym").get_symbol(info >> 32).name == name):
                    raise AssertionError()
                break
        else:
            raise AssertionError(hex(p))
    stub = read(RESUME, 6)
    if not (stub[:2] == b"\xff\x25" and RESUME + 6 + word(stub, 2) == 0x64EE178):
        raise AssertionError()
    return ptr


def directional(va, dest, rows, bases):
    # Check every target operand separately from byte comparison. The immediate
    # or RIP displacement must be the compiler's complete four-byte field.
    ins = decoded(dest, va)
    by_end = {i.address + i.size - va: i for i in ins}
    expect = []
    for j, (r, (part, base)) in enumerate(zip(rows, bases, strict=True)):
        off = r["offset"]
        i = by_end[off+4]
        add = 20 if va == WRITE and j in (5, 7) else -4
        if i.mnemonic == "call" and i.bytes[0] == 0xE8:
            if not (i.imm_size == 4 and (base in FDES or base == RESUME)):
                raise AssertionError()
            kind, addr = 4, i.operands[0].imm
        else:
            if not (i.mnemonic in ("call", "jmp", "lea", "mov", "movzx") and i.disp_size == 4):
                raise AssertionError()
            if not (i.operands[-1].mem.base == cs.x86.X86_REG_RIP):
                raise AssertionError()
            kind = 9 if base in RELATIVE and base != CELL or base == 0x64DFB50 else 2
            addr = i.address + i.size + i.disp
        if not (addr == base + add + 4 and part in r["symbol"]):
            raise AssertionError()
        if va in ROOTS:
            if not ((kind in (4, 9)) == (i.mnemonic == "call")):
                raise AssertionError()
        expect.append((off, kind, part, base, add))
    if va in ROOTS:
        if not (sum(i.mnemonic == "call" for i in ins) == sum(k in (4, 9) for _, k, *_ in expect)):
            raise AssertionError()
        starts = {i.address for i in ins}
        for i in ins:
            if i.group(cs.CS_GRP_JUMP):
                if not (i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in starts):
                    raise AssertionError()
    return expect, len(ins)


def incoming(root):
    slot, sites = SITES[root]
    if not (PTR[slot] == root):
        raise AssertionError()
    result = {}
    for pc in sites:
        (lo, f), = [(a, f) for a, f in FDES.items() if a <= pc < f["end"]]
        ins = {i.address: i for i in decoded(read(lo, f["end"] - lo), lo)}
        if not (ins[pc].mnemonic == "call" and read(pc, 6) == b"\xff\x15" + struct.pack("<i", slot-pc-6)):
            raise AssertionError()
        if root == PRUNE:
            if not (ins[pc-15].mnemonic == "lea" and ins[pc-15].op_str == "rdi, [rax + 0x80]"):
                raise AssertionError()
        else:
            for off, other in ((0x110, 0x64E7D28), (0x83d, 0x64E7D40)):
                call = ins[lo+off]
                if not (call.mnemonic == "call" and call.address + call.size + call.disp == other):
                    raise AssertionError()
            if not (pc == lo + 0x829):
                raise AssertionError()
        result[hex(pc)] = dict(caller=hex(lo), slot=hex(slot), tail=read(pc-15, 21).hex())
    return result


def semantics():
    # Establish the path to the actual #115 bucket filter and the swap helper.
    calls = {
        0x3C6D7F0: 0x3D9E390, 0x3D9E425: 0x3EBFB40, 0x3EBFBB9: 0x3914F90,
        0x391501B: 0x3CE9C80, 0x391504F: 0x3D22800, 0x391510B: 0x4717440,
        0x3915139: 0x3EE6740, 0x4715E8C: 0x3ED5DE0, 0x47174B4: 0x45927A0,
        0x3C6D827: 0x3D99FF0, 0x3C6D899: 0x4564BA0, 0x3CE9D0F: 0x454F6F0,
        0x3CE9EA6: 0x38777B0,
    }
    anchors = {
        0x3914FC8: "imul rbp, rdx, 0x70", 0x3915020: "cmp qword ptr [r15 + 0x18], 0",
        0x391505C: "or rax, qword ptr [r15 + 0x40]", 0x3915069: "je 0x3915000",
        0x3915079: "lea r13, [r15 + 0x58]", 0x3915081: "imul r12, rax, 0x510",
        0x39150C2: "je 0x3915143", 0x3915141: "je 0x39150c4",
        0x47174AC: "mov edx, 0x14", 0x3C6D83B: "cmp rdx, 0x40", 0x3C6D83F: "jbe 0x3c6d87a",
        0x3CE9EBC: "cmp rax, 0x20", 0x3ED5F2A: "dec r14", 0x3ED5F2D: "imul rsi, r14, 0x70",
        0x454F73B: "mov r9, qword ptr [r10]", 0x454F73E: "or r9, qword ptr [r10 - 8]",
        0x454F742: "je 0x454f763", 0x3877824: "lea r9, [r8 + r8*2]",
        0x3877828: "mov r10, qword ptr [rdi + r9*8 + 0x68]",
        0x387782D: "or r10, qword ptr [rdi + r9*8 + 0x60]", 0x3877832: "je 0x38778fd",
        0x3ED5F8B: "mov qword ptr [r15 + 0x10], r14", 0x3BF9410: "mov rdx, r14",
        0x3CD721D: "cmp rax, 0x20", 0x3CD737F: "cmp qword ptr [r15 + 0x18], 0x3f",
    }
    for at, dst in calls.items():
        if not (dst in FDES):
            raise AssertionError()
        anchors[at] = f"call {dst:#x}"
    result = {}
    for a, f in FDES.items():
        sites = [at for at in anchors if a <= at < f["end"]]
        if sites:
            ins = {i.address: i for i in decoded(read(a, f["end"] - a), a)}
            for at in sites:
                i = ins[at]
                if not (i.mnemonic + " " + i.op_str == anchors[at]):
                    raise AssertionError((hex(at), i.op_str))
                result[hex(at)] = [hex(a), i.bytes.hex(), anchors[at]]
    if not (len(result) == len(anchors)):
        raise AssertionError()
    return result


def payloads(build, name, fields, va):
    check = {}
    indices = {WRITE: (5, 8, 9, 11, 12), 0x46DC2D0: (0, 3, 8, 9), 0x370EAE0: (3, 4)}
    for j in indices.get(va, ()):
        base = ROOTS[va][j][1] if va == WRITE else SUPPORT[va][j]
        raw, refs, e = build.data(name, fields[j]["symbol"])
        target = read(base, len(raw))
        row = dict(object=raw.hex(), target=target.hex())
        if base == CELL:
            if not (raw == target == bytes(24) + struct.pack("<Q", 3)):
                raise AssertionError()
            if not (list(refs) == [0] and "call_once" in refs[0][0]):
                raise AssertionError()
        elif base in (0x63FE250, 0x6411220):
            if not (raw == target == struct.pack("<5Q", 0, 8, 8, 0, 0)):
                raise AssertionError()
            if not (list(refs) == [24, 32] and "vtable.shim" in refs[24][0] and "call_once_force" in refs[32][0]):
                raise AssertionError()
        elif base in (0x63FE278, 0x6411248, 0x6465080, 0x647DC88):
            n, l, col = struct.unpack("<QII", target[8:])
            file = read(PTR[base], n)
            local, add = refs[0]
            section = e.get_section_by_name(local)
            source = section.data() if section else build.data(name, local)[0]
            m, line, column = struct.unpack("<QII", raw[8:])
            localfile = source[add:add+m]
            row.update(target_location=[file.decode(), l, col],
                       object_location=[localfile.decode(), line, column])
            if base == 0x647DC88:
                if not ((file, l, col) == (b"base/src/l1_map/entry.rs", 64, 17)):
                    raise AssertionError()
                if not (localfile == b"genesis/map.rs" and raw != target):
                    raise AssertionError()
            else:
                if not (file == localfile and raw == target):
                    raise AssertionError()
                if not ((l, col) == ((670, 9) if base == 0x6465080 else (219, 20))):
                    raise AssertionError()
            refs = {}
        else:
            if not (raw == target):
                raise AssertionError()
            if base == 0x7C624D:
                if not (raw == b"Out of bounds access"):
                    raise AssertionError()
            if base == 0x7DB7F2:
                if not (raw == b"large par_filter_map res"):
                    raise AssertionError()
        if refs:
            row["bindings"] = {str(off): [printable(sym), a, hex(PTR[base+off])]
                               for off, (sym, a) in refs.items()}
        check[hex(base)] = row
    return check


def reject_damage(va, raw, target, fields, expect):
    # Neither a changed field nor an unmasked opcode may survive placement.
    def rejects(b, operands):
        try:
            place(va, raw, fields, operands, b)
        except AssertionError:
            return
        raise AssertionError("undetected mutation")

    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        rejects(bad, expect)
    for j, (o, k, text, addr, add) in enumerate(expect):
        alt = expect.copy()
        alt[j] = o, k, text, addr + 1, add
        rejects(target, alt)
    for delta in (-1, 1):
        rejects(read(va+delta, len(target)), expect)
    if not (not compare(raw, bytes([target[0] ^ 1]) + target[1:], fields)["relocation_qualified"]):
        raise AssertionError()


def witness(build, name, a, out, verbose):
    raw, fields = build.function(name)
    f = FDES[a]
    dest = read(a, f["end"] - a)
    rec = dict(start=a, end=f["end"], fde=f, symbol=printable(name),
               target_body_sha256=sha(dest), source_body_sha256=sha(raw),
               source_offset=len(out), length=len(raw),
               relocations=[dict(r, symbol=printable(r["symbol"])) for r in fields])
    out.extend(raw)
    if a in MISSES:
        if not (len(raw) == MISSES[a]):
            raise AssertionError()
        if len(raw) == len(dest):
            diff = compare(raw, dest, fields)
            if not (not diff["relocation_qualified"]):
                raise AssertionError()
            rec["different_non_relocation_bytes"] = len(diff["non_relocation_difference_offsets"])
        if verbose:
            print(hex(a), "unmatched", len(raw), "/", len(dest), "bytes",
                  rec.get("different_non_relocation_bytes", "unequal extent"))
        return rec
    if not (len(raw) == len(dest)):
        raise AssertionError()
    roles = ROOTS[a] if a in ROOTS else [("", addr) for addr in SUPPORT[a]]
    expect, count = directional(a, dest, fields, roles)
    placed = place(a, raw, fields, expect, dest)
    stats = compare(raw, dest, fields)
    if not (stats["relocation_qualified"] and not stats["raw_equal"]):
        raise AssertionError()
    rec.update(comparison=stats, instructions=count, placed_sha256=placed,
               bases=[hex(addr) for _, addr in roles], unwind=build.unwind(name, a, f),
               payloads=payloads(build, name, fields, a))
    if verbose:
        print(hex(a), f'{stats["raw_equal_bytes"]}/{len(raw)} raw,',
              stats["non_relocation_bytes"], "outside", len(fields), "fields,",
              count, "instructions, LSDA", len(rec["unwind"]["lsda"])//2, "B")
    if a in ROOTS:
        rec.update(callers=incoming(a), target_hex=dest.hex())
        candidates = [v for v, row in FDES.items() if row["end"]-v == len(raw)]
        rec["same_length_fdes"] = len(candidates)
        rec["masked_matches"] = [v for v in candidates
                                 if compare(raw, read(v, len(raw)), fields)["relocation_qualified"]]
        if not (rec["masked_matches"] == [a]):
            raise AssertionError()
        reject_damage(a, raw, dest, fields, expect)
        if verbose:
            for row, role in zip(fields, roles, strict=True):
                print(f'  +{row["offset"]:#x} kind={row["kind"]} add={row["addend"]}',
                      hex(role[1]), row["symbol"])
            print("  unique among", len(candidates), "same-length FDEs, 3 callers, flipped every byte,",
                  "shifted every referent and both boundaries rejected")
    return rec


def run(folder, verbose):
    bodies, helpers = bytearray(), bytearray()
    records, support = [], {}
    for root, path, stem in ((PRUNE, "prune", "5prune17h"), (WRITE, "writer", "11write_users17h")):
        build = Built(folder / path)
        name, = [n for n in build.defs if stem in n]
        records.append(witness(build, name, root, bodies, verbose))
        _, fields = build.function(name)
        seen = {}
        for r, (_, base) in zip(fields, ROOTS[root], strict=True):
            addr = RELATIVE.get(base, base)
            if addr not in SUPPORT and addr not in MISSES:
                continue
            if addr in seen:
                if not (seen[addr] == r["symbol"]):
                    raise AssertionError()
            else:
                if not (r["symbol"] not in seen.values()):
                    raise AssertionError()
                seen[addr] = r["symbol"]
                support[addr] = witness(build, r["symbol"], addr, helpers, verbose)
        if root == PRUNE:
            for a, j in ((0x46EE9D0, 2), (0x3D0F040, 7), (0x3D02C90, 2)):
                _, rel = build.function(seen[a])
                if not (rel[0]["symbol"] == "_rjem_sdallocx"):
                    raise AssertionError()
                if not (rel[1]["symbol"] == fields[j]["symbol"]):
                    raise AssertionError()
        else:
            if not (fields[5]["symbol"] == fields[6]["symbol"] == fields[7]["symbol"]):
                raise AssertionError()
    if not (support.keys() == SUPPORT.keys() | MISSES.keys()):
        raise AssertionError()
    return records, list(support.values()), bodies, helpers


def comparable_report(data, verbose):
    # Moving the vendored Cargo paths changes the hash part of eleven Rust
    # names. Retain the original report and compare a copy. This happens
    # after exact intra-build lookup and two identical same-root reports.
    report = json.loads(data)
    support = {r["start"]: r for r in report["support"]}
    root = report["records"][0]
    seen = {}

    def check(holder, key, stem):
        sym = holder[key]
        if not (re.search(re.escape(stem) + r"17h[0-9a-f]{16}E$", sym)):
            raise AssertionError()
        short = sym[:-20]
        if not (seen.setdefault(short, sym) == sym):
            raise AssertionError()
        holder[key] = short

    for i, va, stem in ((0, 0x3C6D7B0, "13from_par_iter"), (3, 0x4715D00, "11swap_remove")):
        call = root["relocations"][i]
        if not (call["symbol"] == support[va]["symbol"] and root["bases"][i] == hex(va)):
            raise AssertionError()
        check(call, "symbol", stem)
        check(support[va], "symbol", stem)
    for va, specs in (
        (0x3C6D7B0, [(0, "10par_extend"), (1, "8dedup_by"),
                     (4, "25insertion_sort_shift_left"), (5, "14driftsort_main")]),
        (0x4715D00, [(0, "3pop"), (4, "16swap_remove_full")]),
        (0x46DC2D0, [(5, "13STATIC_CONFIG")]),
    ):
        for i, stem in specs:
            check(support[va]["relocations"][i], "symbol", stem)
    table = support[0x46DC2D0]["payloads"]["0x6411220"]["bindings"]
    check(table["24"], 0, "vtable.shim$u7d$$u7d$")
    check(table["32"], 0, "call_once_force28_$u7b$$u7b$closure$u7d$$u7d$")
    if not (len(seen) == 11):
        raise AssertionError()
    if verbose:
        print("Fresh report", sha(data))
        for sym in seen.values():
            print("  path-sensitive", sym)
    return (json.dumps(report, indent=2) + "\n").encode()


def main(path, write):
    global IMAGE, ELF, FDES, PTR
    IMAGE = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if not (sha(IMAGE) == DIGEST):
        raise AssertionError()
    ELF = ELFFile(io.BytesIO(IMAGE))
    FDES = {f["start"]: f for f in fde_extents(IMAGE)[1] if f["section"] == ".text"}
    PTR = bindings()
    anchors = semantics()
    first = run(path/"a", True)
    if not (first == run(path/"b", False)):
        raise AssertionError()
    records, support, bodies, helpers = first
    prev = (HERE.parent / "RE-007-risk-spot-prune/prune.bin").read_bytes()
    if not (sha(prev) == "d72b7b1e749e7f7d4b40555b1a7c8a2b00b7d9095dc7a6c628daa9092b8dd0ea"):
        raise AssertionError()
    owned = Built(path/"a/owned")
    name, = [n for n in owned.defs if "11write_users17h" in n]
    raw, fields = owned.function(name)
    if not (len(prev) == 1103 and len(raw) == 597 and "5entry17h" in fields[3]["symbol"]):
        raise AssertionError()
    print("Prior prune 1103 vs 1061. Writer with owned key 597 vs 555. Extent mismatches, no masks.")
    report = dict(target_sha256=DIGEST, records=records, support=support, anchors=anchors,
                  relative={hex(k): hex(v) for k, v in RELATIVE.items()},
                  prior_prune_sha256=sha(prev), owned_writer=dict(body_hex=raw.hex(),
                  relocations=[dict(r, symbol=printable(r["symbol"])) for r in fields]))
    print("Two matching builds. Two selected FDEs, 1501/1616 raw, 1492/1492 outside 31 fields.")
    if not (sum(r["comparison"]["raw_equal_bytes"] for r in records) == 1501):
        raise AssertionError()
    for n, data in (("records.json", (json.dumps(report,indent=2)+"\n").encode()),
                    ("bodies.bin", bodies), ("helpers.bin", helpers)):
        if write:
            (HERE/n).write_bytes(data)
        archive = (HERE/n).read_bytes()
        if n == "records.json":
            keys = comparable_report(data, True)
            if not (keys == comparable_report(archive, False)):
                raise AssertionError()
            print("Same data and symbol stems across checkout paths", sha(keys))
        else:
            if not (archive == data):
                raise AssertionError(n)
        print(sha(archive), n)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run with Python assertions enabled")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
