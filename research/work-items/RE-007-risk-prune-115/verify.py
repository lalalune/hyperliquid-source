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
    assert sum(i.size for i in ins) == len(b)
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
            assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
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
        assert s["st_value"] == 0 and sec.data_size == s["st_size"] and sec["sh_flags"] & 4
        rel = e.get_section_by_name(".rela" + sec.name)
        assert rel["sh_info"] == idx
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
            assert off + size <= sec.data_size
        else:
            off, size = 0, sec.data_size
        rel = e.get_section_by_name(".rela" + sec.name)
        refs = {}
        for r in rel.iter_relocations() if rel else ():
            if not off <= r["r_offset"] < off + size:
                continue
            assert r["r_info_type"] == 1 and r["r_offset"] + 8 <= off + size
            refs[r["r_offset"]-off] = (symbol(e, r), r["r_addend"])
        return sec.data()[off:off+size], refs, e

    def unwind(self, name, a, f):
        name = name.removeprefix(".text.")
        (e, idx, _), = self.defs[name]
        eh = e.get_section_by_name(".eh_frame").data()
        rel = {r["r_offset"]: r for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()}

        def pc32(off):
            r = rel[off]
            assert r["r_info_type"] == 2 and r["r_addend"] == 0
            return symbol(e, r)

        pc, = [p for p in rel if symbol(e, rel[p]) == e.get_section(idx).name]
        assert pc32(pc) == ".text." + name
        pos = pc - 8
        cpos = pos + 4 - word(eh, pos + 4)
        obj, cie = frame(eh, pos), frame(eh, cpos)
        linked, linked_cie = frame(IMAGE, f["fde"]), frame(IMAGE, f["cie"])
        assert word(obj, 12) == f["end"] - a
        assert f["fde"] + 8 + word(linked, 8) == a
        assert f["fde"] + 4 - word(linked, 4) == f["cie"]
        table = b""
        if f["lsda"] is None:
            assert cie == linked_cie and obj[12:] == linked[12:]
        else:
            assert pc32(cpos + 19) == "DW.ref.rust_eh_personality"
            assert pc32(pos + 17) == ".gcc_except_table." + name
            assert cie[:19] == linked_cie[:19] and cie[23:] == linked_cie[23:]
            assert f["cie"] + 19 + word(linked_cie, 19) == 0x64EFA28
            assert f["fde"] + 17 + word(linked, 17) == f["lsda"]
            assert obj[12:17] == linked[12:17] and obj[21:] == linked[21:]
            table = e.get_section_by_name(pc32(pos + 17)).data()
            assert table == read(f["lsda"], len(table))
        return dict(obj_fde=obj.hex(), target_fde=linked.hex(), obj_cie=cie.hex(),
                    target_cie=linked_cie.hex(), lsda=table.hex())


def read(a, size):
    off, = ELF.address_offsets(a, size)
    return IMAGE[off:off+size]


def bindings():
    rel = ELF.get_section_by_name(".rela.dyn")
    ptr = {p: v for p, k, v in struct.iter_unpack("<QQq", rel.data()) if k == 8}
    for p, v in RELATIVE.items():
        assert ptr[p] == v and (v in FDES or v == 0x64F06C0)
    for section, p, kind, name in ((".rela.dyn", 0x64DFB50, 6, "memcmp"),
                                    (".rela.plt", 0x64EE178, 7, "_Unwind_Resume")):
        for site, info, add in struct.iter_unpack("<QQq", ELF.get_section_by_name(section).data()):
            if site == p:
                assert info & 0xffffffff == kind and add == 0
                assert ELF.get_section_by_name(".dynsym").get_symbol(info >> 32).name == name
                break
        else:
            raise AssertionError(hex(p))
    stub = read(RESUME, 6)
    assert stub[:2] == b"\xff\x25" and RESUME + 6 + word(stub, 2) == 0x64EE178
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
            assert i.imm_size == 4 and (base in FDES or base == RESUME)
            kind, addr = 4, i.operands[0].imm
        else:
            assert i.mnemonic in ("call", "jmp", "lea", "mov", "movzx") and i.disp_size == 4
            assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
            kind = 9 if base in RELATIVE and base != CELL or base == 0x64DFB50 else 2
            addr = i.address + i.size + i.disp
        assert addr == base + add + 4 and part in r["symbol"]
        if va in ROOTS:
            assert (kind in (4, 9)) == (i.mnemonic == "call")
        expect.append((off, kind, part, base, add))
    if va in ROOTS:
        assert sum(i.mnemonic == "call" for i in ins) == sum(k in (4, 9) for _, k, *_ in expect)
        starts = {i.address for i in ins}
        for i in ins:
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in starts
    return expect, len(ins)


def incoming(root):
    slot, sites = SITES[root]
    assert PTR[slot] == root
    result = {}
    for pc in sites:
        (lo, f), = [(a, f) for a, f in FDES.items() if a <= pc < f["end"]]
        ins = {i.address: i for i in decoded(read(lo, f["end"] - lo), lo)}
        assert ins[pc].mnemonic == "call" and read(pc, 6) == b"\xff\x15" + struct.pack("<i", slot-pc-6)
        if root == PRUNE:
            assert ins[pc-15].mnemonic == "lea" and ins[pc-15].op_str == "rdi, [rax + 0x80]"
        else:
            for off, other in ((0x110, 0x64E7D28), (0x83d, 0x64E7D40)):
                call = ins[lo+off]
                assert call.mnemonic == "call" and call.address + call.size + call.disp == other
            assert pc == lo + 0x829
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
        assert dst in FDES
        anchors[at] = f"call {dst:#x}"
    result = {}
    for a, f in FDES.items():
        sites = [at for at in anchors if a <= at < f["end"]]
        if sites:
            ins = {i.address: i for i in decoded(read(a, f["end"] - a), a)}
            for at in sites:
                i = ins[at]
                assert i.mnemonic + " " + i.op_str == anchors[at], (hex(at), i.op_str)
                result[hex(at)] = [hex(a), i.bytes.hex(), anchors[at]]
    assert len(result) == len(anchors)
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
            assert raw == target == bytes(24) + struct.pack("<Q", 3)
            assert list(refs) == [0] and "call_once" in refs[0][0]
        elif base in (0x63FE250, 0x6411220):
            assert raw == target == struct.pack("<5Q", 0, 8, 8, 0, 0)
            assert list(refs) == [24, 32] and "vtable.shim" in refs[24][0] and "call_once_force" in refs[32][0]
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
                assert (file, l, col) == (b"base/src/l1_map/entry.rs", 64, 17)
                assert localfile == b"genesis/map.rs" and raw != target
            else:
                assert file == localfile and raw == target
                assert (l, col) == ((670, 9) if base == 0x6465080 else (219, 20))
            refs = {}
        else:
            assert raw == target
            if base == 0x7C624D:
                assert raw == b"Out of bounds access"
            if base == 0x7DB7F2:
                assert raw == b"large par_filter_map res"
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
    assert not compare(raw, bytes([target[0] ^ 1]) + target[1:], fields)["relocation_qualified"]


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
        assert len(raw) == MISSES[a]
        if len(raw) == len(dest):
            diff = compare(raw, dest, fields)
            assert not diff["relocation_qualified"]
            rec["different_non_relocation_bytes"] = len(diff["non_relocation_difference_offsets"])
        if verbose:
            print(hex(a), "unmatched", len(raw), "/", len(dest), "bytes",
                  rec.get("different_non_relocation_bytes", "unequal extent"))
        return rec
    assert len(raw) == len(dest)
    roles = ROOTS[a] if a in ROOTS else [("", addr) for addr in SUPPORT[a]]
    expect, count = directional(a, dest, fields, roles)
    placed = place(a, raw, fields, expect, dest)
    stats = compare(raw, dest, fields)
    assert stats["relocation_qualified"] and not stats["raw_equal"]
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
        assert rec["masked_matches"] == [a]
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
                assert seen[addr] == r["symbol"]
            else:
                assert r["symbol"] not in seen.values()
                seen[addr] = r["symbol"]
                support[addr] = witness(build, r["symbol"], addr, helpers, verbose)
        if root == PRUNE:
            for a, j in ((0x46EE9D0, 2), (0x3D0F040, 7), (0x3D02C90, 2)):
                _, rel = build.function(seen[a])
                assert rel[0]["symbol"] == "_rjem_sdallocx"
                assert rel[1]["symbol"] == fields[j]["symbol"]
        else:
            assert fields[5]["symbol"] == fields[6]["symbol"] == fields[7]["symbol"]
    assert support.keys() == SUPPORT.keys() | MISSES.keys()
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
        assert re.search(re.escape(stem) + r"17h[0-9a-f]{16}E$", sym)
        short = sym[:-20]
        assert seen.setdefault(short, sym) == sym
        holder[key] = short

    for i, va, stem in ((0, 0x3C6D7B0, "13from_par_iter"), (3, 0x4715D00, "11swap_remove")):
        call = root["relocations"][i]
        assert call["symbol"] == support[va]["symbol"] and root["bases"][i] == hex(va)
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
    assert len(seen) == 11
    if verbose:
        print("Fresh report", sha(data))
        for sym in seen.values():
            print("  path-sensitive", sym)
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()


def main(path, write):
    global IMAGE, ELF, FDES, PTR
    IMAGE = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(IMAGE) == DIGEST
    ELF = ELFFile(io.BytesIO(IMAGE))
    FDES = {f["start"]: f for f in fde_extents(IMAGE)[1] if f["section"] == ".text"}
    PTR = bindings()
    anchors = semantics()
    first = run(path/"a", True)
    assert first == run(path/"b", False)
    records, support, bodies, helpers = first
    prev = (HERE.parent / "RE-007-risk-spot-prune/prune.bin").read_bytes()
    assert sha(prev) == "d72b7b1e749e7f7d4b40555b1a7c8a2b00b7d9095dc7a6c628daa9092b8dd0ea"
    owned = Built(path/"a/owned")
    name, = [n for n in owned.defs if "11write_users17h" in n]
    raw, fields = owned.function(name)
    assert len(prev) == 1103 and len(raw) == 597 and "5entry17h" in fields[3]["symbol"]
    print("Prior prune 1103 vs 1061. Writer with owned key 597 vs 555. Extent mismatches, no masks.")
    report = dict(target_sha256=DIGEST, records=records, support=support, anchors=anchors,
                  relative={hex(k): hex(v) for k, v in RELATIVE.items()},
                  prior_prune_sha256=sha(prev), owned_writer=dict(body_hex=raw.hex(),
                  relocations=[dict(r, symbol=printable(r["symbol"])) for r in fields]))
    print("Two matching builds. Two selected FDEs, 1501/1616 raw, 1492/1492 outside 31 fields.")
    assert sum(r["comparison"]["raw_equal_bytes"] for r in records) == 1501
    for n, data in (("records.json", (json.dumps(report,indent=2, sort_keys=True)+"\n").encode()),
                    ("bodies.bin", bodies), ("helpers.bin", helpers)):
        if write:
            (HERE/n).write_bytes(data)
        archive = (HERE/n).read_bytes()
        if n == "records.json":
            keys = comparable_report(data, True)
            assert keys == comparable_report(archive, False)
            print("Same data and symbol stems across checkout paths", sha(keys))
        else:
            assert archive == data, n
        print(sha(archive), n)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run with Python assertions enabled")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
