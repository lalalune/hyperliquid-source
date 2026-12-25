"""Instruction witnesses for ABI offsets and branch choices, static only."""
from bisect import bisect_right
from functools import lru_cache

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from compiler import check, digest
from place import changes


class Trace:
    def __init__(self, image, registry, constructed):
        self.e = image
        self.registry = registry
        self.starts = sorted(image.file.fdes)
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.constructed = constructed
        self.sites, self.hashes = {}, {}

    @lru_cache(maxsize=None)
    def function(self, root):
        n = self.e.file.fdes[root]["end"] - root
        code = self.e.read(root, n)
        if root in self.constructed:
            check(code == self.constructed[root], f"reconstruction {root:#x}")
        else:
            check(self.registry.function(root)[:2] == ("equal", n), f"whole function {root:#x}")
        body = {i.address: i for i in self.md.disasm(code, root)}
        check(sum(i.size for i in body.values()) == n, f"incomplete decode {root:#x}")
        self.hashes[hex(root)] = [n, digest(code)]
        return body

    def at(self, pc, mnemonic=None):
        root = self.starts[bisect_right(self.starts, pc)-1]
        insn = self.function(root)[pc]
        if mnemonic:
            check(insn.mnemonic == mnemonic, f"mnemonic {pc:#x}")
        self.sites[pc] = root, insn
        return insn

    def direct(self, pc, target, mnemonic="call"):
        op = self.at(pc, mnemonic).operands[0]
        check(op.type == X86_OP_IMM, f"direct {pc:#x}")
        if isinstance(target, str):
            check(self.e.plt(op.imm)[0] == target, f"PLT {pc:#x}")
        else:
            check(op.imm == target, f"direct target {pc:#x}")
            if mnemonic == "call":
                self.function(target)

    def rip(self, pc, mnemonic):
        insn = self.at(pc, mnemonic)
        [mem] = [o.mem for o in insn.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
        return pc + insn.size + mem.disp

    def got(self, pc, target, mnemonic="call"):
        slot = self.rip(pc, mnemonic)
        check(self.e.got(slot)[0] == target, f"GOT target {pc:#x}")
        if isinstance(target, int):
            self.function(target)
        return slot

    def mem(self, pc, displacement, width, first=False):
        i = self.at(pc)
        m = i.operands[0 if first else -1]
        check(m.type == X86_OP_MEM and m.mem.disp == displacement and m.size == width,
              f"field offset or width {pc:#x}")
        return i

    def imm(self, pc):
        op = self.at(pc).operands[-1]
        check(op.type == X86_OP_IMM, f"expected immediate {pc:#x}")
        return op.imm

    def fields(self, records):
        for row in records.values():
            start = int(row["start"], 16)
            for field in row["relocations"]:
                kind = field["kind"]
                site = start + field["offset"]
                width = {2: 3, 4: 1, 9: 2}[kind]
                pc = site - width
                i = self.at(pc)
                check(pc + i.size == site + 4, "instruction extent")
                expected = int(field["symbol_address"], 16)
                if kind == 9:
                    check(self.rip(pc, "call") == expected, "indirect compiler edge")
                elif kind == 4:
                    self.direct(pc, field["symbol"] if self.e.section(expected) == ".plt" else expected)
                else:
                    check(i.mnemonic in ("lea", "movups") and
                          self.rip(pc, i.mnemonic) == expected + field["addend"] + 4,
                          "direct data reference")

    def sites_tsv(self):
        rows = ["fde\tpc\tbytes\tinstruction\tresolved"]
        for pc, (root, i) in sorted(self.sites.items()):
            comment = "-"
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    dest = pc + i.size + op.mem.disp
                    comment = hex(dest)
                    if dest in self.e.dyn:
                        target = self.e.dyn[dest][-1]
                        comment += " -> " + (hex(target) if isinstance(target, int) else target)
                elif op.type == X86_OP_IMM and i.mnemonic in ("call", "jmp"):
                    if self.e.section(op.imm) == ".plt":
                        comment = self.e.plt(op.imm)[0]
            rows.append(f"{root:#x}\t{pc:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\t{comment}")
        return ("\n".join(rows) + "\n").encode()


def compression_control(t, data):
    # These are fresh GCC objects, before any linking. The already registered
    # full C++ match is a separate check. The compiler toggle should alter
    # precisely one byte outside its 25 displacement fields.
    pos, neg = data["options"], data["no-snappy"]
    check(pos["fields"] == neg["fields"] and len(pos["fields"]) == 25, "GCC fields")
    a, b = bytes.fromhex(pos["code"]), bytes.fromhex(neg["code"])
    check(digest(a) == pos["sha256"] and digest(b) == neg["sha256"], "GCC source")
    pc = 0x60b3fb0
    n = len(a)
    check(len(b) == n == 1303 and t.registry.function(pc)[:2] == ("equal", n), "native basis")
    actual = t.e.read(pc, n)
    mask = {j for f in pos["fields"] for j in range(f["offset"], f["offset"]+4)}
    check(len(mask) == 100, "overlap")
    [relax] = [f for f in pos["fields"] if f["offset"] == 553 and f["kind"] == 42]
    start = 553 - 3
    check(a[start:start+3] == b"\x48\x8b\x15" and actual[start:start+3] == b"\x48\x8d\x15",
          "REX_GOTPCRELX mov to lea")
    vt = t.rip(pc + start, "lea")
    check(t.registry.object(vt)[0] == "equal" and relax["symbol"] in t.registry.objects[vt]["label"],
          "shared_ptr vtable")
    out = {}
    for mode, compiled in (("snappy", a), ("without_snappy", b)):
        diff = changes(compiled, actual)
        rest = sorted(set(diff)-mask-{551})
        out[mode] = dict(raw_equal=n-len(diff), differing_offsets=diff, residual=rest)
    check(changes(a, b) == [70] and out["snappy"]["residual"] == [] and
          out["without_snappy"]["residual"] == [70] and a[70] == 1 and b[70] == 0,
          "Snappy toggle failed to distinguish constructors")
    out.update(size=n, rela_bytes=len(mask), relaxed_opcode=551, changed_immediate=70,
               relaxed_target=hex(vt), fully_placed_basis=t.registry.code[pc]["id"])
    return out


def profiles(t):
    result = {}
    # Default path only. A caller-supplied cache override is a different case.
    pairs = (
        ("Exchange,Rpc", (0x57c661b, 0x57c663f, 0x57c66c6, 0x57c6708, 0x57c671b),
         (0x57c65e9, 0x57c6643, 0x57c6691, 0x57c66cb, 0x57c66d1, 0x57c670d, 0x57c6720, 0x57c6733)),
        ("EvmState", (0x4524747, 0x452476b, 0x45247f2, 0x4524823, 0x452482e),
         (0x4524716, 0x452476f, 0x45247bb, 0x45247f7, 0x45247fd, 0x4524828, 0x4524836, 0x4524843)),
    )
    for shards, args, calls in pairs:
        mib, shift, block, create, write = map(t.imm, args)
        check(shift == 20 and create == 1 and write == 1 << 27, "open parameters")
        check((mib, block) == ((2048, 16384) if shards == "EvmState" else (16384, 32768)),
              "cache or block")
        for pc, target in zip(calls, (0x5d34b20, 0x5d35250, 0x5d35ae0, 0x5d34c40,
                                     0x5d35660, 0x5d34c50, 0x5d34c60, 0x5d356e0), strict=True):
            t.got(pc, target)
        result[shards] = dict(cache=mib << shift, block=block, create=create, write_buffer=write)
    t.direct(0x57c69b4, 0x5828940)
    t.direct(0x4524882, 0x3d5ed10)
    check(t.at(0x452487f, "xor").op_str == "r8d, r8d", "absent EVM family name")
    for pc in (0x3d5ed24, 0x3d5ed48, 0x3d5ed4b, 0x3d5ed68, 0x3d5ed6d, 0x3d5ed7f, 0x3d5ed87,
               0x3d5ed9b, 0x3d5eda0, 0x3d5edac, 0x3d5edb1, 0x3d5edcc, 0x3d5edd4, 0x3d5ee28,
               0x3d5eeff, 0x3d5f0af, 0x37bee7e, 0x37bee81, 0x37bee85, 0x37bef53):
        t.at(pc)
    t.direct(0x3d5edb7, 0x37bee70)
    t.direct(0x37bee88, 0x37bef53, "je")
    t.got(0x37bee98, 0x5d35660)  # only in the name-present branch
    t.direct(0x3d5f0b2, 0x3d5f2a8, "je")
    t.got(0x3d5f652, 0x5d39590)  # negative, distinct named-family entry
    check(t.got(0x3d5f2c3, 0x5d33cb0) == t.got(0x582896e, 0x5d33cb0), "plain open")
    t.direct(0x5d33cf4, 0x5e65530)
    return result


def descriptor(t, a):
    db, cf, entry = a["db"], a["family"], a["descriptor_options"]
    mode, levels, style = a["mode"], a["per_level"], a["style"]
    check(a["options"] == db + cf == t.imm(0x5d35665), "composite Options allocation")
    t.direct(0x5d3566f, "_Znwm")
    t.direct(0x5d3567a, 0x60b2db0)
    t.mem(0x5d3567f, db, 8)
    t.direct(0x5d35686, 0x60b3fb0)
    t.direct(0x60b3fd9, 0x60b3c30)
    for pc, disp, width in ((0x5d34c57, 0, 1), (0x5d34c64, db + a["write_buffer"], 8),
                            (0x5d35719, db + a["table"], 8), (0x5d3572b, db + a["table"]+8, 8),
                            (0x5d34c44, 0x58, 8), (0x5d35af9, 0x38, 8)):
        t.mem(pc, disp, width, True)
    t.direct(0x5d356f5, 0x60dbd80)
    t.direct(0x5d352b8, 0x5d3db50)
    check(t.imm(0x5d34b28) == 0xf8, "separate block options")
    # WAL is byte seven of a zero-initialized and copied qword.
    t.mem(0x60b2fd0, a["wal"] - 7, 8, True)
    t.mem(0x60b3849, a["wal"] - 7, 8)
    t.mem(0x60b385d, a["wal"] - 7, 8, True)
    check(t.imm(0x60b2fd0) == a["none"] == 0, "WAL default")
    t.mem(0x60b2f42, a["stats"], 1, True)
    t.mem(0x60b362d, a["stats"], 1)
    t.mem(0x60b3634, a["stats"], 1, True)
    check(t.imm(0x60b2f42) == 0, "stats default")
    t.at(0x60b3c36, "pxor")
    t.mem(0x60b3ca4, levels+16, 8, True)
    t.mem(0x60b3cd9, levels, 16, True)
    check(t.imm(0x60b3ca4) == 0 and t.imm(0x60b3d2f) & 255 == a["level"], "empty levels")
    t.mem(0x60b3d97, style, 2, True)
    packed = t.imm(0x60b3ff5) & 0xffff
    t.mem(0x60b3ffa, mode, 2, True)
    check(a["bottom"] == mode+1 and packed == a["snappy"] + (a["inherit"] << 8),
          "packed compression")
    check(t.e.dyn[0x63f36f0] == (8, 0x5d83f80), "initializer")
    check(t.rip(0x5d845e0, "lea") == t.rip(0x5e65588, "lea") == 0x65002a0, "default string")
    name = t.rip(0x5d845e7, "lea")
    check(t.e.read(name, 8) == b"default\0", "default name")
    t.direct(0x5d845f1, 0x5d4ab80)
    t.direct(0x5e65578, 0x60b3280)
    t.direct(0x5e65583, 0x60b45e0)
    t.direct(0x5e655e3, 0x5d38db0)
    # Copy Options -> family, copy family -> stack descriptor, move to vector.
    for bias, field, width, load, store in (
        (db, mode, 2, 0x60b4b24, 0x60b4b42), (db, style, 2, 0x60b485d, 0x60b486b),
        (db, a["write_buffer"], 8, 0x60b4afe, 0x60b4b1d),
        (0, mode, 2, 0x5d39240, 0x5d3925e), (0, style, 2, 0x5d38fdf, 0x5d38fed),
        (0, a["write_buffer"], 8, 0x5d3920c, 0x5d39239),
        (0, mode, 2, 0x5d371a4, 0x5d371c2), (0, style, 2, 0x5d36f59, 0x5d36f67),
        (0, a["write_buffer"], 8, 0x5d3717f, 0x5d3719d), (0, levels, 16, 0x5d36e0c, 0x5d36e81),
    ):
        t.mem(load, field + bias, width)
        t.mem(store, field, width, True)
    for bias, end, begin, zero, jump, target in (
        (db, 0x60b46a7, 0x60b46b2, 0x60b46d2, 0x60b46d6, 0x60b4dd0),
        (0, 0x5d38e2a, 0x5d38e32, 0x5d38e4c, 0x5d38e50, 0x5d393b8),
    ):
        t.mem(end, bias + levels + 8, 8)
        t.mem(begin, bias + levels, 8)
        t.mem(zero, levels, 16, True)
        t.direct(jump, target, "je")
        t.at(target, "xor")
    for pc in (0x5e65550, 0x5e65558, 0x5e6558f, 0x5e65597, 0x5e655ba, 0x5e655cb,
               0x5e655d5, 0x5e655e8, 0x5e655ed, 0x5e662c0, 0x5e662c5, 0x5e662c8,
               0x5d3733c, 0x5d37340, 0x5d3736f, 0x5d37378, 0x5d380b0, 0x5d380cb,
               0x5d380cf, 0x5d380d3, 0x5d37a0a, 0x5d373b5, 0x5d373d5, 0x5d37a3f,
               0x5d37fc0, 0x5d37fea, 0x5d37ff2, 0x5d37ff6):
        t.at(pc)
    stack = t.at(0x5e6558f).operands[1].mem.disp
    t.mem(0x5e655d5, stack + entry, 8)
    check(t.imm(0x5e655ba) == 0 and t.at(0x5e65597).op_str == "xmm0, xmm0", "empty vector")
    t.mem(0x5e655cb, 0x20, 16, True)
    t.mem(0x5e655e8, 0x28, 8)
    t.mem(0x5e655ed, 0x30, 8)
    t.direct(0x5e655f2, 0x5e662c0, "je")
    # The fast path would agree on the offset. An empty vector bypasses it.
    t.mem(0x5e659fd, stack + entry + mode, 2)
    t.mem(0x5e65a15, entry + mode, 2, True)
    t.direct(0x5e662d0, 0x5d37320)
    t.direct(0x5d3737b, 0x5d380b0, "je")
    t.direct(0x5d380d7, 0x5d37a0a, "jmp")
    check(a["descriptor"] == cf + entry == (5*5 << t.imm(0x5d380d3)), "descriptor stride")
    t.direct(0x5d37a12, "_Znwm")
    t.mem(0x5d37a24, a["descriptor"], 8)
    t.direct(0x5d37a30, 0x5d373ae, "jmp")
    t.mem(0x5d373c8, entry, 8)
    check(t.imm(0x5d373cc) == entry, "descriptor offset")
    t.direct(0x5d373d0, 0x5d36e00)
    for pc, dest in ((0x5d373d8, 0x5d37a3f), (0x5d37a42, 0x5d37fc0), (0x5d37fc3, 0x5d37fe1)):
        t.direct(pc, dest, "je")
    t.direct(0x5e662d5, 0x5e65b73, "jmp")
    t.direct(0x5e65b76, 0x5d35770)
    db_stack = t.at(0x5e65550).operands[1].mem.disp
    t.mem(0x5e65b99, db_stack + a["stats"], 1, True)
    t.direct(0x5e65ba1, 0x5e66189, "je")
    check(t.rip(0x5e65ba7, "lea") == t.rip(0x5d8460b, "lea") != 0x65002a0,
          "conditional stats name")
    t.direct(0x5e661b5, 0x5e65470)
    t.direct(0x5e65490, 0x5e62c50)
    # Negative witness. The stats helper has different writes.
    t.mem(0x606eafd, mode, 1, True)
    t.mem(0x606eadc, a["write_buffer"], 8, True)
    check(t.imm(0x606eafd) == 0 and t.imm(0x606eadc) == 2 << 20, "stats override")
    return dict(mode_word=hex(packed), options_offset=hex(db + mode),
                descriptor_offset=hex(entry + mode), fast_copy_skipped="0x5e659fd",
                first_move="0x5d36e00", stats_guard=hex(db_stack + a["stats"]))


def selectors(t, a):
    # ColumnFamilyData(initial_cf_options_, ioptions_, mutable_cf_options_).
    initial = t.at(0x5d9556e, "lea").operands[1].mem.disp
    mutable = t.at(0x5d955e9, "lea").operands[1].mem.disp
    for pc in (0x5d95581, 0x5d955a2, 0x5d946bd, 0x5d955cd, 0x5d955d4,
               0x6082425, 0x608242c, 0x5d9592d, 0x5d961e3, 0x5d961e6):
        t.at(pc)
    t.direct(0x5d955c8, 0x5d946b0)
    t.direct(0x5d946dd, 0x5d38db0)
    t.direct(0x5d955e4, 0x6082410)
    t.direct(0x608242f, 0x6081e40)
    t.mem(0x6081e6f, a["style"], 2)
    t.mem(0x6081e7a, a["immutable_style"], 2, True)
    t.mem(0x5d958b5, initial + a["mode"], 2)
    t.mem(0x5d958bc, mutable + a["mutable_mode"], 2, True)
    check(a["mutable_mode"] + 1 == a["mutable_bottom"], "mutable packing")
    t.mem(0x5d9595d, initial + a["per_level"] + 8, 8)
    t.mem(0x5d95964, initial + a["per_level"], 8)
    t.mem(0x5d9594f, mutable + a["mutable_per_level"], 16, True)
    t.direct(0x5d95972, 0x5d961d8, "je")
    t.mem(0x5d961d8, mutable + a["mutable_per_level"] + 16, 8, True)
    t.mem(0x5d959ec, mutable + a["mutable_per_level"] + 8, 8, True)
    # Flush: leveled (0), bypassing the Universal override (1).
    t.mem(0x5d51c24, a["immutable_style"], 1, True)
    check(t.imm(0x5d51c24) == a["universal"] != a["level"], "compaction style")
    t.direct(0x5d51c27, 0x5d51c40, "je")
    t.mem(0x5d51c40, a["universal_percent"], 4)
    t.mem(0x5d51c29, a["mutable_per_level"], 8)
    t.mem(0x5d51c30, a["mutable_per_level"] + 8, 8)
    t.direct(0x5d51c37, 0x5d51c5c, "je")
    t.mem(0x5d51c5c, a["mutable_mode"], 1)
    # Compaction: conditional on enable_compression. A disabled override
    # falls through to the per-level vector, then the family default.
    t.at(0x5d990f4, "xor")
    t.at(0x5d990f6, "test")
    t.direct(0x5d990f9, 0x5d99157, "je")
    t.mem(0x5d990fb, a["mutable_bottom"], 1)
    check(t.imm(0x5d99102) == a["inherit"], "bottommost comparison")
    t.direct(0x5d99104, 0x5d99110, "je")
    t.mem(0x5d99110, a["mutable_per_level"] + 8, 8)
    t.mem(0x5d99117, a["mutable_per_level"], 8)
    t.at(0x5d9911e, "cmp")
    t.direct(0x5d99121, 0x5d99150, "je")
    t.mem(0x5d99150, a["mutable_mode"], 1)
    return dict(initial_family=hex(initial), mutable_family=hex(mutable),
                initial_pair=hex(initial + a["mode"]), mutable_pair=hex(mutable + a["mutable_mode"]),
                flush="0x5d51c5c", enabled_compaction="0x5d99150")


def checkpoint(t, a):
    t.direct(0x1698c15, 0x1697060)
    t.direct(0x1698c29, 0x1698cd7, "jno")
    t.direct(0x1698ced, 0x1696120)
    t.direct(0x1698cf2, 0x1698ccd, "jmp")
    t.direct(0x1698c80, 0x1696e00)
    t.direct(0x1698c94, 0x1698ca3, "jne")
    t.direct(0x1698cb9, 0x1696120)
    for pc in (0x1698c99, 0x1698cc4, 0x1698cfa):
        t.got(pc, 0x5d34370)
    t.direct(0x1698d03, "_Unwind_Resume")
    t.got(0x169707f, 0x5d341d0)
    t.direct(0x5d341fd, 0x61e05a0)
    check(t.imm(0x61e05b1) == a["implementation"] and t.imm(0x5d34257) == 8,
          "implementation or handle allocation")
    t.direct(0x61e05b6, "_Znwm")
    t.direct(0x5d3425c, "_Znwm")
    for pc in (0x5d341dd, 0x61e05a6, 0x61e05c2, 0x61e05ca, 0x61e05ce,
               0x5d34261, 0x5d34266, 0x61e05da, 0x61e05e0):
        t.at(pc)
    table = t.rip(0x61e05bb, "lea")
    vptr = table + t.imm(0x61e05c6)
    check(t.registry.object(table)[:2] == ("equal", 48) and vptr == table + 16, "checkpoint table")
    methods = [0x61e6b70, 0x61e2ad0, 0x61dfc90, 0x61dfca0]
    for i, target in enumerate(methods):
        check(t.e.dyn[vptr + i*8] == (8, target), "vtable entry")
        t.function(target)
    t.got(0x1696f11, 0x5d342b0)
    check(t.at(0x1696f0f, "xor").op_str == "edx, edx", "flush threshold")
    for pc in (0x5d342c0, 0x5d342c8, 0x5d342e3, 0x5d342f2, 0x5d342f5, 0x5d342fb, 0x5d34304):
        t.at(pc)
    t.mem(0x5d342ea, 0, 8)
    check(t.at(0x5d34301, "call").op_str == "r15", "virtual checkpoint")
    t.mem(0x5d34378, 0, 8)
    t.mem(0x5d34380, 0, 8)
    t.mem(0x5d34383, 24, 8)
    t.got(0x5d34387, 0x5d2db20, "cmp")
    check(methods[3] != 0x5d2db20, "base shortcut is not the derived destructor")
    t.direct(0x5d3438e, 0x5d343b0, "jne")
    check(t.at(0x5d343b0, "call").op_str == "rax", "deleting virtual function")
    check(t.imm(0x61dfca4) == a["implementation"] == 16 and t.imm(0x5d343b5) == 8,
          "two different delete sizes")
    t.direct(0x61dfca9, "_ZdlPvm", "jmp")
    t.direct(0x5d343bb, "_ZdlPvm", "jmp")
    check(t.imm(0x5d2db24) == a["checkpoint"] == 8, "base destructor size")
    for pc in (0x5d33d06, 0x5d3420f, 0x5d34310):
        t.direct(pc, 0x5d2e0e0)
    t.direct(0x5d2e104, 0x5d2e10b, "je")
    t.direct(0x5d2e106, "free")
    t.direct(0x5d2e114, 0x61cfed0)
    t.direct(0x5d2e11d, "strdup")
    t.mem(0x5d2e125, 0, 8, True)
    t.direct(0x5d2e128, "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv")
    for pc in (0x5d33d17, 0x5d34220, 0x5d3431f):
        t.direct(pc, "_ZdaPv")
    free_slots = set()
    for init, length, convert, allocate, copy, release in (
        (0x1697070, 0x1697091, 0x16970a2, 0x16970fe, 0x1697119, 0x1697176),
        (0x1696efa, 0x1696f24, 0x1696f35, 0x1696f95, 0x1696fae, 0x1696fc7),
        (0x582895a, 0x5828980, 0x5828991, 0x58289d9, 0x58289f0, 0x5828a0c),
        (0x3d5f2ad, 0x3d5f2d6, 0x3d5f2ea, 0x3d5fbb2, 0x3d5fbcd, 0x3d5fdb0),
    ):
        check(t.imm(init) == 0, "initial errptr")
        t.got(length, "strlen")
        t.got(convert, 0x141ca00)
        t.got(allocate, 0x6355830)
        t.got(copy, "memcpy")
        free_slots.add(t.got(release, "free"))
    [free] = free_slots
    t.direct(0x169708c, 0x16970c6, "je")
    t.direct(0x16970c9, 0x1697121, "je")
    check(t.imm(0x1697121) == 35, "null checkpoint fallback")
    for pc in (0x16970aa, 0x16970af, 0x16970f2, 0x1697173, 0x1696fc4,
               0x5828a09, 0x3d5fdad, 0x1697131, 0x169713c, 0x1697146):
        t.at(pc)
    return dict(table=hex(table), vptr=hex(vptr), methods=list(map(hex, methods)),
                base_shortcut_skipped="0x5d2db20", error_free=hex(free), deletes=[16, 8])
