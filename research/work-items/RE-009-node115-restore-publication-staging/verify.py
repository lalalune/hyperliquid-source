#!/usr/bin/env python3
"""RE-009: node #115 restore publication through fu::write_bytes_to_file.

The pinned image is read, never executed. tools/x86_115.py interprets the
target bytes of 0x1502da0 and 0x1505a50 with every callee replaced by a
logging stub. Re-derives every binary claim in README.md, flips every bit of
every byte of each instruction fact (bit_controls), compares data facts byte
for byte, applies byte patches to the interpreted bodies, and compares the
payload with records.json (--write regenerates it).
"""
import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from x86_115 import HEAP_BASE as HEAP, MARK_BASE, RAX, RCX, RDI, RDX, RSI, Machine  # noqa: E402
from x86_115 import Image as EmuImage  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
X86 = cs.x86

# Function extents claimed in README.md (exact FDE starts and ends).
FUNCTIONS = {
    "restore": (0x44681E0, 0x4468B62),
    "value_writer": (0x422F320, 0x422F662),
    "touch": (0x1505A50, 0x1505B69),
    "write_bytes_to_file": (0x15024A0, 0x15026D1),
    "write_error": (0x15026E0, 0x1502764),
    "mv": (0x1502DA0, 0x1502F82),
    "staging_path": (0x1502F90, 0x1503323),
    "ensure_dirs": (0x15020F0, 0x15021C2),
    "ensure_dirs_error": (0x1500B90, 0x1500C03),
    "evm_slow_hub": (0x16929B0, 0x1692AAE),
    "fs_write": (0x5CA5110, 0x5CA53A1),
    "runner": (0x1535FD0, 0x153661E),
    "wait": (0x5C94A80, 0x5C94BB0),
    "checkpoint_create": (0x1692CA0, 0x1692FE9),
}

TEXT = "text"
FACTS = {
    # restore 0x44681e0: copies, marker, sidecar, height path and call.
    0x4468379: ("slot", 0x64E0A18, 0x15028F0),
    0x44684DC: ("slot", 0x64E0A18, 0x15028F0),
    0x4468700: ("slot", 0x64E0A18, 0x15028F0),
    0x446851E: ("slot", 0x64E09E0, 0x1505A50),
    0x446852F: (TEXT, "call qword ptr [rcx]"),
    # checkpoint creation 0x1692ca0: the typed marker and its dropped error.
    0x1692E90: ("slot", 0x64E09E0, 0x1505A50),
    0x1692EA1: (TEXT, "call qword ptr [rcx]"),
    0x446860A: ("slot", 0x64E0A58, 0x1505DE0),
    0x4468731: ("lea", "rax", 0x43CD590),
    0x446873D: ("lea", "rax", 0x648B880),
    0x4468749: ("lea", "rax", 0x46DD7F0),
    0x4468755: ("lea", "rsi", 0x43AA84),
    0x446876F: (TEXT, "add r15, 0x18"),
    0x446878F: ("call", 0x422F320),
    0x446879F: (TEXT, "call qword ptr [rcx]"),
    # value writer 0x422f320: /dev/null, rmp, decimal, ensure_dirs, write.
    0x422F34D: (TEXT, "cmp rdx, 9"),
    0x422F353: (TEXT, "movabs rax, 0x6c756e2f7665642f"),
    0x422F365: (TEXT, "xor rcx, 0x6c"),
    0x422F36E: (TEXT, "xor ebx, ebx"),
    0x422F418: ("lea", "rdx", 0x4659E5),
    0x422F424: ("call", 0x159FCA0),
    0x422F473: ("call", 0x3D517E0),
    0x422F4CF: ("call", 0x4301950),
    0x422F510: ("slot", 0x64E0028, 0x15020F0),
    0x422F51C: (TEXT, "jne 0x422f53b"),
    0x422F532: ("slot", 0x64E09E8, 0x15024A0),
    # touch 0x1505a50: regular-file exit, parent preparation, empty write.
    0x1505A69: ("slot", 0x64E0950, 0x1500D20),
    0x1505A73: (TEXT, "xor eax, eax"),
    0x1505AAE: ("slot", 0x64E0938, 0x5CAB560),
    0x1505AB9: (TEXT, "add al, 0xf9"),
    0x1505ABB: (TEXT, "cmp al, 3"),
    0x1505AC4: ("slot", 0x64E09B0, 0x5C8E8C0),
    0x1505AD7: ("slot", 0x64DFCA8, 0x16815E0),
    0x1505ADD: (TEXT, "cmp dword ptr [rsp + 8], 1"),
    0x1505AFA: ("slot", 0x64E0928, 0x1500A60),
    0x1505B04: (TEXT, "mov dword ptr [rsp + 0x48], 0x1ff"),
    0x1505B0C: (TEXT, "mov byte ptr [rsp + 0x4c], 1"),
    0x1505B1C: ("slot", 0x64E0940, 0x5C8F4C0),
    0x1505B25: (TEXT, "jne 0x1505b5a"),
    0x1505B27: (TEXT, "mov edi, 1"),
    0x1505B2C: (TEXT, "xor esi, esi"),
    0x1505B37: ("slot", 0x64E09E8, 0x15024A0),
    0x1505B62: ("call", 0x1500B90),
    # write_bytes_to_file 0x15024a0.
    0x15024B1: (TEXT, "mov rbx, rcx"),
    0x15024B4: (TEXT, "mov r14, rdx"),
    0x15024CF: ("slot", 0x64E0978, 0x1501360),
    0x15024DA: ("lea", "rax", 0x14FCB40),
    0x15024E6: ("lea", "rsi", 0x44B7F0),
    0x15024F7: ("slot", 0x64DF6E8, 0x141E3A0),
    0x150252E: ("slot", 0x64E09F0, 0x1502F90),
    0x1502547: (TEXT, "mov r15, qword ptr [rsp + 0x10]"),
    0x150254C: (TEXT, "mov r12, qword ptr [rsp + 0x18]"),
    0x150255D: ("slot", 0x64E09F8, 0x5CA5110),
    0x1502575: ("call", 0x15026E0),
    0x15025B3: ("slot", 0x64E0938, 0x5CAB560),
    0x15025BE: (TEXT, "add al, 0xf9"),
    0x15025C0: (TEXT, "cmp al, 3"),
    0x15025C9: ("slot", 0x64E09B0, 0x5C8E8C0),
    0x15025DC: ("slot", 0x64DFCA8, 0x16815E0),
    0x15025E2: (TEXT, "cmp dword ptr [rsp + 0x20], 1"),
    0x1502603: ("slot", 0x64E0928, 0x1500A60),
    0x150260D: (TEXT, "mov dword ptr [rsp + 0x70], 0x1ff"),
    0x1502615: (TEXT, "mov byte ptr [rsp + 0x74], 1"),
    0x1502625: ("slot", 0x64E0940, 0x5C8F4C0),
    0x1502638: ("call", 0x1500B90),
    0x150263F: (TEXT, "mov rdi, r15"),
    0x1502642: (TEXT, "mov rsi, r12"),
    0x1502645: (TEXT, "mov rdx, r14"),
    0x1502648: (TEXT, "mov rcx, rbx"),
    0x150264B: ("slot", 0x64E0A00, 0x1502DA0),
    # Error constructors with their templates.
    0x15026EF: ("lea", "rax", 0x14FCB40),
    0x1502700: ("lea", "rax", 0x15EBBA0),
    0x1502716: ("load", "rax", 0x64DF4B0, 0x5CA84B0),
    0x1502722: ("lea", "rdi", 0x43CABA),
    0x150272E: ("call", 0x150D950),
    0x1500BC1: ("lea", "rdi", 0x431532),
    # mv 0x1502da0: metadata precheck, three slices, renderer, runner tag.
    0x1502DAE: (TEXT, "mov rbx, rcx"),
    0x1502DB1: (TEXT, "mov r14, rdx"),
    0x1502DB4: (TEXT, "mov r15, rsi"),
    0x1502DB7: (TEXT, "mov r12, rdi"),
    0x1502DCF: ("slot", 0x64E0930, 0x5C9C810),
    0x1502DD5: (TEXT, "cmp dword ptr [rsp + 0x30], 2"),
    0x1502E07: ("lea", "rax", 0x465A0C),
    0x1502E0E: (TEXT, "mov qword ptr [rsp + 0x30], rax"),
    0x1502E13: (TEXT, "mov qword ptr [rsp + 0x38], 2"),
    0x1502E1C: (TEXT, "mov qword ptr [rsp + 0x40], r12"),
    0x1502E21: (TEXT, "mov qword ptr [rsp + 0x48], r15"),
    0x1502E26: (TEXT, "mov qword ptr [rsp + 0x50], r14"),
    0x1502E2B: (TEXT, "mov qword ptr [rsp + 0x58], rbx"),
    0x1502E30: (TEXT, "lea rcx, [rsp + 0x60]"),
    0x1502E35: (TEXT, "mov byte ptr [rsp + 7], 0"),
    0x1502E44: (TEXT, "lea rdx, [rsp + 0x30]"),
    0x1502E49: ("call", 0x15B0450),
    0x1502E81: (TEXT, "mov byte ptr [rsp + 0xf8], 0"),
    0x1502E89: (TEXT, "lea rdi, [rsp + 0xe0]"),
    0x1502E91: ("slot", 0x64E0A20, 0x1535FD0),
    0x1502EE0: ("call", 0x150C590),
    0x1502EF2: ("lea", "rax", 0x15EBBA0),
    0x1502F01: ("lea", "rax", 0x446B0F),
    0x1502F30: ("lea", "rsi", 0x43B857),
    0x1502F47: ("slot", 0x64DF6E8, 0x141E3A0),
    0x1502F50: ("call", 0x14CBDD0),
    # staging path 0x1502f90 and the slow EVM hub 0x16929b0 share a base.
    0x1502FB4: ("lea", "rax", 0x465A0E),
    0x1502FC3: (TEXT, "mov qword ptr [rsp + 0xc0], 3"),
    0x1502FCF: ("load", "r14", 0x64E0918, 0x64F06C0),
    0x1502FE2: (TEXT, "add r14, 0x18"),
    0x1503022: ("lea", "rsi", 0x440E47),
    0x1503033: ("slot", 0x64DF6E8, 0x141E3A0),
    0x15030B8: (TEXT, "cmp dword ptr [rsp + 8], 1"),
    0x15030E7: (TEXT, "mov dword ptr [rsp + 0x70], 0x1ff"),
    0x15030EF: (TEXT, "mov byte ptr [rsp + 0x74], 1"),
    0x150312D: ("lea", "rsi", 0x438859),
    0x1503143: ("slot", 0x64DF6E8, 0x141E3A0),
    0x15031BB: (TEXT, "cmp dword ptr [rsp + 8], 1"),
    0x15031E6: (TEXT, "mov dword ptr [rsp + 0x70], 0x1ff"),
    0x15031EE: (TEXT, "mov byte ptr [rsp + 0x74], 1"),
    # Both preparations failed: drop the second error and the fallback,
    # then the first error, and return the primary.
    0x1503211: ("call", 0x1500B90),
    0x150321C: (TEXT, "call qword ptr [rcx]"),
    0x1503239: (TEXT, "call qword ptr [rax]"),
    0x150323B: (TEXT, "mov rax, qword ptr [rsp + 0x60]"),
    0x16929BE: ("load", "r14", 0x64E0918, 0x64F06C0),
    0x16929D1: (TEXT, "add r14, 0x18"),
    0x16929E6: ("lea", "rsi", 0x44D722),
    0x1692A0E: ("lea", "rsi", 0x43DDE9),
    # ensure_dirs 0x15020f0.
    0x150212E: ("slot", 0x64E0938, 0x5CAB560),
    0x1502178: ("slot", 0x64E0928, 0x1500A60),
    0x1502182: (TEXT, "mov dword ptr [rsp + 0x40], 0x1ff"),
    0x150218A: (TEXT, "mov byte ptr [rsp + 0x44], 1"),
    0x150219A: ("slot", 0x64E0940, 0x5C8F4C0),
    0x15021B5: ("call", 0x1500B90),
    # std::fs::write 0x5ca5110 option record (RE-012-file-write-lifecycle-115).
    0x5CA5130: (TEXT, "movabs rax, 0x1b600000000"),
    # 0x5ca513e/0x5ca5145 clear the six flags; create_new (rbp - 0x2b) stays clear.
    0x5CA513E: (TEXT, "mov dword ptr [rbp - 0x30], 0"),
    0x5CA5145: (TEXT, "mov word ptr [rbp - 0x2c], 0"),
    0x5CA514B: (TEXT, "mov byte ptr [rbp - 0x2f], 1"),
    0x5CA514F: (TEXT, "mov byte ptr [rbp - 0x2c], 1"),
    0x5CA5153: (TEXT, "mov byte ptr [rbp - 0x2d], 1"),
    # Runner 0x1535fd0: wait, then a nonzero status selects the failure text.
    0x15362FA: ("call", 0x5C94A80),
    0x15363B6: (TEXT, "mov ebx, dword ptr [rsp + 0x24]"),
    0x1536403: (TEXT, "test ebx, ebx"),
    0x1536405: (TEXT, "jne 0x15364f5"),
    0x1536511: ("lea", "rdi", 0x4345C9),
}

DATA = {
    0x44B7F0: b"\x1cfu_write_string_to_file_tmp/\xc0\x00",
    0x43CABA: b"\x14write_bytes_to_file \xc0\x02, \xc0\x02: \xc0\x00",
    0x431532: b"\x0censure_dirs \xc0\x02: \xc0\x00",
    0x446B0F: b"\x03mv \xc0\x00",
    0x43B857: b"\xc0\x00",
    0x465A0C: b"mvtmp",
    0x440E47: b"\xc0\x01/\xc0\x01/\xc0\x00",
    0x438859: b"\x05/tmp/\xc0\x00",
    0x43AA84: b"\xc0\x01/\xc0\x00",
    0x7D2284: b"cp_checkpoint_height",
    0x4659E5: b"rmp",
    0x44D722: b"\xc0\x11/hyperliquid_data\x00",
    0x43DDE9: b"\xc0\x10/evm_db_hub_slow\x00",
    0x648B888: struct.pack("<Q", 20),
    0x4345C9: b"\x1fShell::wait_inner failed, cmd: \xc0\x00",
}

# Templates rendered with symbolic arguments (compact records: 0xc0 is the
# next argument, a positive byte n copies n literal bytes, zero ends).
TEMPLATES = {
    0x44B7F0: ["{name}"],
    0x43CABA: ["{staged}", "{destination}", "{error}"],
    0x431532: ["{dir}", "{error}"],
    0x446B0F: ["{staged}"],
    0x440E47: ["{base}", "tmp", "{relative}"],
    0x438859: ["{primary}"],
    0x43AA84: ["{home}", "cp_checkpoint_height"],
    0x44D722: ["{base}"],
    0x43DDE9: ["{base}/hyperliquid_data"],
    0x4345C9: ["{cmd}"],
}

SYNC_RENAME = ("fsync", "fdatasync", "sync_file_range", "syncfs", "sync",
               "rename", "renameat", "renameat2")
ROOTS = (0x1505A50, 0x422F320, 0x15024A0)


def require(ok, what):
    if not ok:
        raise SystemExit(f"FAIL: {what}")


def rip(i):
    for op in i.operands:
        if op.type == X86.X86_OP_MEM and op.mem.base == X86.X86_REG_RIP and op.mem.index == 0:
            return i.address + i.size + op.mem.disp
    return None


def near_call(i):
    """FF /2, the indirect near call. Capstone 5.0.7 also prints FF /3, the far
    call, as `call` with the same id and operand fields, so ModRM.reg decides."""
    return (i.mnemonic == "call" and i.opcode[0] == 0xFF and i.encoding.modrm_offset != 0
            and (i.modrm >> 3) & 7 == 2)


# One-bit controls flip each of the 8 bits of every byte of an instruction fact.
# A mutant that still satisfies its fact counts as equivalent only if a rule
# below (Intel SDM Vol. 2A, 2.1 and 2.2.1) shows that the original instruction
# ignores the flipped bit, and the mutant decodes to the same instruction.
# Any other accepted mutant fails the run.
GROUP_OPCODES = frozenset({0x80, 0x81, 0x83, 0x8F, 0xC0, 0xC1, 0xC6, 0xC7,
                           0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF})
BYTE_OPCODES = frozenset({0x00, 0x02, 0x08, 0x0A, 0x10, 0x12, 0x18, 0x1A, 0x20, 0x22, 0x28,
                          0x2A, 0x30, 0x32, 0x38, 0x3A, 0x80, 0x84, 0x86, 0x88, 0x8A, 0xC0,
                          0xC6, 0xD0, 0xD2, 0xF6, 0xFE})
DIRECTION_OPCODES = frozenset(b + k for b in (0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x88)
                              for k in range(4))


def equivalent_rule(i, offset, bit):
    """The rule under which flipping `bit` of byte `offset` leaves instruction i unchanged."""
    raw = bytes(i.bytes)
    legacy = sum(1 for p in i.prefix if p)
    at = i.encoding.modrm_offset
    mod, reg, rm = (raw[at] >> 6, (raw[at] >> 3) & 7, raw[at] & 7) if at else (None, None, None)
    op, rex = i.opcode[0], i.rex
    if rex and offset == legacy and raw[offset] == rex and bit < 4:
        if bit == 0 and mod == 0 and rm == 5:
            return "rex_b_rip_relative"  # RIP + disp32 does not decode REX.B (Table 2-7)
        if bit == 1 and not (at and mod != 3 and rm == 4):
            return "rex_x_without_sib"  # REX.X extends only SIB.index
        if bit == 2 and (not at or op in GROUP_OPCODES):
            return "rex_r_without_register"  # no ModRM, or ModRM.reg is an opcode extension
        if bit == 3 and (op in BYTE_OPCODES or 0x50 <= op <= 0x5F
                         or (op == 0xFF and reg in (2, 4, 6)) or (op == 0x8F and reg == 0)
                         or (op == 0x0F and i.opcode[1] in (0x10, 0x11))):
            return "rex_w_fixed_size"  # byte operation, 64-bit stack or near branch, movups
        return None
    if (offset == legacy + (1 if rex else 0) and bit == 1 and op in DIRECTION_OPCODES
            and mod == 3 and reg == rm and ((rex >> 2) & 1) == (rex & 1)):
        return "direction_same_register"  # bit d swaps ModRM.reg and r/m, one register
    return None


def same_instruction(a, b):
    """Length, id, text and every operand field agree."""
    def key(i):
        ops = []
        for o in i.operands:
            if o.type == X86.X86_OP_REG:
                value = o.reg
            elif o.type == X86.X86_OP_IMM:
                value = o.imm
            else:
                value = (o.mem.segment, o.mem.base, o.mem.index, o.mem.scale, o.mem.disp)
            ops.append((o.type, o.size, o.access, value))
        return i.size, i.id, i.mnemonic, i.op_str, ops
    return b is not None and key(a) == key(b)


def bit_controls(img, ins, accepts):
    """Flip every bit of every byte of the decoded fact instruction `ins`.

    `accepts(raw)` is the fact predicate. Returns the number of rejected
    mutants and a Counter of the equivalent ones by rule."""
    raw = bytes(ins.bytes)
    rejected, equivalent = 0, collections.Counter()
    for offset in range(len(raw)):
        for bit in range(8):
            mutant = bytearray(raw)
            mutant[offset] ^= 1 << bit
            if not accepts(bytes(mutant)):
                rejected += 1
                continue
            rule = equivalent_rule(ins, offset, bit)
            require(rule is not None and same_instruction(ins, img.decode(ins.address, bytes(mutant))),
                    f"accepted mutation {ins.address:#x}+{offset} bit {bit}: {bytes(mutant).hex()}")
            equivalent[rule] += 1
    return rejected, equivalent


def render(record, args):
    out, pos, arg = [], 0, iter(args)
    while record[pos]:
        if record[pos] == 0xC0:
            out.append(next(arg))
            pos += 1
        else:
            n = record[pos]
            out.append(record[pos + 1:pos + 1 + n].decode())
            pos += 1 + n
    require(next(arg, None) is None, "unused template argument")
    return "".join(out)


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        require(hashlib.sha256(self.data).hexdigest() == SHA256, "artifact digest")
        self.sec = {s["name"]: s for s in sections(self.data) if s["name"]}
        rela = np.concatenate([
            np.frombuffer(self.data, "<u8", self.sec[n]["size"] // 8, self.sec[n]["offset"]).reshape(-1, 3)
            for n in (".rela.dyn", ".rela.plt")])
        kind, index = rela[:, 1] & 0xFFFFFFFF, rela[:, 1] >> 32
        relative = kind == 8
        self.relative = dict(zip(rela[relative, 0].tolist(), rela[relative, 2].astype(np.int64).tolist()))
        symtab, strtab = self.sec[".dynsym"], self.sec[".dynstr"]

        def name(i):
            off = strtab["offset"] + struct.unpack_from("<I", self.data, symtab["offset"] + 24 * i)[0]
            return self.data[off:self.data.index(b"\0", off)].decode()
        named = index > 0
        self.imports = {int(o): name(int(i)) for o, i in zip(rela[named, 0], index[named])}
        plt = self.sec[".plt"]
        self.stubs = {}
        for off in range(16, plt["size"], 16):
            entry = self.data[plt["offset"] + off:plt["offset"] + off + 6]
            require(entry[:2] == b"\xff\x25", f"PLT entry {plt['address'] + off:#x}")
            slot = plt["address"] + off + 6 + struct.unpack("<i", entry[2:])[0]
            self.stubs[plt["address"] + off] = self.imports[slot]
        _, ordered, _ = fde_extents(self.data)
        self.fdes = sorted({(f["start"], f["end"]) for f in ordered})
        self.starts = [s for s, _ in self.fdes]
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.md.skipdata = True
        self.cache = {}

    def read(self, va, n):
        for s in self.sec.values():
            if s["type"] != 8 and s["flags"] & 2 and s["address"] <= va and va + n <= s["address"] + s["size"]:
                return self.data[s["offset"] + va - s["address"]:s["offset"] + va - s["address"] + n]
        raise SystemExit(f"FAIL: unmapped {va:#x}")

    def inside(self, name, va):
        s = self.sec[name]
        return s["address"] <= va < s["address"] + s["size"]

    def fde(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        for j in range(i, max(i - 16, -1), -1):
            if self.fdes[j][0] <= va < self.fdes[j][1]:
                return self.fdes[j]
        return None

    def exact(self, start):
        ends = [e for s, e in self.fdes if s == start]
        require(len(ends) == 1, f"one FDE at {start:#x}")
        return ends[0]

    def sweep(self, start):
        if start not in self.cache:
            end = self.exact(start)
            self.cache[start] = list(self.md.disasm(self.read(start, end - start), start))
        return self.cache[start]

    def decode(self, pc, raw):
        return next(self.md.disasm(raw, pc), None)

    def valid(self, pc, raw, fact):
        i = self.decode(pc, raw)
        if i is None or i.size != len(raw) or i.id == 0:
            return False
        kind = fact[0]
        if kind == TEXT:
            return f"{i.mnemonic} {i.op_str}".strip() == fact[1]
        if kind == "call":
            return (i.mnemonic == "call" and len(i.operands) == 1
                    and i.operands[0].type == X86.X86_OP_IMM and i.operands[0].imm == fact[1])
        address = rip(i)
        if kind == "slot":
            return (near_call(i) and len(i.operands) == 1 and address == fact[1]
                    and self.relative.get(address) == fact[2])
        if kind == "lea":
            return (i.mnemonic == "lea" and i.reg_name(i.operands[0].reg) == fact[1]
                    and address == fact[2])
        if kind == "load":
            return (i.mnemonic == "mov" and i.operands[0].type == X86.X86_OP_REG
                    and i.reg_name(i.operands[0].reg) == fact[1] and i.operands[1].size == 8
                    and address == fact[2] and self.relative.get(address) == fact[3])
        raise SystemExit(f"FAIL: fact kind {kind}")

    def describe(self, i):
        """Call or jump destination, resolved through relocations."""
        op = i.operands[0]
        if op.type == X86.X86_OP_IMM:
            if op.imm in self.stubs:
                return "plt:" + self.stubs[op.imm]
            return hex(op.imm)
        address = rip(i)
        if address is not None:
            if address in self.relative:
                return hex(self.relative[address])
            if address in self.imports:
                return "import:" + self.imports[address]
            return f"slot:{address:#x}"
        return "indirect:" + i.op_str


def check_extents(img):
    out = {}
    for name, (start, end) in FUNCTIONS.items():
        require(img.exact(start) == end, f"{name} extent")
        out[name] = [hex(start), hex(end), end - start]
    return out


def controls_summary(rejected, equivalent):
    """records.json form and log line of the one-bit controls."""
    accepted = sum(equivalent.values())
    record = dict(mutants=rejected + accepted, rejected=rejected,
                  equivalent=dict(sorted(equivalent.items())))
    rules = ", ".join(f"{k} {v}" for k, v in sorted(equivalent.items()))
    return record, (f"{rejected + accepted} one-bit mutants (all 8 bits of each byte): "
                    f"{rejected} rejected, {accepted} equivalent ({rules})")


def check_facts(img):
    owners = {pc: next(n for n, (s, e) in FUNCTIONS.items() if s <= pc < e) for pc in FACTS}
    rejected, equivalent, observed = 0, collections.Counter(), {}
    for pc, fact in sorted(FACTS.items()):
        start = FUNCTIONS[owners[pc]][0]
        ins = {i.address: i for i in img.sweep(start)}
        require(pc in ins, f"instruction boundary {pc:#x}")
        raw = bytes(ins[pc].bytes)
        require(img.valid(pc, raw, fact), f"fact {pc:#x} {fact}")
        r, e = bit_controls(img, ins[pc], lambda m, pc=pc, fact=fact: img.valid(pc, m, fact))
        rejected += r
        equivalent.update(e)
        observed[hex(pc)] = [owners[pc], raw.hex(), f"{ins[pc].mnemonic} {ins[pc].op_str}"]
    data_bytes = 0
    for va, blob in sorted(DATA.items()):
        raw = img.read(va, len(blob))
        require(raw == blob, f"data {va:#x}")  # exact comparison: any changed bit fails
        data_bytes += len(raw)
        observed[hex(va)] = ["data", raw.hex(), None]
    require(img.relative.get(0x648B880) == 0x7D2284, "leaf slot pointer")
    rendered = {hex(va): render(DATA[va], args) for va, args in TEMPLATES.items()}
    require(rendered[hex(0x44B7F0)] == "fu_write_string_to_file_tmp/{name}", "staging leaf")
    require(rendered[hex(0x440E47)] == "{base}/tmp/{relative}", "primary path")
    require(rendered[hex(0x438859)] == "/tmp/{primary}", "fallback path")
    require(rendered[hex(0x446B0F)] == "mv {staged}", "metadata error")
    require(rendered[hex(0x4345C9)] == "Shell::wait_inner failed, cmd: {cmd}", "runner status error")
    return rejected, equivalent, data_bytes, observed, rendered


def calls(img):
    """Ordered call inventory of each publication body."""
    out = {}
    for name in ("touch", "write_bytes_to_file", "write_error", "mv", "ensure_dirs",
                 "value_writer", "staging_path"):
        start = FUNCTIONS[name][0]
        out[name] = [[hex(i.address), img.describe(i)] for i in img.sweep(start) if i.mnemonic == "call"]
    removal = ("unlink", "unlinkat", "remove", "rmdir", "0x5ca0ef0")
    for name in ("write_bytes_to_file", "mv"):
        require(not any(any(r in d for r in removal) for _, d in out[name]), f"{name} removes nothing")
    # Every call of the write body, in order (deallocator 0x635de30 and the
    # unwinder stub excepted), matches the publication sequence.
    core = [d for _, d in out["write_bytes_to_file"] if d not in ("0x635de30", "plt:_Unwind_Resume")]
    require(core == ["0x1501360", "0x141e3a0", "0x1502f90", "0x5ca5110", "0x15026e0", "0x5cab560",
                     "0x5c8e8c0", "0x16815e0", "0x1500a60", "0x5c8f4c0", "0x1500b90", "0x1502da0"],
            "write body call order")
    core = [d for _, d in out["touch"]]
    require(core == ["0x1500d20", "0x5cab560", "0x5c8e8c0", "0x16815e0", "0x1500a60", "0x5c8f4c0",
                     "0x15024a0", "0x1500b90"], "touch call order")
    # The runner's wait 0x5c94a80 is std's child wait through waitpid.
    out["wait"] = [[hex(i.address), img.describe(i)] for i in img.sweep(FUNCTIONS["wait"][0])
                   if i.mnemonic == "call"]
    require(["0x5c94aee", "import:waitpid"] in out["wait"], "runner wait uses waitpid")
    return out


def rip_refs(img, ranges):
    """Instructions anywhere in .text with a RIP-relative operand in each
    [lo, hi). Every displacement position is a candidate; a candidate is
    confirmed only on a linear-sweep instruction boundary of its FDE."""
    text = img.sec[".text"]
    raw = np.frombuffer(img.data, np.uint8, text["size"], text["offset"])
    candidates = {r: set() for r in ranges}
    for extra in (0, 1, 2, 4):
        for align in range(4):
            count = (len(raw) - align) // 4
            disp = raw[align:align + 4 * count].view("<i4").astype(np.int64)
            pos = np.arange(count, dtype=np.int64) * 4 + align
            target = text["address"] + pos + 4 + extra + disp
            for lo, hi in ranges:
                hits = pos[(target >= lo) & (target < hi)]
                candidates[(lo, hi)].update((text["address"] + hits).tolist())
    out = {}
    for (lo, hi), found in candidates.items():
        confirmed, outside = set(), 0
        for p in sorted(found):
            f = img.fde(p)
            if f is None:
                outside += 1
                continue
            for i in img.sweep(f[0]):
                if i.address <= p < i.address + i.size:
                    address = rip(i)
                    if address is not None and lo <= address < hi:
                        confirmed.add(i.address)
                    break
        out[(lo, hi)] = (sorted(confirmed), len(found), outside)
    return out


def direct_refs(img, targets):
    """rel32 call/jmp instructions anywhere in .text whose target is in targets."""
    text = img.sec[".text"]
    raw = np.frombuffer(img.data, np.uint8, text["size"], text["offset"])
    wanted = np.array(sorted(targets), dtype=np.int64)
    sites = set()
    for align in range(4):
        count = (len(raw) - 1 - align) // 4
        disp = np.frombuffer(img.data, "<i4", count, text["offset"] + 1 + align).astype(np.int64)
        pos = np.arange(count, dtype=np.int64) * 4 + align
        target = text["address"] + pos + 5 + disp
        hit = np.isin(target, wanted) & np.isin(raw[pos], [0xE8, 0xE9])
        sites.update((text["address"] + pos[hit]).tolist())
    confirmed = []
    for site in sorted(sites):
        f = img.fde(site)
        if f is None:
            continue
        i = next((i for i in img.sweep(f[0]) if i.address == site), None)
        if i is not None and i.operands and i.operands[0].type == X86.X86_OP_IMM:
            confirmed.append(site)
    return confirmed


# Every reference to the marker body (README "Contradictions"): one
# relocated slot, eleven `call [rip + slot]` sites, no direct branch.
MARKER, MARKER_SLOT = 0x1505A50, 0x64E09E0
MARKER_CALLERS = {
    0x1692E90: 0x1692CA0, 0x1696B3B: 0x1696B10, 0x22ED310: 0x22ED1F0, 0x2AD9768: 0x2AD7140,
    0x2B27B3B: 0x2B27960, 0x2B2B5CB: 0x2B2B3F0, 0x2CB11E8: 0x2CAD9B0, 0x446851E: 0x44681E0,
    0x4468BC9: 0x4468B70, 0x5485B80: 0x5485A60, 0x54860A0: 0x5485F80,
}


def marker_callers(img):
    slots = sorted(s for s, a in img.relative.items() if a == MARKER)
    require(slots == [MARKER_SLOT], "one relocated slot holds 0x1505a50")
    refs = rip_refs(img, [(MARKER_SLOT, MARKER_SLOT + 8), (MARKER, MARKER + 1)])
    sites, _, outside = refs[(MARKER_SLOT, MARKER_SLOT + 8)]
    require(not refs[(MARKER, MARKER + 1)][0] and not direct_refs(img, {MARKER}), "no other reference")
    out = []
    for site in sites:
        raw = img.read(site, 6)
        require(img.valid(site, raw, ("slot", MARKER_SLOT, MARKER)), f"marker call {site:#x}")
        out.append([hex(site), hex(img.fde(site)[0])])
    require(outside == 0 and {int(s, 16): int(f, 16) for s, f in out} == MARKER_CALLERS,
            "marker callers")
    return out


LEAF = (0x7D2284, 0x7D2284 + 20)
LEAF_SLOT = (0x648B880, 0x648B890)
STAGING_TEMPLATE = (0x44B7F0, 0x44B7F0 + len(DATA[0x44B7F0]))


def negatives(img):
    leaf = []
    pos = img.data.find(b"cp_checkpoint")
    while pos != -1:
        leaf.append(pos)
        pos = img.data.find(b"cp_checkpoint", pos + 1)
    rodata = img.sec[".rodata"]
    require(rodata["address"] == rodata["offset"], "rodata identity mapping")
    require(leaf == [0x7D2284], "single cp_checkpoint literal")
    pointers = sorted(s for s, a in img.relative.items() if LEAF[0] <= a < LEAF[1])
    require(pointers == [0x648B880], "single pointer to the leaf")
    refs = rip_refs(img, [LEAF, LEAF_SLOT, STAGING_TEMPLATE])
    slot_refs, slot_candidates, slot_outside = refs[LEAF_SLOT]
    require(slot_refs == [0x446873D], "single code reference to the leaf slot")
    leaf_refs, leaf_candidates, leaf_outside = refs[LEAF]
    require(leaf_refs == [], "no direct code reference to the leaf bytes")
    staging_refs = refs[STAGING_TEMPLATE][0]
    require(staging_refs == [0x15024E6], "staging template has one user")
    return dict(
        cp_checkpoint_literals=[hex(x) for x in leaf],
        leaf_pointer_slots=[hex(x) for x in pointers],
        leaf_slot_code_refs=[hex(x) for x in slot_refs],
        leaf_slot_raw_candidates=slot_candidates, leaf_slot_candidates_outside_fdes=slot_outside,
        leaf_code_refs=[hex(x) for x in leaf_refs],
        leaf_raw_candidates=leaf_candidates, leaf_candidates_outside_fdes=leaf_outside,
        staging_template_code_refs=[hex(x) for x in staging_refs],
    )


def sync_sites(img):
    """Every call/jump to a sync or rename import, and who refers to those bodies."""
    stubs = {a: n for a, n in img.stubs.items() if n in SYNC_RENAME}
    slots = {a: n for a, n in img.imports.items() if n in SYNC_RENAME}
    present = sorted(set(stubs.values()) | set(slots.values()))
    sites = direct_refs(img, stubs)
    found = rip_refs(img, [(s, s + 8) for s in slots])
    sites += [site for refs, _, _ in found.values() for site in refs]
    confirmed = []
    for site in sorted(set(sites)):
        f = img.fde(site)
        i = next(i for i in img.sweep(f[0]) if i.address == site)
        if i.mnemonic in ("call", "jmp") and img.describe(i).split(":")[-1] in SYNC_RENAME:
            confirmed.append((site, f[0], img.describe(i)))
    require(sorted(set(sites)) == [s for s, _, _ in confirmed], "every sync reference is a branch")
    bodies = sorted({f for _, f, _ in confirmed})
    found = rip_refs(img, [(b, b + 1) for b in bodies])
    calls_to = set(direct_refs(img, bodies))
    referrers = {}
    for body in bodies:
        slots_to = sorted(s for s, a in img.relative.items() if a == body)
        leas = found[(body, body + 1)][0]
        direct = sorted(c for c in calls_to if img.describe(
            next(i for i in img.sweep(img.fde(c)[0]) if i.address == c)) == hex(body))
        referrers[hex(body)] = dict(relative_slots=[hex(s) for s in slots_to],
                                    rip_refs=[[hex(x), hex(img.fde(x)[0])] for x in leas],
                                    direct=[[hex(x), hex(img.fde(x)[0])] for x in direct])
    return present, confirmed, referrers


def closure(img, roots):
    """Code reachable through direct branches (tail jumps included), calls and
    jumps through relocated or import slots, and function addresses the
    reached code materializes (lea of an FDE start, or a load of a relocated
    slot holding one). Branches through registers or non-RIP memory, such as
    trait-object and vtable dispatch, are counted, not followed."""
    seen, todo, imports, leaves = set(), list(roots), set(), set()
    indirect = collections.Counter()

    def code(target):
        if target in img.stubs:
            imports.add(img.stubs[target])
        elif img.inside(".text", target):
            f = img.fde(target)
            if f is not None:
                todo.append(f[0])
                return
            # Code without unwind data is accepted only as a straight-line
            # leaf: no branch leaves it before its first ret.
            text = img.sec[".text"]
            body = img.read(target, min(256, text["address"] + text["size"] - target))
            for i in img.md.disasm(body, target):
                require(i.id != 0 and i.mnemonic != "call" and not i.mnemonic.startswith("j"),
                        f"no-FDE target {target:#x} is a leaf")
                if i.mnemonic == "ret":
                    leaves.add(target)
                    return
            raise SystemExit(f"FAIL: no-FDE target {target:#x} has no ret")

    def pointer(address):
        if img.inside(".text", address):
            f = img.fde(address)
            if f is not None and f[0] == address:
                todo.append(address)

    while todo:
        start = todo.pop()
        if start in seen:
            continue
        seen.add(start)
        end = img.exact(start)
        for i in img.sweep(start):
            m = i.mnemonic
            branch = m == "call" or m.startswith("j")
            for n, op in enumerate(i.operands):
                if op.type == X86.X86_OP_IMM and branch:
                    if not start <= op.imm < end:
                        code(op.imm)
                elif op.type == X86.X86_OP_MEM and op.mem.base == X86.X86_REG_RIP and op.mem.index == 0:
                    address = i.address + i.size + op.mem.disp
                    if m in ("call", "jmp"):
                        if address in img.relative:
                            code(img.relative[address])
                        elif address in img.imports:
                            imports.add(img.imports[address])
                        else:
                            indirect["unrelocated slot"] += 1
                    elif m == "lea":
                        pointer(address)
                    elif m == "mov" and n == 1 and op.size == 8:
                        if address in img.relative:
                            pointer(img.relative[address])
                        elif address in img.imports:
                            imports.add(img.imports[address])
                elif branch and m in ("call", "jmp"):
                    indirect[m + (" register" if op.type == X86.X86_OP_REG else " memory")] += 1
    return seen, imports, indirect, leaves


TMP_AT, DST_AT, TEXT_AT = HEAP + 0x1000, HEAP + 0x1100, HEAP + 0x2000
TMP = b"/b/tmp/fu_write_string_to_file_tmp/2026-12-16_18:00:00.5_7"
DST = b"/h/checkpoint/7/CHECKPOINT_COMPLETE_EVMSTATE"


def machine(emu, slots, calls, patches=None):
    m = Machine(emu, patches)
    m.memory.reset()
    for slot, hook in slots.items():
        m.memory.statics[slot] = MARK_BASE + slot
        m.slots[MARK_BASE + slot] = hook
    m.calls.update(calls)
    m.memory.put_bytes(TMP_AT, TMP)
    m.memory.put_bytes(DST_AT, DST)
    return m


def text(m, ptr, length):
    return m.memory.bytes_at(ptr, length).decode()


def run_mv(emu, metadata_ok=True, render_ok=True, runner=0, cap=0x40, patches=None):
    """0x1502da0 with every callee replaced by a logging stub."""
    events = []

    def metadata(m):
        events.append(["metadata", text(m, m.regs[RSI], m.regs[RDX])])
        m.memory.write(m.regs[RDI], 8, 0 if metadata_ok else 2)
        m.memory.write(m.regs[RDI] + 8, 8, 0xE10)

    def memcpy(m):
        m.memory.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
        events.append(["memcpy", m.regs[RDX]])
        m.regs[RAX] = m.regs[RDI]

    def render(m):
        pairs = range(m.regs[RDX], m.regs[RCX], 16)
        argv = [text(m, m.memory.read(at, 8), m.memory.read(at + 8, 8)) for at in pairs]
        events.append(["render", m.memory.read(m.regs[RSI], 1), argv])
        words = (cap, TEXT_AT, 7) if render_ok else (1 << 63, 0, 0)
        for k, word in enumerate(words):
            m.memory.write(m.regs[RDI] + 8 * k, 8, word)

    def run(m):
        o = m.regs[RDI]
        events.append(["run", [m.memory.read(o + 8 * k, 8) for k in range(3)], m.memory.read(o + 0x18, 1)])
        m.regs[RAX] = runner

    def free(m):
        events.append(["free", m.regs[RDI], m.regs[RSI]])

    def drop(m):
        events.append(["drop_io_error", m.memory.read(m.regs[RDI], 8)])

    def fmt(m):
        args = m.regs[RDX]
        outer, inner = m.memory.read(args + 8, 8), m.memory.read(args, 8)
        record, arguments = m.memory.read(inner, 8), m.memory.read(inner + 8, 8)
        shown, display = m.memory.read(arguments, 8), m.memory.read(arguments + 8, 8)
        events.append(["format", hex(m.regs[RSI]), hex(outer), hex(record), hex(display),
                       text(m, m.memory.read(shown, 8), m.memory.read(shown + 8, 8))])
        for k, word in enumerate((0, 1, 0)):
            m.memory.write(m.regs[RDI] + 8 * k, 8, word)

    def message(m):
        events.append(["error_from_string"])
        m.regs[RAX] = 0xE30

    def quote(m):
        events.append(["quote_error"])
        m.regs[RAX] = 0xE40

    m = machine(emu, {0x64E0930: metadata, 0x64DF508: memcpy, 0x64E0A20: run, 0x64DF4A0: free,
                      0x64DF6E8: fmt},
                {0x15B0450: render, 0x150C590: drop, 0x14CBDD0: message, 0x14CCA10: quote}, patches)
    rax = m.run(0x1502DA0, {RDI: TMP_AT, RSI: len(TMP), RDX: DST_AT, RCX: len(DST)})
    return [hex(rax), events]


def run_touch(emu, regular=False, tag=9, parent=True, utf8=True, exists=True, mkdir_ok=True,
              patches=None):
    """0x1505a50 with every callee replaced by a logging stub."""
    events = []
    cut = DST.rindex(b"/")

    def is_file(m):
        events.append(["is_file", text(m, m.regs[RDI], m.regs[RSI])])
        m.regs[RAX] = int(regular)

    def next_back(m):
        events.append(["components"])
        m.memory.write(m.regs[RDI], 1, tag)

    def as_path(m):
        events.append(["as_path"])
        m.regs[RAX], m.regs[RDX] = (DST_AT, cut) if parent else (0, 0)
        m.keep_rdx = True

    def from_utf8(m):
        events.append(["from_utf8", m.regs[RDX]])
        for at, size, word in ((0, 4, 0 if utf8 else 1), (8, 8, m.regs[RSI]), (16, 8, m.regs[RDX])):
            m.memory.write(m.regs[RDI] + at, size, word)

    def is_dir(m):
        events.append(["is_dir", text(m, m.regs[RDI], m.regs[RSI])])
        m.regs[RAX] = int(exists)

    def mkdir(m):
        o = m.regs[RDI]
        events.append(["mkdir", m.memory.read(o, 4), m.memory.read(o + 4, 1), text(m, m.regs[RSI], m.regs[RDX])])
        m.regs[RAX] = 0 if mkdir_ok else 0xE50

    def wrap(m):
        dir_ = text(m, m.memory.read(m.regs[RDI], 8), m.memory.read(m.regs[RDI] + 8, 8))
        events.append(["ensure_dirs_error", dir_, hex(m.regs[RSI])])
        m.regs[RAX] = 0xE60

    def write(m):
        events.append(["write_bytes_to_file", m.regs[RDI], m.regs[RSI], text(m, m.regs[RDX], m.regs[RCX])])
        m.regs[RAX] = 0xE70

    m = machine(emu, {0x64E0950: is_file, 0x64E0938: next_back, 0x64E09B0: as_path, 0x64DFCA8: from_utf8,
                      0x64E0928: is_dir, 0x64E0940: mkdir, 0x64E09E8: write}, {0x1500B90: wrap},
                patches)
    rax = m.run(0x1505A50, {RDI: DST_AT, RSI: len(DST), RDX: 0x63FC108})
    return [hex(rax), events]


def emulate(img):
    emu = EmuImage(img.data)
    dst, tmp, parent = DST.decode(), TMP.decode(), DST[:DST.rindex(b"/")].decode()
    mv = {
        "moved": run_mv(emu),
        "move_failed": run_mv(emu, runner=0xE20),
        "empty_text": run_mv(emu, cap=0),
        "quote_failed": run_mv(emu, render_ok=False),
        "staged_missing": run_mv(emu, metadata_ok=False),
    }
    render = ["render", 0, ["mv", tmp, dst]]
    require(mv["moved"] == ["0x0", [["metadata", tmp], ["memcpy", 0xB0], render,
                                     ["run", [0x40, TEXT_AT, 7], 0], ["free", TEXT_AT, 0x40]]], "mv moved")
    require(mv["move_failed"][0] == "0xe20" and mv["move_failed"][1][:4] == mv["moved"][1][:4], "mv failure")
    require(mv["empty_text"][1][-1][0] == "run", "no free without capacity")
    require(mv["quote_failed"] == ["0xe40", [["metadata", tmp], ["memcpy", 0xB0], render, ["quote_error"]]],
            "quote error")
    require(mv["staged_missing"] == ["0xe30", [["metadata", tmp], ["drop_io_error", 0xE10],
                                               ["format", "0x43b857", "0x14ce760", "0x446b0f", "0x15ebba0", tmp],
                                               ["error_from_string"]]], "missing staged file")
    touch = {
        "regular": run_touch(emu, regular=True),
        "parent_exists": run_touch(emu),
        "parent_created": run_touch(emu, exists=False),
        "parent_failed": run_touch(emu, exists=False, mkdir_ok=False),
        "no_parent_component": run_touch(emu, tag=6),
        "parent_not_utf8": run_touch(emu, utf8=False),
    }
    probe = [["components"], ["as_path"], ["from_utf8", len(parent)]]
    write = ["write_bytes_to_file", 1, 0, dst]
    require(touch["regular"] == ["0x0", [["is_file", dst]]], "regular marker")
    require(touch["parent_exists"] == ["0xe70", [["is_file", dst], *probe, ["is_dir", parent], write]],
            "empty write")
    require(touch["parent_created"][1][-2:] == [["mkdir", 0x1FF, 1, parent], write], "parent creation")
    require(touch["parent_failed"] == ["0xe60", [["is_file", dst], *probe, ["is_dir", parent],
                                                 ["mkdir", 0x1FF, 1, parent],
                                                 ["ensure_dirs_error", parent, "0xe50"]]], "parent failure")
    require(touch["no_parent_component"][1][2:] == [["is_dir", dst], write], "whole path without parent")
    require(touch["parent_not_utf8"][1][-2:] == [["is_dir", dst], write], "whole path without UTF-8")
    # Patched target bytes must change the observed vectors.
    controls = {
        "runner tag 0x1502e81+7 -> 1": run_mv(emu, patches={0x1502E88: 1})[1][3][2] == 1,
        "mv length 0x1502e13+5 -> 3": run_mv(emu, patches={0x1502E18: 3})[1][2][2][0] == "mvt",
        "metadata tag 0x1502dd5+4 -> 0": run_mv(emu, patches={0x1502DD9: 0})[0] == "0xe30",
        "empty span 0x1505b27+1 -> 2": run_touch(emu, patches={0x1505B28: 2})[1][-1][1] == 2,
        "absent-file branch 0x1505a71+1 -> 0": run_touch(emu, patches={0x1505A72: 0}) == ["0x0", [["is_file", dst]]],
    }
    require(all(controls.values()), f"emulation controls {controls}")
    return dict(mv=mv, touch=touch, patch_controls=sorted(controls))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    img = Image(args.target)
    extents = check_extents(img)
    rejected, equivalent, data_bytes, observed, rendered = check_facts(img)
    controls, summary = controls_summary(rejected, equivalent)
    controls["data_bytes_compared_exactly"] = data_bytes
    inventory = calls(img)
    negative = negatives(img)
    present, sync, referrers = sync_sites(img)
    sync_bodies = sorted({f for _, f, _ in sync})
    emulated = emulate(img)
    callers = marker_callers(img)
    reached, imports, indirect, leaves = closure(img, ROOTS)
    hit = sorted(set(imports) & set(SYNC_RENAME))
    require(not hit, f"sync or rename import reachable: {hit}")
    require(not reached & set(sync_bodies), "sync body reachable")
    referring = {int(r[1], 16) for v in referrers.values() for r in v["rip_refs"] + v["direct"]}
    require(not reached & referring, "a function referring to a sync body is reachable")
    payload = dict(
        target_sha256=SHA256,
        capstone=cs.__version__,
        extents=extents,
        observed=observed,
        templates=rendered,
        calls=inventory,
        negatives=negative,
        sync_imports_present=present,
        sync_call_sites=[[hex(s), hex(f), n] for s, f, n in sync],
        sync_body_referrers=referrers,
        closure=dict(roots=[hex(r) for r in ROOTS], functions=len(reached),
                     no_fde_leaves=[hex(x) for x in sorted(leaves)],
                     imports=sorted(imports), indirect_branches=dict(sorted(indirect.items())),
                     sync_bodies_reached=[], sync_imports_reached=hit),
        emulation=emulated,
        marker_callers=callers,
        controls=controls,
    )
    print(SHA256, "Capstone", cs.__version__)
    print(len(FUNCTIONS), "exact FDE extents,", len(FACTS), "instruction and", len(DATA),
          "data facts;", summary + ";", data_bytes, "data bytes compared exactly")
    print("closure", len(reached), "functions,", len(imports), "imports,", dict(indirect))
    print("sync/rename call sites", len(sync), "in", len(sync_bodies), "bodies; none reachable")
    print("0x1505a50 callers through slot 0x64e09e0:", len(callers), "sites, incl. 0x1692e90 in 0x1692ca0")
    text = json.dumps(payload, indent=1, sort_keys=True) + "\n"
    path = HERE / "records.json"
    if args.write:
        path.write_text(text)
    require(path.read_text() == text, "records.json")
    print("records.json matches")


if __name__ == "__main__":
    main()
