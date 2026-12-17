#!/usr/bin/env python3
"""RE-012 #3921: who writes the #115 small-vault-summary cache vector, and what the summary builder's context holds.

Static only: reads artifacts/node/115/hl-node (digest-checked), never executes it and uses no network. Re-derives
every claim of README.md from the target bytes and requires the result to equal records.json (--write-records
regenerates the file). --controls applies negative controls to in-memory copies of the image; each must be rejected.

    python3 research/work-items/RE-012-node115-vault-summaries-cache-writers/verify.py [--controls] [--write-records]
"""
from __future__ import annotations

import argparse
import bisect
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import emulate as E  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
RECORDS = Path(__file__).with_name("records.json")
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105_896_032
R_X86_64_RELATIVE, R_X86_64_GLOB_DAT = 8, 6
MASK64 = (1 << 64) - 1
_MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
RIP = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")


class Image:
    """Minimal ELF reader: sections, RELATIVE and GLOB_DAT relocations and .eh_frame_hdr FDE lookup."""

    def __init__(self, data):
        self.data = data
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        raw = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
        stroff = raw[shstrndx][4]
        self.sections = {}
        for rec in raw:
            name = bytes(data[stroff + rec[0]: data.index(b"\0", stroff + rec[0])]).decode()
            self.sections[name] = (rec[1], rec[3], rec[4], rec[5])
        _, _, off, size = self.sections[".rela.dyn"]
        self.relative = {}
        for slot, info, addend in struct.iter_unpack("<QQq", bytes(data[off:off + size])):
            if info & 0xFFFFFFFF == R_X86_64_RELATIVE:
                self.relative[slot] = addend
        _, _, symoff, _ = self.sections[".dynsym"]
        _, _, dynstr, _ = self.sections[".dynstr"]
        self.glob_dat = {}
        for slot, info, _ in struct.iter_unpack("<QQq", bytes(data[off:off + size])):
            if info & 0xFFFFFFFF == R_X86_64_GLOB_DAT:
                name = dynstr + struct.unpack_from("<I", data, symoff + 24 * (info >> 32))[0]
                self.glob_dat[slot] = bytes(data[name:data.index(b"\0", name)]).decode()
        _, addr, off, _ = self.sections[".eh_frame_hdr"]
        version, _, count_enc, table_enc = data[off:off + 4]
        if (version, count_enc, table_enc) != (1, 0x03, 0x3B):
            raise AssertionError("unexpected .eh_frame_hdr encoding")
        count = struct.unpack_from("<I", data, off + 8)[0]
        table = struct.unpack_from("<%di" % (2 * count), data, off + 12)
        self.fde_starts = [addr + table[2 * i] for i in range(count)]
        self.fde_records = [addr + table[2 * i + 1] for i in range(count)]

    def offset(self, va):
        for kind, addr, off, size in self.sections.values():
            if kind != 8 and addr and addr <= va < addr + size:
                return va - addr + off
        raise AssertionError("unmapped VA %#x" % va)

    def read(self, va, n):
        o = self.offset(va)
        return bytes(self.data[o:o + n])

    def u64(self, va):
        return struct.unpack("<Q", self.read(va, 8))[0]

    def u32(self, va):
        return struct.unpack("<I", self.read(va, 4))[0]

    def fde(self, va):
        i = bisect.bisect_right(self.fde_starts, va) - 1
        if i < 0:
            raise AssertionError("no FDE before %#x" % va)
        rec = self.fde_records[i]
        o = self.offset(rec)
        begin = rec + 8 + struct.unpack_from("<i", self.data, o + 8)[0]
        end = begin + struct.unpack_from("<I", self.data, o + 12)[0]
        if begin != self.fde_starts[i] or not begin <= va < end:
            raise AssertionError("no FDE covers %#x" % va)
        return begin, end


def text(ins):
    """Capstone Intel text with RIP-relative operands replaced by their absolute target."""

    def resolve(m):
        disp = int(m.group(2), 0)
        disp = disp if m.group(1) == "+" else -disp
        return "[rip->%#x]" % ((ins.address + ins.size + disp) & MASK64)

    return RIP.sub(resolve, (ins.mnemonic + " " + ins.op_str).strip())


class Decoder:
    """Linear decode of whole FDEs, cached. A decode must end exactly at the FDE end."""

    def __init__(self, img):
        self.img, self.cache = img, {}

    def rows(self, va):
        lo, hi = self.img.fde(va)
        if lo not in self.cache:
            rows = [(x.address, x.size, text(x), x.mnemonic) for x in _MD.disasm(self.img.read(lo, hi - lo), lo)]
            end = rows[-1][0] + rows[-1][1] if rows else lo
            if end != hi:
                raise AssertionError("FDE %#x decode stops at %#x, not at its end %#x" % (lo, end, hi))
            self.cache[lo] = rows
        return self.cache[lo]

    def text_at(self, va):
        for a, _, t, _ in self.rows(va):
            if a == va:
                return t
        raise AssertionError("%#x is not an instruction boundary of its FDE" % va)

    def window(self, start, stop):
        return [r for r in self.rows(start) if start <= r[0] < stop]


# ---------------------------------------------------------------------------------------------------------------
# Instruction obligations (FDE start: (FDE end, [(VA, decoded text)])).
# ---------------------------------------------------------------------------------------------------------------
CLAIMS = {
    # Tracked-lock constructor for the summary cache (C): lock word, vector, flag.
    0x2504AF0: (0x2505032, [
        (0x2504B1B, "mov qword ptr [rsp + 0xb8], 0"),
        (0x2504B27, "movups xmm0, xmmword ptr [rsi]"),
        (0x2504B2A, "movups xmmword ptr [rsp + 0xc0], xmm0"),
        (0x2504B32, "mov rax, qword ptr [rsi + 0x10]"),
        (0x2504B36, "mov qword ptr [rsp + 0xd0], rax"),
        (0x2504B56, "mov r15, rdi"),
        (0x2504E7B, "movups xmm0, xmmword ptr [rsp + 0xb8]"),
        (0x2504E83, "movups xmm1, xmmword ptr [rsp + 0xc8]"),
        (0x2504E8B, "movups xmmword ptr [r15 + 0x6b8], xmm1"),
        (0x2504E93, "movups xmmword ptr [r15 + 0x6a8], xmm0"),
        (0x2504F14, "mov dword ptr [r15 + 0x128], 0x3b9aca00"),
        (0x2504F46, "setne byte ptr [r15 + 0x6c8]"),
        (0x2504F4E, "mov rax, r15"),
    ]),
    # Info-handler state construction, copy 1 (O at rbx + 0xcd8, C at rbx + 0x13e0).
    0x2AEAEF0: (0x2AF0654, [
        (0x2AED829, "lea rdi, [rbx + 0xcd8]"),
        (0x2AED830, "lea rdx, [rip->0x604ebd]"),
        (0x2AED846, "mov ecx, 0x1c"),
        (0x2AED84B, "call 0x25055d0"),
        (0x2AED850, "lea r12, [rbx + 0x13e0]"),
        (0x2AED88E, "lea rax, [rip->0x604f33]"),
        (0x2AED899, "mov qword ptr [rsi + 0x10], 0x1d"),
        (0x2AED8B1, "lea rax, [rip->0x6442ac0]"),
        (0x2AED8BF, "lea rdi, [rsp + 0x3e0]"),
        (0x2AED8CC, "call qword ptr [rax + 0x18]"),
        (0x2AED8CF, "movabs rax, 0x8000000000000000"),
        (0x2AED8D9, "cmp qword ptr [rsp + 0x3e0], rax"),
        (0x2AED958, "mov rax, qword ptr [rsp + 0x3f0]"),
        (0x2AED960, "mov qword ptr [rsp + 0x1890], rax"),
        (0x2AED968, "movdqu xmm0, xmmword ptr [rsp + 0x3e0]"),
        (0x2AED971, "movdqa xmmword ptr [rsp + 0x1880], xmm0"),
        (0x2AED97A, "lea rdx, [rip->0x604ed9]"),
        (0x2AED988, "lea rsi, [rsp + 0x1880]"),
        (0x2AED990, "mov ecx, 0x22"),
        (0x2AED995, "mov rdi, r12"),
        (0x2AED998, "call 0x2504af0"),
        # ArcInner move chain (operands are derived, not listed): X constructor, three field copies and the bulk
        # copy through r13 = memcpy, allocation, copy into the allocation, strong-count increment, landing-pad drop.
        (0x2AEDBF1, "call 0x25034f0"), (0x2AEDC14, "call r13"), (0x2AEDC2B, "call r13"), (0x2AEDC43, "call r13"),
        (0x2AEDC6E, "call r13"), (0x2AEDC76, "call qword ptr [rip->0x64df480]"),
        (0x2AEDC98, "call qword ptr [rip->0x64df508]"), (0x2AEDCA6, "lock inc qword ptr [r14]"),
        (0x2AEF359, "call 0x2a966c0"),
    ]),
    # Copy 2 (same layout; Ready output at rsp + 0x730).
    0x2CB6500: (0x2CBBBDF, [
        (0x2CB8E49, "lea rdi, [rbx + 0xcd8]"),
        (0x2CB8E50, "lea rdx, [rip->0x60c27c]"),
        (0x2CB8E66, "mov ecx, 0x1c"),
        (0x2CB8E6B, "call 0x25055d0"),
        (0x2CB8E70, "lea r14, [rbx + 0x13e0]"),
        (0x2CB8EAE, "lea rax, [rip->0x60c2f2]"),
        (0x2CB8EB9, "mov qword ptr [rsi + 0x10], 0x1d"),
        (0x2CB8ED1, "lea rax, [rip->0x6442ac0]"),
        (0x2CB8EDF, "lea rdi, [rsp + 0x730]"),
        (0x2CB8EEC, "call qword ptr [rax + 0x18]"),
        (0x2CB8EEF, "movabs rax, 0x8000000000000000"),
        (0x2CB8EF9, "cmp qword ptr [rsp + 0x730], rax"),
        (0x2CB8F78, "mov rax, qword ptr [rsp + 0x740]"),
        (0x2CB8F80, "mov qword ptr [rsp + 0x3f0], rax"),
        (0x2CB8F88, "movdqu xmm0, xmmword ptr [rsp + 0x730]"),
        (0x2CB8F91, "movdqa xmmword ptr [rsp + 0x3e0], xmm0"),
        (0x2CB8F9A, "lea rdx, [rip->0x60c298]"),
        (0x2CB8FA8, "lea rsi, [rsp + 0x3e0]"),
        (0x2CB8FB0, "mov ecx, 0x22"),
        (0x2CB8FB5, "mov rdi, r14"),
        (0x2CB8FB8, "call 0x2504af0"),
        (0x2CB91DB, "call 0x25034f0"), (0x2CB91FE, "call r13"), (0x2CB9215, "call r13"), (0x2CB922D, "call r13"),
        (0x2CB9258, "call r13"), (0x2CB9260, "call qword ptr [rip->0x64df480]"),
        (0x2CB9282, "call qword ptr [rip->0x64df508]"), (0x2CB9290, "lock inc qword ptr [r14]"),
        (0x2CBA91D, "call 0x2c84910"),
    ]),
    # Drop of the info-handler state ArcInner image (one per copy): user-role cache, C and X drop glue.
    0x2A966C0: (0x2A96723, [(0x2A966CB, "call 0x2aa1fe0"), (0x2A966D7, "call 0x2a9d3c0"), (0x2A966ED, "jmp 0x2a9da10")]),
    0x2C84910: (0x2C84973, [(0x2C8491B, "call 0x2c8dee0"), (0x2C84927, "call 0x2c8a8e0"), (0x2C8493D, "jmp 0x2c8abe0")]),
    # vaultSummaries handler stage: O = [[future + 8] + 8], C = O + 0x708 (cache-read packet).
    0x2969340: (0x29698C1, [(0x29695C6, "mov rax, qword ptr [rbx + 8]"), (0x29695CA, "mov rdi, qword ptr [rax + 8]"),
                            (0x29695CE, "lea rax, [rdi + 0x708]")]),
    # The inner compute future reaches the compute payload.
    0x2979C10: (0x2979CA6, [(0x2979C5C, "call 0x29b1d20")]),
    0x29B1D20: (0x29B26ED, [(0x29B1D99, "call 0x2a58040"), (0x29B25A2, "call 0x2a58040")]),
    # Drop glue of C, two copies.
    0x2A9D3C0: (0x2A9D510, [
        (0x2A9D3C8, "lea r15, [rdi + 0x6b0]"), (0x2A9D3CF, "mov rdi, r15"), (0x2A9D3D2, "call 0x23297e0"),
        (0x2A9D3E6, "imul rsi, rax, 0x78"), (0x2A9D3EC, "call qword ptr [rip->0x64df4a0]"),
    ]),
    0x2C8A8E0: (0x2C8AA30, [
        (0x2C8A8E8, "lea r15, [rdi + 0x6b0]"), (0x2C8A8EF, "mov rdi, r15"), (0x2C8A8F2, "call 0x23297e0"),
        (0x2C8A906, "imul rsi, rax, 0x78"), (0x2C8A90C, "call qword ptr [rip->0x64df4a0]"),
    ]),
    # The update payload (count-mismatch rebuild): flag, write lock, element drop, vector store.
    0x2A5C2E0: (0x2A5C7E0, [
        (0x2A5C2F5, "movzx eax, byte ptr [rbx + 0x6c8]"),
        (0x2A5C32E, "lock cmpxchg qword ptr [rbx + 0x6a8], rcx"),
        (0x2A5C486, "lea r12, [rbx + 0x6b0]"),
        (0x2A5C490, "call 0x23297e0"),
        (0x2A5C4B1, "mov rax, qword ptr [r14 + 0x10]"),
        (0x2A5C4B5, "mov qword ptr [r12 + 0x10], rax"),
        (0x2A5C4BA, "movupd xmm0, xmmword ptr [r14]"),
        (0x2A5C4BF, "movupd xmmword ptr [r12], xmm0"),
    ]),
    # Summary collector 0x2382fa0: inlined Clearinghouses::get(0) and the builder context, both call sites.
    0x2382FA0: (0x2383651, [
        (0x2383020, "mov r12, qword ptr [r14 + 0x48]"),
        (0x2383024, "cmp qword ptr [r12 + 0x1340], 0"),
        (0x238302D, "je 0x23834e8"),
        (0x2383033, "mov rbx, qword ptr [r12 + 0x1338]"),
        (0x238303B, "mov word ptr [rsp + 0x110], 0x156"),
        (0x238304D, "call 0x44e0810"),
        (0x2383052, "lea rax, [r12 + 0x80]"),
        (0x238305A, "add r12, 0x670"),
        (0x2383061, "mov qword ptr [rsp + 0xa0], rbx"),
        (0x2383069, "mov qword ptr [rsp + 0xa8], rax"),
        (0x2383071, "mov qword ptr [rsp + 0xb0], r12"),
        (0x2383081, "lea rdx, [rsp + 0xa0]"),
        (0x2383089, "mov rsi, r15"),
        (0x238308C, "call qword ptr [rip->0x64e5098]"),
        (0x23833A4, "cmp qword ptr [r15 + 0x1340], 0"),
        (0x23833AC, "je 0x23834b4"),
        (0x23833B2, "mov rbx, qword ptr [r15 + 0x1338]"),
        (0x23833B9, "mov word ptr [rsp + 0xa0], 0x156"),
        (0x23833CB, "call 0x44e0810"),
        (0x23833D0, "lea rax, [r15 + 0x80]"),
        (0x23833D7, "add r15, 0x670"),
        (0x23833DE, "mov qword ptr [rsp + 0xa0], rbx"),
        (0x23833E6, "mov qword ptr [rsp + 0xa8], rax"),
        (0x23833EE, "mov qword ptr [rsp + 0xb0], r15"),
        (0x2383401, "lea rdx, [rsp + 0xa0]"),
        (0x2383409, "call qword ptr [rip->0x64e5098]"),
        (0x23834E8, "mov word ptr [rsp + 0x110], 0x156"),
        (0x23834F2, "lea rdi, [rip->0x7d3212]"),
        (0x23834F9, "lea rcx, [rip->0x648c5f8]"),
        (0x2383500, "lea r8, [rip->0x648b990]"),
        (0x238350F, "mov esi, 0x2b"),
        (0x2383514, "call qword ptr [rip->0x64df6a0]"),
    ]),
    # Clearinghouses::get (clearinghouses.rs:11) and get_mut (:17).
    0x446B2F0: (0x446B361, [
        (0x446B2F5, "cmp rsi, qword ptr [rdi + 0x10]"),
        (0x446B2F9, "jae 0x446b31d"),
        (0x446B2FB, "imul rbx, rsi, 0x510"),
        (0x446B302, "add rbx, qword ptr [rdi + 8]"),
        (0x446B306, "mov word ptr [rsp], 0x156"),
        (0x446B30F, "call 0x44e0810"),
        (0x446B31D, "mov word ptr [rsp], 0x156"),
        (0x446B323, "lea rdi, [rip->0x7d3212]"),
        (0x446B32A, "lea rcx, [rip->0x648c5f8]"),
        (0x446B331, "lea r8, [rip->0x648b990]"),
        (0x446B33B, "mov esi, 0x2b"),
        (0x446B340, "call qword ptr [rip->0x64df6a0]"),
    ]),
    0x446B3F0: (0x446B461, [(0x446B431, "lea r8, [rip->0x648b9a8]")]),
    # Builder -> Vault::vault_equity -> vault amount: the context pointer travels unchanged.
    0x2ED78C0: (0x2ED7B06, [
        (0x2ED78CE, "mov r13, rdx"), (0x2ED78D1, "mov r15, rsi"), (0x2ED791C, "mov rdi, r15"),
        (0x2ED791F, "mov rsi, r13"), (0x2ED7922, "call qword ptr [rip->0x64e7920]"),
    ]),
    0x44AAD40: (0x44AB017, [
        (0x44AAD4E, "mov rbx, rsi"), (0x44AAD51, "mov r15, rdi"), (0x44AAD54, "lea rsi, [rdi + 0x8c]"),
        (0x44AAD5B, "mov rdi, rbx"), (0x44AAD5E, "call 0x44a9430"),
    ]),
    0x44A9430: (0x44A97AF, [
        (0x44A943E, "mov rbx, rsi"),
        (0x44A9441, "mov r14, rdi"),
        (0x44A9444, "mov r15, qword ptr [rdi]"),
        (0x44A9456, "lea rdi, [r15 + 0x60]"),
        (0x44A945F, "call 0x4716be0"),
        (0x44A9475, "lea rsi, [rip->0x64fda80]"),
        (0x44A9480, "mov qword ptr [rsp], r15"),
        (0x44A9484, "add r15, 0x148"),
        (0x44A9490, "mov edx, 1"),
        (0x44A9495, "mov ecx, 1"),
        (0x44A949A, "mov r9, r15"),
        (0x44A949D, "call qword ptr [rip->0x64e6d20]"),
        (0x44A94AD, "mov edi, 0x370"),
        (0x44A94B2, "add rdi, qword ptr [r14 + 8]"),
        (0x44A94CA, "call 0x4716cc0"),
        (0x44A94E0, "lea r15, [rip->0x64fd958]"),
        (0x44A95BF, "mov r14, qword ptr [r14 + 0x10]"),
        (0x44A95D7, "mov rdi, r14"),
        (0x44A95DA, "call qword ptr [rip->0x64e6498]"),
        (0x44A9671, "add r14, 0x58"),
        (0x44A9680, "xor edx, edx"),
        (0x44A9682, "xor ecx, ecx"),
        (0x44A9684, "mov r8, r14"),
        (0x44A9687, "call 0x3694920"),
        (0x44A96A9, "shr rax, 2"),
        (0x44A96AD, "movabs rcx, 0x28f5c28f5c28f5c3"),
        (0x44A96B7, "mul rcx"),
        (0x44A96BA, "shr rdx, 2"),
        (0x44A96BE, "mov rax, r14"),
        (0x44A96C1, "add rax, rdx"),
    ]),
    # Checkpoint writer whose field offsets match the builder context: key names and their state operands.
    0x5481900: (0x548263C, [
        (0x5481A90, "lea rsi, [rip->0x92936d]"),
        (0x5481A97, "mov edx, 3"),
        (0x5481AAE, "lea r8, [r15 + 0x1330]"),
        (0x5481AC7, "call 0x52f8530"),
        (0x5481AE0, "lea rsi, [rip->0x929370]"),
        (0x5481AE7, "mov edx, 3"),
        (0x5481AFE, "lea rsi, [r15 + 0x80]"),
        (0x5481B0B, "call 0x5aefeb0"),
        (0x5481BEB, "lea rdx, [r15 + 0x670]"),
        (0x5481BF8, "call 0x5674790"),
        (0x5481C73, "lea rdx, [r15 + 0x1588]"),
        (0x5481C80, "call 0x5673e00"),
    ]),
    # The three other writers of the "cls" key: a second layout puts cls at +0x7c0 (0xb70 lower).
    0x5480950: (0x548168C, [(0x5480AE0, "lea rsi, [rip->0x92936d]"), (0x5480AFE, "lea r8, [r15 + 0x7c0]"),
                            (0x5480B4E, "lea rsi, [r15 + 0x80]")]),
    0x55E9430: (0x55E98BD, [(0x55E94E6, "lea rsi, [rip->0x92936d]"), (0x55E9504, "lea rsi, [rbx + 0x7c0]")]),
    0x55E98C0: (0x55E9D4D, [(0x55E9976, "lea rsi, [rip->0x92936d]"), (0x55E9994, "lea rsi, [rbx + 0x1330]")]),
    0x5674790: (0x5674EEE, [(0x56747AD, "lea rsi, [rip->0x929382]"), (0x56747B4, "mov edx, 3")]),
    0x5673E00: (0x5673F27, [(0x5673E1E, "lea rax, [rip->0x92938e]"), (0x5673E25, "mov edx, 3")]),
    # The vault table owner's offsets (compute payload and num_vaults payload).
    0x2A58040: (0x2A588CE, [(0x2A5813D, "mov rcx, qword ptr [rax + 0x1588]"),
                            (0x2A58165, "mov rdi, qword ptr [rax + 0x15a0]")]),
    0x2A366A0: (0x2A36BB2, [(0x2A3677D, "mov r14, qword ptr [rax + 0x15a0]")]),
    # Residue 0x2ad7140: a copy of +0x5e0 at +0x6a8, a monotonic clock reading at +0x6b0 (qword) and +0x6b8 (dword),
    # and a static name pointer at +0x6c0. (0x2ad9408, the qword 9 at +0x6c8, is mutated by a control.)
    0x2AD7140: (0x2ADCE3A, [
        (0x2AD9366, "mov r14, qword ptr [rbx + 0x5e0]"),
        (0x2AD936D, "mov qword ptr [rbx + 0x6a8], r14"),
        (0x2AD9387, "mov edi, 1"),
        (0x2AD9391, "call 0x5c842e0"),
        (0x2AD9396, "mov qword ptr [rbx + 0x6b0], rax"),
        (0x2AD939D, "mov dword ptr [rbx + 0x6b8], edx"),
        (0x2AD93A3, "lea rax, [rip->0x605c55]"),
        (0x2AD9401, "mov qword ptr [rbx + 0x6c0], rax"),
    ]),
    # clock_gettime(edi, &ts) through GLOB_DAT 0x64e1248; returns tv_sec in rax and tv_nsec (< 1e9) in rdx.
    0x5C842E0: (0x5C843A9, [
        (0x5C842E9, "lea rsi, [rbp - 0x20]"),
        (0x5C842ED, "call qword ptr [rip->0x64e1248]"),
        (0x5C842F8, "mov rdx, qword ptr [rbp - 0x18]"),
        (0x5C842FC, "cmp rdx, 0x3b9aca00"),
        (0x5C84305, "mov rax, qword ptr [rbp - 0x20]"),
    ]),
}

STRINGS = {  # VA: bytes
    0x604EBD: b"info_handler_user_role_cache", 0x604ED9: b"info_handler_small_vault_summaries",
    0x604F33: b"compute_small_vault_summaries", 0x60C27C: b"info_handler_user_role_cache",
    0x60C298: b"info_handler_small_vault_summaries", 0x60C2F2: b"compute_small_vault_summaries",
    0x7D3212: b"called `Result::unwrap()` on an `Err` value",
    0x92936D: b"cls", 0x929370: b"scl", 0x929382: b"blp", 0x92938E: b"vlt",
    0x605C55: b"EvmKvsMsg",
}
SLOTS = {  # RELATIVE slot: target
    0x6442AD8: 0x2979C10,  # inner compute future vtable 0x6442ac0, poll slot +0x18
    0x64E5098: 0x2ED78C0,  # summary builder
    0x64E7920: 0x44AAD40,  # Vault::vault_equity
    0x64E6D20: 0x3BEB980,  # base conversion called by the vault amount
    0x64E6498: 0x369A210,  # third-store (borrow-lend user row) lookup
    0x64E0FF0: 0x5BB2440,  # RwLock exclusive slow path
    # Slots the emulation stubs (emulate.py keys every stub by these targets).
    0x64DF480: 0x6355830, 0x64DF498: 0x141E264, 0x64E1078: 0x154C700, 0x64E5C00: 0x47721F0, 0x64E5BF8: 0x64FDC1C,
    0x64DF4A0: 0x635DE30, 0x64E1000: 0x5BB35F0, 0x64E1028: 0x1562120,
}
LOCK_WORD, ARC_HEADER = 0x6A8, 0x10  # C's lock word; strong and weak counts in front of an ArcInner's data
WRITER_FLAG_OF_C, ELEMENT_DROP = 0x6C8, 0x23297E0
# Info-handler state: the init futures move the user-role cache, C and X into one ArcInner image and box it.
X_CONSTRUCTOR, USER_ROLE_CONSTRUCTOR, ARC_DROPS = 0x25034F0, 0x25055D0, (0x2A966C0, 0x2C84910)
MEMCPY_SLOT, ALLOC_SLOT, SELF_SPILL = 0x64DF508, 0x64DF480, 0x10
UPDATE, UPDATE_WRAPPER, HANDLER = 0x2A5C2E0, 0x29D5AE0, 0x2969340
CONSTRUCTOR, INIT_FUTURES, DROPS = 0x2504AF0, (0x2AEAEF0, 0x2CB6500), (0x2A9D3C0, 0x2C8A8E0)
LOC_GET, LOC_GET_MUT = 0x648B990, 0x648B9A8
FLAG_STATIC, SLOT_FLAG_PTR = 0x64FDC1C, 0x64E5BF8


def check_identity(data):
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit("artifacts/node/115/hl-node is not node #115 %s" % SHA256)


def location(img, va):
    ptr, length = img.relative.get(va), img.u64(va + 8)
    if ptr is None or not 0 < length < 256:
        raise AssertionError("no Location record at %#x" % va)
    try:
        return img.read(ptr, length).decode(), img.u32(va + 16), img.u32(va + 20)
    except (UnicodeDecodeError, AssertionError) as exc:
        raise AssertionError("no Location record at %#x (%s)" % (va, exc)) from None


def writes(t, reg):
    """True when the instruction text writes register `reg` (64-bit name) or one of its low parts."""
    names = {"rax": "eax|ax|al", "rbx": "ebx|bx|bl", "rcx": "ecx|cx|cl", "rdx": "edx|dx|dl", "rsi": "esi|si|sil",
             "rdi": "edi|di|dil", "rbp": "ebp|bp|bpl"}.get(reg, "%sd|%sw|%sb" % (reg, reg, reg))
    m = re.match(r"(\w+) (\w+)(,|$)", t)
    if not m or m.group(1) in ("cmp", "test", "push", "call", "jmp", "ucomisd", "comisd", "bt"):
        return m is not None and m.group(1) == "pop" and re.fullmatch(reg + "|" + names, m.group(2)) is not None
    return re.fullmatch(reg + "|" + names, m.group(2)) is not None


# ---------------------------------------------------------------------------------------------------------------
# Censuses over .text
# ---------------------------------------------------------------------------------------------------------------
def text_disp32(img):
    _, addr, off, size = img.sections[".text"]
    buf = np.frombuffer(bytes(img.data[off:off + size]), dtype=np.uint8)
    disp = (buf[:-4].astype(np.int64) | (buf[1:-3].astype(np.int64) << 8)
            | (buf[2:-2].astype(np.int64) << 16) | (buf[3:-1].astype(np.int64) << 24))
    return addr, np.where(disp >= 1 << 31, disp - (1 << 32), disp)


def references(img, dec, targets):
    """rel32 / RIP disp32 references (an immediate of 0, 1, 2 or 4 bytes may follow the field) and RELATIVE slots."""
    addr, disp = text_disp32(img)
    pos = np.arange(len(disp), dtype=np.int64) + addr
    out = {}
    for t in targets:
        cand = set()
        for tail in (0, 1, 2, 4):
            cand.update((pos[(pos + 4 + tail + disp) == t]).tolist())
        sites = []
        for p in sorted(cand):
            try:
                rows = dec.rows(p)
            except AssertionError as exc:
                sites.append("%#x unresolved (%s)" % (p, exc))
                continue
            for a, size, t_, _ in rows:
                if a <= p < a + size:
                    if t_.endswith(" %#x" % t) or ("[rip->%#x]" % t) in t_:
                        sites.append("%#x %s" % (a, t_))
                    break
        sites += ["RELATIVE slot %#x" % s for s in sorted(s for s, v in img.relative.items() if v == t)]
        out["%#x" % t] = sorted(set(sites))
    return out


def fdes_with_disp(img, dec, disp):
    """FDEs holding a decoded instruction whose memory operand is [reg + disp] (reg not rsp, not rip)."""
    _, addr, off, size = img.sections[".text"]
    body = bytes(img.data[off:off + size])
    needle, found = disp.to_bytes(4, "little"), set()
    p = body.find(needle)
    while p >= 0:
        va = addr + p
        try:
            for a, sz, t, _ in dec.rows(va):
                if a <= va < a + sz:
                    if re.search(r"\[r(?!sp|ip)\w+ \+ %#x\]" % disp, t):
                        found.add(dec.img.fde(va)[0])
                    break
        except AssertionError:
            pass
        p = body.find(needle, p + 1)
    return sorted(found)


SUB = {}
for _r64, _names in {"rax": "eax ax al ah", "rbx": "ebx bx bl bh", "rcx": "ecx cx cl ch", "rdx": "edx dx dl dh",
                     "rsi": "esi si sil", "rdi": "edi di dil", "rbp": "ebp bp bpl", "rsp": "esp sp spl"}.items():
    for _n in [_r64] + _names.split():
        SUB[_n] = _r64
for _i in range(8, 16):
    for _s in ("", "d", "w", "b"):
        SUB["r%d%s" % (_i, _s)] = "r%d" % _i
VOLATILE64 = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
UNRESOLVED = ("load [rsp", "argument ", "no predecessor", "clobbered", "search limit", "other: ", "pop", "xchg",
              "xadd", "cmpxchg", "implicit")


def definition(t, reg):
    """How instruction text `t` sets 64-bit register `reg`: None (not written), ("copy", src), ("add", imm) or
    ("def", description)."""
    t = t[5:] if t.startswith("lock ") else t
    mn, _, rest = t.partition(" ")
    ops = rest.split(", ") if rest else []
    if mn.startswith("j") or mn in ("push", "cmp", "test", "call", "ret", "ucomisd", "comisd", "bt", "nop", "ud2",
                                    "int3", "endbr64", "pause", "lfence", "mfence", "sfence", "prefetcht0"):
        return None
    if mn in ("mul", "div", "idiv", "cqo", "cdq", "cdqe", "cwde") or (mn == "imul" and len(ops) == 1):
        return ("def", "implicit " + mn) if reg in ("rax", "rdx") else None
    if mn.startswith("rep") or (re.fullmatch(r"(?:movs|stos|lods|cmps|scas)[bwdq]", mn) and not any(
            o.startswith(("xmm", "ymm")) for o in ops)):  # string instructions, not movsx/movsxd/SSE movsd
        return ("def", "implicit " + mn) if reg in ("rdi", "rsi", "rcx", "rax") else None
    if mn == "cmpxchg":
        return ("def", "cmpxchg") if reg == "rax" else None
    if mn in ("xchg", "xadd"):
        return ("def", mn) if any(SUB.get(o) == reg for o in ops) else None
    if not ops or SUB.get(ops[0]) != reg:
        return None
    if mn == "pop":
        return ("def", "pop")
    src = ops[1] if len(ops) > 1 else ""
    if mn == "mov" and SUB.get(src):
        return ("copy", SUB[src])
    if mn == "mov" and re.fullmatch(r"0x[0-9a-f]+|\d+", src):
        return ("def", "const %#x" % int(src, 0))
    if mn in ("xor", "sub") and SUB.get(src) == reg:
        return ("def", "const 0")
    if mn == "lea":
        return ("def", "lea " + src)
    if mn == "mov" and src.startswith("qword ptr ["):
        return ("def", "load " + src[10:])
    if mn == "add" and re.fullmatch(r"0x[0-9a-f]+|\d+", src):
        return ("add", int(src, 0))
    return ("def", "other: " + t)


def jump_tables(img, rows, lo, hi):
    """Edges of `jmp reg` dispatches built as lea T / movsxd [T + i*4] / add / jmp. A table ends at the next table
    base of the same FDE, or at the first entry that is not an instruction start of the FDE."""
    at, found = {r[0]: i for i, r in enumerate(rows)}, []
    for i, (a, _, t, mn) in enumerate(rows):
        if mn != "jmp" or not SUB.get(t[4:]):
            continue
        for _, _, t2, _ in rows[max(0, i - 4):i]:
            m = re.fullmatch(r"lea \w+, \[rip->(0x[0-9a-f]+)\]", t2)
            if m:
                found.append((i, int(m.group(1), 16)))
    bases, edges = sorted({tb for _, tb in found}), []
    for i, table in found:
        limit = next((b for b in bases if b > table), None)
        for j in range(512):
            if limit is not None and table + 4 * j >= limit:
                break
            target = table + struct.unpack("<i", img.read(table + 4 * j, 4))[0]
            if not (lo <= target < hi and target in at):
                break
            edges.append((i, at[target]))
    return edges


class Flow:
    """Backward reaching definitions over one FDE: direct jumps, fallthrough and recognised jump tables. Calls are
    assumed to return and to clobber the System V volatile registers; padding without a predecessor is skipped."""

    def __init__(self, img, rows):
        self.rows, self.memo = rows, {}
        lo, hi = rows[0][0], rows[-1][0] + rows[-1][1]
        at = {r[0]: i for i, r in enumerate(rows)}
        self.preds = {}
        for i, (a, _, t, mn) in enumerate(rows):
            m = re.fullmatch(r"j\w+ (0x[0-9a-f]+)", t)
            if m and int(m.group(1), 16) in at:
                self.preds.setdefault(at[int(m.group(1), 16)], []).append(i)
        for src, dst in jump_tables(img, rows, lo, hi):
            self.preds.setdefault(dst, []).append(src)

    def reaching(self, k, reg, limit=4000):
        return {d for d, _ in self.reaching_sites(k, reg, limit)}

    def reaching_sites(self, k, reg, limit=4000):
        """reaching() with the row index of each defining instruction (None at entry or when unresolved)."""
        key = ("sites", k, reg, limit)
        if key not in self.memo:
            self.memo[key] = self._reaching_sites(k, reg, limit)
        return self.memo[key]

    def _reaching_sites(self, k, reg, limit):
        out, seen, work = set(), set(), [(k, reg, 0)]
        while work:
            i, r, add = work.pop()
            preds = list(self.preds.get(i, []))
            if i > 0 and self.rows[i - 1][3] not in ("jmp", "ret", "ud2"):
                preds.append(i - 1)
            if not preds:
                if i > 0 and self.rows[i][3] in ("nop", "int3"):
                    continue  # alignment padding after an unconditional jump: unreachable
                out.add((("argument %s at entry" % r + (" + %#x" % add if add else "")) if i == 0 else
                         "no predecessor at %#x for %s" % (self.rows[i][0], r), None))
                continue
            for p in preds:
                if (p, r, add) in seen:
                    continue
                seen.add((p, r, add))
                if len(seen) > limit:
                    out.add(("search limit", None))
                    return out
                a, _, t, mn = self.rows[p]
                d = definition(t, r)
                if d is None:
                    if mn == "call" and r in VOLATILE64:
                        out.add(("clobbered by call at %#x" % a, p))
                    else:
                        work.append((p, r, add))
                elif d[0] == "copy":
                    work.append((p, d[1], add))
                elif d[0] == "add":
                    work.append((p, r, add + d[1]))
                else:
                    out.add((d[1] + (" + %#x" % add if add else ""), p))
        return out


def resolved(defs):
    return all(not d.startswith(UNRESOLVED) for d in defs)


def address_class(defs, disp):
    """on +disp / other address (lea or direct operand) / loaded pointer / unresolved."""
    if any(("+ %#x]" % disp) in d for d in defs):
        return "on +%#x" % disp
    if all(d.startswith(("lea [", "direct [")) for d in defs):
        return "other address"
    return "loaded pointer" if resolved(defs) else "unresolved"


def lock_ops(img, dec, disp):
    """Every qword `lock cmpxchg` in an FDE that mentions [R + disp]: the lock address and the two values."""
    out = []
    for lo in fdes_with_disp(img, dec, disp):
        rows = dec.rows(lo)
        flow = None
        for k, (a, _, t, _) in enumerate(rows):
            m = re.fullmatch(r"lock cmpxchg qword ptr \[(.+?)\], (\w+)", t)
            if not m:
                continue
            flow = flow or Flow(img, rows)
            operand, new = m.groups()
            if re.fullmatch(r"r(?!sp|ip)\w+ \+ %#x" % disp, operand):
                where = {"direct [%s]" % operand}
            elif SUB.get(operand):
                where = flow.reaching(k, SUB[operand])
            else:
                where = {"operand [%s]" % operand}
            expected, value = flow.reaching(k, "rax"), flow.reaching(k, SUB[new])
            if expected == {"const 0"} and value == {"const 0x8"}:
                kind = "exclusive_acquire"
            elif expected == {"const 0x8"} and value == {"const 0"}:
                kind = "exclusive_release"
            elif value and all(re.fullmatch(r"lea \[r\w+ \+ 0x10\]", v) for v in value):
                kind = "shared_acquire"
            else:
                kind = "other expected=%s new=%s" % (sorted(expected), sorted(value))
            target = address_class(where, disp)
            out.append({"fde": lo, "va": a, "where": sorted(where), "kind": kind, "target": target})
    return out


def writer_features(dec, img, fde, acquire_va):
    """Flag byte the payload reads from the locked object before the exclusive acquire, and whether it drops
    0x78-byte summary elements (0x23297e0)."""
    rows = dec.rows(fde)
    k = next(i for i, r in enumerate(rows) if r[0] == acquire_va)
    m = re.search(r"\[(r\w+) \+ %#x\]" % LOCK_WORD, rows[k][2])
    if m:
        base = m.group(1)
    else:
        defs = Flow(img, rows).reaching(k, SUB[re.search(r"\[(\w+)\]", rows[k][2]).group(1)])
        base = re.search(r"\[(r\w+) \+ %#x\]" % LOCK_WORD, sorted(defs)[0]).group(1)
    aliases = {base} | {m.group(1) for _, _, t, _ in rows[:k]
                         for m in [re.fullmatch(r"mov %s, (r\w+)" % base, t)] if m}
    flag = None
    for _, _, t, _ in rows[:k]:
        m = re.fullmatch(r"movzx \w+, byte ptr \[(r\w+) \+ (0x[0-9a-f]+)\]", t)
        if m and m.group(1) in aliases and int(m.group(2), 16) >= LOCK_WORD:
            flag = m.group(2)
            break
    drops = any(t == "call %#x" % ELEMENT_DROP for _, _, t, _ in rows)
    return {"fde": "%#x" % fde, "lock_base": "/".join(sorted(aliases)), "entry_flag_offset": flag,
            "calls_summary_element_drop": drops}


def slow_path_census(img, dec, refs, writers, containers):
    """Lock address in rdi at every call or tail call of the exclusive slow path (slot 0x64e0ff0 or 0x5bb2440). An
    address on C's lock word as seen from a container of C (`containers`) is rejected outright."""
    slot, target = 0x64E0FF0, SLOTS[0x64E0FF0]
    sites = [s for s in refs["%#x" % slot] + refs["%#x" % target] if re.match(r"0x[0-9a-f]+ (call|jmp) ", s)]
    out = []
    for s in sites:
        va = int(s.split()[0], 16)
        lo = img.fde(va)[0]
        rows = dec.rows(va)
        k = next(i for i, r in enumerate(rows) if r[0] == va)
        defs = Flow(img, rows).reaching(k, "rdi")
        cls = address_class(defs, LOCK_WORD)
        if any(address_class(defs, d).startswith("on ") for d in containers):
            raise AssertionError("exclusive slow path at %#x on a container-relative C lock word %r" % (va, defs))
        if cls != "other address" and "%#x" % lo not in writers:
            raise AssertionError("exclusive slow path at %#x (%s %r) outside the writers" % (va, cls, defs))
        out.append({"site": "%#x" % va, "fde": "%#x" % lo, "rdi": sorted(defs), "class": cls})
    return sorted(out, key=lambda r: int(r["site"], 16))


PURE_WRITES = ("mov", "lea", "movzx", "movsx", "movsxd", "movabs", "pop")
C_TAIL = 0x28  # bytes from the lock word of a C (+0x6a8) to the end of C (0x6d0)
SAFE_CALLEE = ("not read", "pointer field", "beyond C", "word only")
SAFE_FORWARD = (" not read", "not an argument", " word only")  # what a word-only callee may forward the address to


def reads_reg(t, reg):
    """Whether instruction text `t` reads 64-bit register `reg` (the destination of a pure write excluded)."""
    mn, _, rest = (t[5:] if t.startswith("lock ") else t).partition(" ")
    ops = rest.split(", ") if rest else []
    if mn in ("xor", "sub") and len(ops) == 2 and ops[0] == ops[1]:
        return False
    for i, o in enumerate(ops):
        if i == 0 and "[" not in o and (mn in PURE_WRITES or mn.startswith("set")):
            continue
        if any(SUB.get(tok) == reg for tok in re.findall(r"[a-z0-9]+", o)):
            return True
    return False


def leaves(t, mn, lo, hi):
    """A call, or a jmp that leaves the FDE (tail call)."""
    m = re.fullmatch(r"jmp (0x[0-9a-f]+)", t)
    return mn == "call" or (mn == "jmp" and not (m and lo <= int(m.group(1), 16) < hi))


IMPORT_ARITY = {"clock_gettime": 2, "sched_yield": 0, "memcpy": 3, "memmove": 3}  # System V integer arguments


def forward_use(img, dec, flow, k, t, reg, depth):
    """Class of the use of `reg` by the target of the call or tail jump `t` at row k (two levels deep)."""
    m2 = re.fullmatch(r"(?:call|jmp) (0x[0-9a-f]+)", t)
    m3 = re.fullmatch(r"(?:call|jmp) qword ptr \[rip->(0x[0-9a-f]+)\]", t)
    m4 = re.fullmatch(r"(?:call|jmp) (r\w+)", t)
    slot = int(m3.group(1), 16) if m3 else None
    if m4:
        defs = flow.reaching(k, SUB[m4.group(1)])
        ss = {int(mm.group(1), 16) for x in defs for mm in [re.fullmatch(r"load \[rip->(0x[0-9a-f]+)\]", x)] if mm}
        slot = ss.pop() if len(ss) == 1 and len(defs) == 1 else None
        if slot is None:
            return "unresolved register call"
    if slot is not None and slot in img.glob_dat:
        name = img.glob_dat[slot]
        if name not in IMPORT_ARITY:
            return "import %s" % name
        return "import %s: %s" % (name, "not an argument" if ARGS.index(reg) >= IMPORT_ARITY[name] else "argument")
    target = int(m2.group(1), 16) if m2 else img.relative.get(slot)
    if target is None:
        return "unresolved"
    if depth >= 2:
        return "%#x not analysed" % target
    return "%#x %s" % (target, argument_use(img, dec, target, reg, depth + 1)["class"])


MEM_OPERAND = re.compile(r"\[([^\]]+)\]")


def parse_mem(inner):
    """(base, index, scale, displacement) of a Capstone Intel memory operand body such as `rdi + 8`, `rbx - 0x10`
    or `rax + rcx*8 + 0x20`; None for a form this parser does not know. RIP operands are already absolute."""
    if inner.startswith("rip->"):
        return ("rip", None, 1, int(inner[5:], 16))
    terms = re.split(r" ([+-]) ", inner)
    base = index = None
    scale, disp = 1, 0
    for i in range(0, len(terms), 2):
        sign, term = (terms[i - 1] if i else "+"), terms[i]
        scaled = re.fullmatch(r"([a-z][a-z0-9]*)\*([1248])", term)
        if re.fullmatch(r"0x[0-9a-f]+|\d+", term):
            disp += int(term, 0) if sign == "+" else -int(term, 0)
        elif sign == "+" and i == 0 and SUB.get(term):
            base = term
        elif sign == "+" and scaled and SUB.get(scaled.group(1)) and index is None:
            index, scale = scaled.group(1), int(scaled.group(2))
        elif sign == "+" and SUB.get(term) and base is not None and index is None:
            index = term
        else:
            return None
    return base, index, scale, disp


def value_registers(t):
    """64-bit registers instruction text `t` reads as values: outside memory operands, and not the destination of a
    pure write."""
    mn, _, rest = (t[5:] if t.startswith("lock ") else t).partition(" ")
    out = set()
    for i, o in enumerate(rest.split(", ") if rest else []):
        if "[" in o or (i == 0 and (mn in PURE_WRITES or mn.startswith("set"))):
            continue
        out |= {SUB[x] for x in re.findall(r"[a-z][a-z0-9]*", o) if SUB.get(x)}
    return out


def root_offset(root, d):
    """Offset of definition `d` from a root: ("argument", reg) is that register's value at entry (`add` folded in);
    ("window", lo, hi) is a pointer lea [R + D] with lo <= D <= hi and R not rsp/rip (a later `add` folded in)."""
    if root[0] == "argument":
        m = re.fullmatch(r"argument (\w+) at entry(?: \+ (0x[0-9a-f]+))?", d)
        return int(m.group(2) or "0", 16) if m and m.group(1) == root[1] else None
    m = re.fullmatch(r"lea \[r(?!sp|ip)\w+ \+ (0x[0-9a-f]+)\](?: \+ (0x[0-9a-f]+))?", d)
    return int(m.group(1), 16) + int(m.group(2) or "0", 16) if m and root[1] <= int(m.group(1), 16) <= root[2] else None


def derived_offsets(flow, k, reg, root, depth=0):
    """Offsets o such that `reg` before row k may hold a root value + o (see root_offset). Copies and `add` are
    followed inside Flow; base-only `lea`, `sub` of a constant and `cmov` here. None in the result marks an address
    computed from a root with a variable (pointer arithmetic, an indexed `lea`). Loads and arithmetic such as
    shifts or multiplies (a hash of the address) are not derived from the root."""
    key = ("derived", k, reg, root, depth)
    if key not in flow.memo:
        flow.memo[key] = _derived_offsets(flow, k, reg, root, depth)
    return flow.memo[key]


def _derived_offsets(flow, k, reg, root, depth):
    out = set()
    for d, p in flow.reaching_sites(k, reg):
        r0 = root_offset(root, d)
        if r0 is not None:
            out.add(r0)
            continue
        if p is None or depth >= 4 or d.startswith(("load ", "const ")):
            continue
        t = flow.rows[p][2]
        ml = re.fullmatch(r"lea \[([^\]]+)\]((?: \+ 0x[0-9a-f]+)?)", d)
        if ml:
            parsed = parse_mem(ml.group(1))
            regs = {SUB[x] for x in re.findall(r"[a-z][a-z0-9]*", ml.group(1)) if SUB.get(x)}
            derived = {r: o for r in regs for o in [derived_offsets(flow, p, r, root, depth + 1)] if o}
            if not derived:
                continue
            extra = int(ml.group(2)[3:], 16) if ml.group(2) else 0
            if parsed and parsed[0] and parsed[1] is None and set(derived) == {SUB[parsed[0]]}:
                out |= {None if o is None else o + parsed[3] + extra for o in derived[SUB[parsed[0]]]}
            else:
                out.add(None)
        else:
            mn, _, rest = (t[5:] if t.startswith("lock ") else t).partition(" ")
            if not (mn.startswith("cmov") or mn in ("sub", "sbb", "add", "adc", "and", "or", "xadd", "xchg")):
                continue  # shifts, multiplies, xor, ...: a number such as a hash, not an address
            ops = rest.split(", ") if rest else []
            dest = SUB.get(ops[0]) if ops else None
            prior = derived_offsets(flow, p, dest, root, depth + 1) if dest else set()
            src = ops[1] if len(ops) > 1 else ""
            if mn == "xchg":  # reg receives the other register's old value
                if dest and SUB.get(src):
                    out |= derived_offsets(flow, p, SUB[src] if dest == reg else dest, root, depth + 1)
            elif mn.startswith("cmov"):  # either the old value or the source
                out |= prior | (derived_offsets(flow, p, SUB[src], root, depth + 1) if SUB.get(src) else set())
            elif mn == "sub" and prior and re.fullmatch(r"0x[0-9a-f]+|\d+", src):
                out |= {None if o is None else o - int(src, 0) for o in prior}
            elif (mn in ("sub", "sbb") and prior) or (mn in ("add", "adc", "and", "or", "xadd") and any(
                    derived_offsets(flow, p, r, root, depth + 1) for r in value_registers(t))):
                out.add(None)  # pointer arithmetic with a variable: an address in or near the object, offset unknown
    return out


def arg_offsets(flow, k, reg, areg):
    """derived_offsets() rooted at the value of argument register `areg` at entry."""
    return derived_offsets(flow, k, reg, ("argument", areg))


def argument_use(img, dec, target, reg, depth=0):
    """What callee `target` does with the value of argument register `reg`: memory offsets it accesses through it,
    whether it loads the qword there and dereferences that, and whether it reads or forwards it at all. A `lea`
    operand only computes an address: derived_offsets follows it into the loads, stores and forwards that use it."""
    rows = dec.rows(target)
    lo, hi = rows[0][0], rows[-1][0] + rows[-1][1]
    flow, entry = Flow(img, rows), "argument %s at entry" % reg
    read, forwarded, unresolved, moved, moved_offs = False, [], [], [], set()
    disps, writes, loaded, deref = set(), set(), set(), []
    for k, (a, _, t, mn) in enumerate(rows):
        m = re.fullmatch(r"mov \w+, qword ptr \[(\w+)\]", t)
        if m and SUB.get(m.group(1)) and 0 in arg_offsets(flow, k, SUB[m.group(1)], reg):
            loaded.add("load [%s]" % m.group(1))
    for k, (a, _, t, mn) in enumerate(rows):
        if reads_reg(t, reg) and entry in flow.reaching(k, reg):
            read = True
        if leaves(t, mn, lo, hi):
            for r in ARGS:
                offs = arg_offsets(flow, k, r, reg)
                if 0 in offs:
                    forwarded.append((k, a, t, r))
                if offs - {0}:
                    moved.append((k, a, t, r, offs - {0}))
        first = t.partition(" ")[2].split(", ")[0]
        for m in MEM_OPERAND.finditer(t) if mn not in ("nop", "lea") else ():
            parsed = parse_mem(m.group(1))
            regs = {SUB[x] for x in re.findall(r"[a-z][a-z0-9]*", m.group(1)) if SUB.get(x)}
            derived = {r: o for r in regs for o in [arg_offsets(flow, k, r, reg)] if o}
            base = SUB.get(parsed[0]) if parsed and parsed[0] not in (None, "rip") else None
            index = SUB.get(parsed[1]) if parsed and parsed[1] else None
            if not derived:
                if base:
                    defs = flow.reaching(k, base)
                    if defs and defs <= loaded:
                        deref.append(a)
                continue
            if parsed is None:
                unresolved.append("%#x %s (unknown form)" % (a, t))
            elif index in derived or base not in derived:
                unresolved.append("%#x %s (argument as index)" % (a, t))
            elif None in derived[base] or index is not None:
                unresolved.append("%#x %s (computed or indexed base)" % (a, t))
            else:
                offs = {o + parsed[3] for o in derived[base]}
                disps |= offs
                if m.group(0) in first and mn not in NOT_STORES and not mn.startswith(("lea", "cmp", "test")):
                    writes |= offs
    fwd = ["%#x %s (%s): %s" % (a, t, r, forward_use(img, dec, flow, k, t, r, depth)) for k, a, t, r in forwarded]
    derived_fwd = []
    for k, a, t, r, offs in moved:  # an address computed from the argument passed on: it counts if the callee reads it
        use = forward_use(img, dec, flow, k, t, r, depth)
        derived_fwd.append("%#x %s (%s): argument + %s: %s" % (a, t, r, "/".join(
            "?" if o is None else "%#x" % o for o in sorted(offs, key=lambda x: (x is None, x))), use))
        if not use.endswith((" not read", "not an argument")):
            moved_offs |= offs
    if unresolved:
        cls = "unresolved memory form"
    elif not read:
        cls = "pass-through" if forwarded else "not read"
        if forwarded and all(f.endswith((" not read", "not an argument")) for f in fwd):
            cls = "not read"
    elif deref:
        cls = "pointer field"
    elif None in moved_offs:
        cls = "unresolved forward"
    elif (disps | moved_offs) and min(disps | moved_offs) < 0:
        cls = "negative offset"
    elif disps and max(disps) >= C_TAIL:  # a load or store of its own past C's end; a forward alone does not count
        cls = "beyond C"
    elif disps <= {0} and not moved_offs:
        cls = "word only"
        if not all(f.endswith(SAFE_FORWARD) for f in fwd):
            cls = "word only, forwarded to unsafe code"
    else:
        cls = "inside C"
    return {"class": cls, "read": read, "forwarded_to": fwd, "offsets": ["%#x" % d for d in sorted(disps)],
            "writes": ["%#x" % d for d in sorted(writes)], "first_dereference": "%#x" % deref[0] if deref else None,
            **({"forwards_derived": derived_fwd} if derived_fwd else {}),
            **({"unresolved": unresolved[:8]} if unresolved else {})}


def location_files(img, rows):
    files = set()
    for _, _, t, _ in rows:
        for m in re.finditer(r"\[rip->(0x[0-9a-f]+)\]", t):
            try:
                files.add(location(img, int(m.group(1), 16))[0])
            except (AssertionError, UnicodeDecodeError, IndexError, struct.error):
                pass
    return sorted(files)


def constructor_flags(dec, readers):
    """setne destinations in the functions that read the .data flag through slot 0x64e5bf8."""
    out = {}
    for lo in readers:
        out[lo] = sorted({m.group(1) for _, _, t, _ in dec.rows(lo)
                          for m in [re.fullmatch(r"setne byte ptr \[r(?!sp|ip)\w+ \+ (0x[0-9a-f]+)\]", t)] if m})
    return out


def pointer_census(img, dec, ops, flags):
    """Every way the address of a [R + 0x6a8] word leaves its FDE (call arguments, stores, `add reg, 0x6a8`), and
    every write of the word or of [R + 0x6b0, 0x6c9) that is not a lock instruction, in the FDEs that mention it."""
    disp = LOCK_WORD
    excl = {o["fde"] for o in ops if o["kind"] == "exclusive_acquire" and o["target"].startswith("on ")}
    shared = {o["fde"] for o in ops if o["kind"] == "shared_acquire" and o["target"].startswith("on ")}
    kind = lambda lo: ("exclusive writer" if lo in excl else "shared reader" if lo in shared else
                       "constructor (flag %s)" % "/".join(flags[lo]) if lo in flags else "other")
    fdes = fdes_with_disp(img, dec, disp)
    _, addr, off, size = img.sections[".text"]
    body, adds = bytes(img.data[off:off + size]), []
    p = body.find(disp.to_bytes(4, "little"))
    while p >= 0:
        try:
            for a, sz, t, _ in dec.rows(addr + p):
                if a <= addr + p < a + sz:
                    if re.fullmatch(r"add r(?!sp)\w+, %#x" % disp, t):
                        adds.append(a)
                    break
        except AssertionError:
            pass
        p = body.find(disp.to_bytes(4, "little"), p + 1)
    lea = re.compile(r"lea \w+, \[r(?!sp|ip)\w+ \+ %#x\]" % disp)
    is_ptr = lambda d: bool(re.fullmatch(r"lea \[r(?!sp|ip)\w+ \+ %#x\]" % disp, d)) or (
        d.endswith(" + %#x" % disp) and not d.startswith("lea [rsp"))
    passed, spills, elsewhere, n_lea, writes, through = {}, collections.Counter(), [], 0, {}, {}
    through_unresolved = []
    callee_cache = {}
    for lo in sorted(set(fdes) | {img.fde(a)[0] for a in adds}):
        rows = dec.rows(lo)
        hi = rows[-1][0] + rows[-1][1]
        sites = sum(1 for r in rows if lea.fullmatch(r[2]))
        n_lea += sites
        flow = Flow(img, rows)
        for k, (a, _, t, mn) in enumerate(rows):
            m = re.match(r"(\w+) (byte|word|dword|qword|xmmword) ptr \[r(?!sp|ip)\w+ \+ (0x[0-9a-f]+)\]", t)
            if m and m.group(1) not in NOT_STORES + ("lea",) and not m.group(1).startswith(("cmp", "test", "ucom")):
                d, w = int(m.group(3), 16), WIDTH[m.group(2)]
                if d < disp + 0x21 and d + w > disp:
                    writes.setdefault(lo, []).append("%#x %s" % (a, t))
            mw = re.match(r"(?:lock )?(\w+) (byte|word|dword|qword|xmmword) ptr \[([^\]]+)\]", t)
            if mw and mw.group(1) not in NOT_STORES + ("lea",) and not mw.group(1).startswith(("cmp", "test", "ucom")):
                parsed = parse_mem(mw.group(3))
                for r in {SUB[x] for x in re.findall(r"[a-z][a-z0-9]*", mw.group(3)) if SUB.get(x)} - {"rsp"}:
                    offs = derived_offsets(flow, k, r, ("window", disp, disp + 0x20))
                    if not offs:
                        continue
                    if None in offs or parsed is None or parsed[1] is not None or SUB.get(parsed[0]) != r:
                        through_unresolved.append("%#x %s" % (a, t))
                    elif not (t.startswith("lock ") and {o + parsed[3] for o in offs} == {disp}):
                        through.setdefault(lo, set()).update(o + parsed[3] for o in offs)
                    # (a lock instruction on the word itself is the lock protocol, censused by lock_ops)
            if not (sites or lo not in fdes):
                continue
            if leaves(t, mn, lo, hi):
                for reg in ARGS:
                    if not any(is_ptr(d) for d in flow.reaching(k, reg)):
                        continue
                    m2 = re.fullmatch(r"(?:call|jmp) (0x[0-9a-f]+)", t)
                    m3 = re.fullmatch(r"(?:call|jmp) qword ptr \[rip->(0x[0-9a-f]+)\]", t)
                    m4 = re.fullmatch(r"(?:call|jmp) (r\w+)", t)
                    slot = int(m3.group(1), 16) if m3 else None
                    if m4:
                        defs = flow.reaching(k, SUB[m4.group(1)])
                        ss = {int(mm.group(1), 16) for x in defs
                              for mm in [re.fullmatch(r"load \[rip->(0x[0-9a-f]+)\]", x)] if mm}
                        slot = ss.pop() if len(ss) == 1 and len(defs) == 1 else None
                    if slot is not None and slot in img.glob_dat:
                        callee = "import %s (GLOB_DAT %#x)" % (img.glob_dat[slot], slot)
                        size = flow.reaching(k, "rdx")
                        if all(re.fullmatch(r"const 0x[0-9a-f]+", x) and int(x[6:], 16) > C_TAIL for x in size):
                            use = {"class": "beyond C", "size": sorted(size)}
                        elif any(f.endswith("collections/btree/node.rs") for f in location_files(img, rows)):
                            use = {"class": "btree node", "size": sorted(size)}
                        else:
                            use = {"class": "unclassified import", "size": sorted(size)}
                    else:
                        target = int(m2.group(1), 16) if m2 else img.relative.get(slot) if slot else None
                        if target is None:
                            raise AssertionError("unresolved callee of a +%#x pointer at %#x: %s" % (disp, a, t))
                        callee = "%#x" % target + (" (slot %#x)" % slot if slot else "")
                        if (target, reg) not in callee_cache:
                            callee_cache[target, reg] = argument_use(img, dec, target, reg)
                        use = callee_cache[target, reg]
                    rec = passed.setdefault("%s %s" % (callee, reg), {"class": set(), "sites": [], "fdes": set()})
                    rec["class"].add(use["class"])
                    rec["sites"].append("%#x" % a)
                    rec["fdes"].add(kind(lo))
                    rec["use"] = {k2: v2 for k2, v2 in use.items() if k2 not in ("class", "size")}
                    rec.setdefault("sizes", set()).update(use.get("size", []))
            m = re.fullmatch(r"mov qword ptr \[(.+?)\], (r\w+)", t)
            if m and SUB.get(m.group(2)) and any(is_ptr(d) for d in flow.reaching(k, SUB[m.group(2)])):
                if m.group(1).startswith("rsp"):
                    spills[kind(lo)] += 1
                else:
                    elsewhere.append("%#x %s" % (a, t))
    out_passed = {}
    for key, rec in sorted(passed.items()):
        cls = sorted(rec["class"])
        if not set(cls) <= set(SAFE_CALLEE) | {"btree node"}:
            raise AssertionError("a +%#x pointer reaches %s (%s)" % (disp, key, cls))
        out_passed[key] = {"class": "/".join(cls), "sites": len(rec["sites"]), "first_site": rec["sites"][0],
                           "callers": sorted(rec["fdes"]), **rec["use"],
                           **({"sizes": sorted(rec["sizes"])} if rec["sizes"] else {})}
    if elsewhere:
        raise AssertionError("a +%#x pointer is stored outside the stack frame: %r" % (disp, elsewhere))
    if through_unresolved:
        raise AssertionError("writes through a +%#x..%#x pointer in a form not resolved: %r" % (
            disp, disp + 0x20, through_unresolved[:4]))
    out_writes = {}
    for lo, ws in sorted(writes.items()):
        word = [w for w in ws if int(re.search(r"\+ (0x[0-9a-f]+)\]", w).group(1), 16) < disp + 8]
        out_writes["%#x" % lo] = {"kind": kind(lo), "word": word, "after_word": [w for w in ws if w not in word],
                                  "covers_flag_0x6c8": any(int(re.search(r"\+ (0x[0-9a-f]+)\]", w).group(1), 16)
                                                           + WIDTH[re.search(r"(\w+) ptr", w).group(1)] > disp + 0x20
                                                           for w in ws),
                                  "sources": ["/".join(f.split("/")[-2:]) for f in location_files(img, dec.rows(lo))][:4]}
    # A C-like initialiser writes a whole lock word at +0x6a8 and a flag byte at +0x6c8 without a lock instruction.
    c_like = [lo for lo, r in out_writes.items()
              if any(re.search(r"(?:qword|xmmword) ptr \[\w+ \+ %#x\]" % disp, w) for w in r["word"])
              and any(re.search(r"byte ptr \[\w+ \+ %#x\]" % (disp + 0x20), w) for w in r["after_word"])]
    if c_like != ["%#x" % CONSTRUCTOR]:
        raise AssertionError("writers of a +0x6c8-flag lock word without a lock: %r" % c_like)
    return {"fdes": len(fdes), "lea_sites": n_lea, "add_sites": ["%#x" % a for a in adds],
            "passed": out_passed, "stack_spills": dict(spills), "plain_writes": out_writes,
            "residue": residue_stores(img, dec, out_writes, {img.fde(int(s, 16))[0] for r in passed.values()
                                                             for s in r["sites"]}),
            "writes_through_lea": {"%#x" % lo: {"kind": kind(lo), "offsets": ["%#x" % d for d in sorted(ds)]}
                                       for lo, ds in sorted(through.items())}}


def residue_stores(img, dec, plain_writes, passers):
    """The register qword stores at +0x6a8 in FDEs that are neither constructors nor writers or readers of the lock
    and pass no +0x6a8 address on. A C's lock word holds 0 when built and changes only by lock instructions, and C
    ends at +0x6d0. Each such store must write a copy of another field of the same object (the load's base
    definitions as below) or a constant other than 0,
    and the FDE must reach that object past +0x6d0: a load or store (not a lea) whose base definitions are a subset
    of those at the store and include the same argument at entry."""
    disp, out = LOCK_WORD, {}
    for lo, r in plain_writes.items():
        if r["kind"] != "other" or int(lo, 16) in passers:
            continue
        rows = dec.rows(int(lo, 16))
        flow, at = Flow(img, rows), {x[0]: i for i, x in enumerate(rows)}
        for w in r["word"]:
            m = re.fullmatch(r"(0x[0-9a-f]+) mov qword ptr \[(\w+) \+ %#x\], (\w+)" % disp, w)
            if not (m and SUB.get(m.group(3))):
                continue
            k, name = at[int(m.group(1), 16)], m.group(2)
            bdefs, values = flow.reaching(k, SUB[name]), flow.reaching(k, SUB[m.group(3)])
            entry = {d for d in bdefs if d.startswith("argument ")}  # the object the FDE received
            reach, nearby = 0, []
            for k2, (a2, _, t2, mn2) in enumerate(rows):
                ops = [p for mm in MEM_OPERAND.finditer(t2) if mn2 not in ("lea", "nop")
                       for p in [parse_mem(mm.group(1))] if p and p[0] == name and p[1] is None]
                defs2 = flow.reaching(k2, SUB[name])
                if not ops or not (defs2 <= bdefs and defs2 & entry):
                    continue
                reach = max([reach] + [p[3] for p in ops])
                ms = re.fullmatch(r"mov (\w+) ptr \[%s \+ (0x[0-9a-f]+)\], (\w+)" % name, t2)
                if ms and disp + 8 <= int(ms.group(2), 16) < disp + 0x28:
                    src = sorted(flow.reaching(k2, SUB[ms.group(3)])) if SUB.get(ms.group(3)) else [ms.group(3)]
                    nearby.append("%#x %s <- %s" % (a2, t2, " / ".join(src)))
            same = lambda p: set() < flow.reaching(p, SUB[name]) <= bdefs and bool(flow.reaching(p, SUB[name]) & entry)
            bad = [v for v, p in flow.reaching_sites(k, SUB[m.group(3)]) if not (
                v.startswith("const ") and v != "const 0" or p is not None and v != "load [%s + %#x]" % (name, disp)
                and re.fullmatch(r"load \[%s \+ 0x[0-9a-f]+\]" % name, v) and same(p))]
            if bad or reach < disp + 0x28:
                raise AssertionError("residue +%#x store %s at %s: value %s, object reached to %#x" % (
                    disp, m.group(1), lo, sorted(values), reach))
            out.setdefault(lo, []).append({"store": w, "value": sorted(values), "base": sorted(bdefs),
                                           "reach": "%#x" % reach, "stores_0x6b0_0x6d0": nearby})
    return out


# ---------------------------------------------------------------------------------------------------------------
# Derivation
# ---------------------------------------------------------------------------------------------------------------
WIDTH = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16}
NOT_STORES = ("cmp", "test", "bt", "ucomisd", "comisd", "push", "call", "jmp")


def stack_stores(rows, lo, hi):
    """Instructions whose memory destination [rsp + d] (width w) overlaps [rsp + lo, rsp + hi)."""
    for a, _, t, mn in rows:
        m = re.match(r"(?:lock )?(\w+) (byte|word|dword|qword|xmmword) ptr \[rsp(?: \+ (0x[0-9a-f]+|\d+))?\](,|$)", t)
        if m and m.group(1) not in NOT_STORES:
            d = int(m.group(3) or "0", 0)
            if d < hi and lo < d + WIDTH[m.group(2)]:
                yield a, t


def no_writes(dec, start, stop, reg):
    for a, _, t, _ in dec.window(start, stop):
        if writes(t, reg):
            raise AssertionError("%s is written at %#x (%s) inside %#x..%#x" % (reg, a, t, start, stop))


def self_pointer_defs(flow, rows, fut):
    """An init future keeps its self pointer (rdi at entry) in rbx and in the spill [rsp + 0x10]. The spill must be
    stored exactly once, from the entry rdi; then a register defined by either is the self pointer."""
    at = {r[0]: i for i, r in enumerate(rows)}
    spill = list(stack_stores(rows, SELF_SPILL, SELF_SPILL + 8))
    if len(spill) != 1 or spill[0][1] != "mov qword ptr [rsp + %#x], rdi" % SELF_SPILL or flow.reaching(
            at[spill[0][0]], "rdi") != {"argument rdi at entry"}:
        raise AssertionError("self-pointer spill of %#x: %r" % (fut, spill))
    return {"argument rdi at entry", "load [rsp + %#x]" % SELF_SPILL}


def frame_operand(flow, k, reg, self_defs):
    """`reg` before row k as ("self", d) for lea [self + d], ("rsp", d), ("const", n) or ("other", description)."""
    out = set()
    for d, p in flow.reaching_sites(k, reg):
        m = re.fullmatch(r"lea \[(r\w+) \+ (0x[0-9a-f]+)\]", d)
        c = re.fullmatch(r"const (0x[0-9a-f]+)", d)
        if m and m.group(1) == "rsp":
            out.add(("rsp", int(m.group(2), 16)))
        elif m and p is not None and flow.reaching(p, SUB[m.group(1)]) and flow.reaching(
                p, SUB[m.group(1)]) <= self_defs:
            out.add(("self", int(m.group(2), 16)))
        elif c:
            out.add(("const", int(c.group(1), 16)))
        else:
            out.add(("other", d))
    return out


def one(values, what):
    if len(values) != 1:
        raise AssertionError("%s is not unique: %r" % (what, sorted(values)))
    return next(iter(values))


def arc_inner_chain(img, flow, rows, k_from, k_to, self_defs):
    """Moves between the X constructor call (row k_from) and the strong-count increment (row k_to): field copies
    into a staging area, two header words, the bulk copy behind them, the allocation and the copy into it."""
    if img.glob_dat.get(MEMCPY_SLOT) != "memcpy":
        raise AssertionError("slot %#x is not memcpy" % MEMCPY_SLOT)
    copies, allocs = [], []
    for k in range(k_from + 1, k_to):
        a, _, t, mn = rows[k]
        if mn != "call":
            continue
        m = re.fullmatch(r"call qword ptr \[rip->(0x[0-9a-f]+)\]", t)
        mr = re.fullmatch(r"call (r\w+)", t)
        slot = int(m.group(1), 16) if m else None
        if mr:
            via = one(flow.reaching(k, SUB[mr.group(1)]), "callee register at %#x" % a)
            slot = int(re.fullmatch(r"load \[rip->(0x[0-9a-f]+)\]", via).group(1), 16)
        if slot == MEMCPY_SLOT:
            copies.append({"va": a, **{n: one(frame_operand(flow, k, r, self_defs), "%s at %#x" % (n, a))
                                       for n, r in (("dst", "rdi"), ("src", "rsi"), ("size", "rdx"))}})
        elif slot == ALLOC_SLOT:
            allocs.append({"va": a, "size": one(frame_operand(flow, k, "rdi", self_defs), "size at %#x" % a)})
        else:
            raise AssertionError("unexpected call at %#x in the ArcInner move chain: %s" % (a, t))
    if len(copies) != 5 or len(allocs) != 1:
        raise AssertionError("ArcInner move chain: %d copies, %d allocations" % (len(copies), len(allocs)))
    fields, bulk, final, alloc = copies[:3], copies[3], copies[4], allocs[0]
    staging = fields[0]["dst"]
    offset = 0
    for f in fields:
        if f["dst"] != ("rsp", staging[1] + offset) or f["size"][0] != "const":
            raise AssertionError("ArcInner move chain: staging copies are not contiguous: %r" % fields)
        offset += f["size"][1]
    image = bulk["dst"][1] - ARC_HEADER
    window = rows[k_from + 1:k_to]
    header = {(a, t) for a, t in stack_stores(window, image, image + ARC_HEADER)}
    want_header = {"mov qword ptr [rsp + %#x], 1" % (image + 8 * i) for i in range(2)}
    others = [(a, t) for a, t in list(stack_stores(window, image, image + ARC_HEADER + offset))
              + list(stack_stores(window, staging[1], staging[1] + offset)) if t not in want_header]
    clobbered = ("other", "clobbered by call at %#x" % alloc["va"])
    if (bulk["src"] != staging or bulk["size"] != ("const", offset) or bulk["dst"][0] != "rsp"
            or {t for _, t in header} != want_header or others
            or alloc["size"] != ("const", ARC_HEADER + offset) or final["dst"] != clobbered
            or final["src"] != ("rsp", image) or final["size"] != alloc["size"]
            or one(flow.reaching(k_to, "r14"), "r14 at the increment") != clobbered[1]):
        raise AssertionError("ArcInner move chain: bulk %r, header %r, other stores %r, allocation %r, final %r" % (
            bulk, sorted(header), others, alloc, final))
    return {"image": image, "staging": staging[1], "allocation": alloc, "final_copy": final["va"],
            "fields": [{"src": f["src"], "size": f["size"][1], "arc_offset": ARC_HEADER + f["dst"][1] - staging[1],
                        "copy": f["va"]} for f in fields]}


def drop_fields(img, dec, drop):
    """(offset from the argument, callee) of every call or tail jump of drop glue whose rdi is the entry rdi plus a
    constant; calls reached only from landing pads (no predecessor) are skipped."""
    rows = dec.rows(drop)
    lo, hi = rows[0][0], rows[-1][0] + rows[-1][1]
    flow, out = Flow(img, rows), set()
    for k, (a, _, t, mn) in enumerate(rows):
        m = re.fullmatch(r"(?:call|jmp) (0x[0-9a-f]+)", t)
        if not m or not leaves(t, mn, lo, hi):
            continue
        offs = set()
        for d, p in flow.reaching_sites(k, "rdi"):
            me = re.fullmatch(r"argument rdi at entry(?: \+ (0x[0-9a-f]+))?", d)
            ml = re.fullmatch(r"lea \[(r\w+) \+ (0x[0-9a-f]+)\]", d)
            if me:
                offs.add(int(me.group(1) or "0", 16))
            elif ml and p is not None and flow.reaching(p, SUB[ml.group(1)]) == {"argument rdi at entry"}:
                offs.add(int(ml.group(2), 16))
            else:
                offs.add(None)
        if offs == {None}:
            continue
        out.add((one(offs, "drop argument at %#x" % a), int(m.group(1), 16)))
    return sorted(out)


def derive(img, census=True, emulation=True):
    dec = Decoder(img)
    for start, (end, claims) in CLAIMS.items():
        lo, hi = img.fde(start)
        if (lo, hi) != (start, end):
            raise AssertionError("FDE %#x..%#x, expected %#x..%#x" % (lo, hi, start, end))
        for va, want in claims:
            got = dec.text_at(va)
            if got != want:
                raise AssertionError("%#x: decoded %r, expected %r" % (va, got, want))
    for va, want in STRINGS.items():
        if img.read(va, len(want)) != want:
            raise AssertionError("string at %#x" % va)
    for slot, target in SLOTS.items():
        if img.relative.get(slot) != target:
            raise AssertionError("RELATIVE slot %#x -> %r, expected %#x" % (slot, img.relative.get(slot), target))
    rec = {"target": {"sha256": SHA256, "bytes": SIZE}}

    # 1. Constructor: stores the 24-byte vector argument and a zero lock word into the object it builds.
    for a, t in stack_stores(dec.window(0x2504B3A, 0x2504E7B), 0xB8, 0xD8):
        raise AssertionError("constructor overwrites its lock and vector copy at %#x: %s" % (a, t))
    no_writes(dec, 0x2504B59, 0x2504F4E, "r15")
    rec["constructor"] = {
        "fde": "%#x" % CONSTRUCTOR, "object_register": "r15 = rdi (0x2504b56), returned in rax (0x2504f4e)",
        "lock_word": "[obj + 0x6a8] = 0 (from [rsp+0xb8], 0x2504e93)",
        "vector": "[obj + 0x6b0..0x6c8] = the 24 bytes at the rsi argument (copied at 0x2504b27..0x2504b36)",
        "flag": "[obj + 0x6c8] = setne (0x2504f46)", "no_instant": "[obj + 0x128] = 1_000_000_000 (0x2504f14)",
    }

    # 2. Startup construction in the two info-handler state futures. Reaching definitions follow every path into the
    #    call, including the resume dispatch (jump tables) that re-enters before the poll.
    starts, c_in_arc = [], set()
    arc_drop_refs = references(img, dec, ARC_DROPS)
    obj_flags = constructor_flags(dec, [USER_ROLE_CONSTRUCTOR, CONSTRUCTOR, X_CONSTRUCTOR])
    for n, (fut, (ctor_u, poll, out_off, copy_va, call, ctor_x, inc_va)) in enumerate(zip(INIT_FUTURES, [
            (0x2AED84B, 0x2AED8CC, 0x3E0, 0x2AED958, 0x2AED998, 0x2AEDBF1, 0x2AEDCA6),
            (0x2CB8E6B, 0x2CB8EEC, 0x730, 0x2CB8F78, 0x2CB8FB8, 0x2CB91DB, 0x2CB9290)])):
        rows = dec.rows(fut)
        flow = Flow(img, rows)
        idx = {r[0]: i for i, r in enumerate(rows)}
        self_defs = self_pointer_defs(flow, rows, fut)
        args = {r: sorted(flow.reaching(idx[call], r)) for r in ("rdi", "rsi", "rdx", "rcx", "r8")}
        poll_args = {r: sorted(flow.reaching(idx[poll], r)) for r in ("rdi", "rax")}
        # The three objects the future builds, as offsets from its self pointer or its stack frame.
        built = {"user-role cache": one(frame_operand(flow, idx[ctor_u], "rdi", self_defs), "user-role cache"),
                 "C": one(frame_operand(flow, idx[call], "rdi", self_defs), "C"),
                 "X": one(frame_operand(flow, idx[ctor_x], "rdi", self_defs), "X")}
        if built["C"][0] != "self" or built["user-role cache"][0] != "self":
            raise AssertionError("C or the user-role cache is not inside the future in %#x: %r" % (fut, built))
        # They move into one ArcInner image {strong = 1, weak = 1, data}, which is copied into an allocation.
        chain = arc_inner_chain(img, flow, rows, idx[ctor_x], idx[inc_va], self_defs)
        by_src = {f["src"]: f for f in chain["fields"]}
        if set(by_src) != set(built.values()):
            raise AssertionError("ArcInner fields of %#x come from %r, the objects are built at %r" % (
                fut, sorted(by_src), built))
        layout = {name: by_src[src]["arc_offset"] for name, src in built.items()}
        sizes = {name: by_src[src]["size"] for name, src in built.items()}
        # The same image is what the ArcInner drop receives (landing pad), and its field drops sit at those offsets.
        site = [s for s in arc_drop_refs["%#x" % ARC_DROPS[n]] if img.fde(int(s.split()[0], 16))[0] == fut]
        if len(site) != 1 or len(arc_drop_refs["%#x" % ARC_DROPS[n]]) != 1:
            raise AssertionError("callers of the ArcInner drop %#x: %r" % (ARC_DROPS[n], arc_drop_refs))
        drop_arg = one(frame_operand(flow, idx[int(site[0].split()[0], 16)], "rdi", self_defs), "drop argument")
        fields_dropped = drop_fields(img, dec, ARC_DROPS[n])
        if drop_arg != ("rsp", chain["image"]) or [o for o, _ in fields_dropped] != sorted(layout.values()) or dict(
                (o, c) for o, c in fields_dropped)[layout["C"]] != DROPS[n]:
            raise AssertionError("ArcInner drop %#x of %r: %r, layout %r" % (ARC_DROPS[n], drop_arg, fields_dropped,
                                                                            layout))
        # Each object's flag byte is its last field: flag offset + 8 is the copied size.
        ctor_of = {"user-role cache": USER_ROLE_CONSTRUCTOR, "C": CONSTRUCTOR, "X": X_CONSTRUCTOR}
        if any(len(obj_flags[ctor_of[k]]) != 1 or int(obj_flags[ctor_of[k]][0], 16) + 8 != sizes[k] for k in sizes):
            raise AssertionError("constructor flags %r against copied sizes %r" % (obj_flags, sizes))
        c_in_arc.add(layout["C"])
        if poll_args["rdi"] != ["lea [rsp + %#x]" % out_off]:
            raise AssertionError("poll output in %#x: %r" % (fut, poll_args))
        stored = [j for j, r in enumerate(rows) if r[2] == "mov qword ptr [rbx + 0x13f0], rax"]
        vt = {d for j in stored for d in flow.reaching(j, "rax")}
        if not stored or vt != {"lea [rip->0x6442ac0]"} or set(poll_args["rax"]) != {
                "lea [rip->0x6442ac0]", "load [rbx + 0x13f0]"}:
            raise AssertionError("polled vtable in %#x: %r %r" % (fut, vt, poll_args["rax"]))
        stores = list(stack_stores(dec.window(poll + 1, copy_va), out_off, out_off + 0x18))
        if stores:
            raise AssertionError("Ready output overwritten before the copy in %#x: %r" % (fut, stores))
        copy = [r[2] for r in dec.window(copy_va, copy_va + 0x22)]
        offs = [int(x, 16) for x in re.findall(r"\[rsp \+ (0x[0-9a-f]+)\]", " | ".join(copy))]
        if [c.split(" ")[0] for c in copy] != ["mov", "mov", "movdqu", "movdqa"] or (
                offs[0], offs[2], offs[1]) != (out_off + 0x10, out_off, offs[3] + 0x10):
            raise AssertionError("Ready output copy in %#x: %r" % (fut, copy))
        if args["rsi"] != ["lea [rsp + %#x]" % offs[3]]:
            raise AssertionError("constructor argument in %#x: %r" % (fut, args["rsi"]))
        where = lambda o: "%s + %#x" % o
        starts.append({"future": "%#x" % fut, "constructor_call": "%#x" % call,
                       "constructor_args": args, "poll_call": "%#x" % poll, "poll_rdi": poll_args["rdi"],
                       "poll_rax": poll_args["rax"],
                       "vtable_stores_at_rbx_0x13f0": ["%#x" % rows[j][0] for j in stored],
                       "vtable_stored": sorted(vt), "inner_poll": "%#x" % img.relative[0x6442AC0 + 0x18],
                       "ready_output": "rsp + %#x (i64::MIN = Pending), copied at %#x" % (out_off, copy_va),
                       "built_in_future": {k: where(v) for k, v in sorted(built.items())},
                       "arc_inner": {
                           "image": "rsp + %#x: strong = 1, weak = 1, data from rsp + %#x" % (
                               chain["image"], chain["image"] + ARC_HEADER),
                           "staging": "rsp + %#x" % chain["staging"],
                           "fields": [{"object": next(k for k, v in built.items() if v == f["src"]),
                                       "from": where(f["src"]), "size": "%#x" % f["size"],
                                       "arc_offset": "%#x" % f["arc_offset"], "copy": "%#x" % f["copy"]}
                                      for f in chain["fields"]],
                           "allocation": "%#x bytes at %#x (slot %#x -> %#x)" % (
                               chain["allocation"]["size"][1], chain["allocation"]["va"], ALLOC_SLOT,
                               img.relative[ALLOC_SLOT]),
                           "copy_into_allocation": "%#x" % chain["final_copy"], "strong_increment": "%#x" % inc_va},
                       "arc_drop": {"fde": "%#x" % ARC_DROPS[n], "call": site[0], "argument": where(drop_arg),
                                    "fields": ["+%#x -> %#x" % fd for fd in fields_dropped]},
                       "constructor_flags": {k: obj_flags[ctor_of[k]][0] for k in sorted(ctor_of)}})
    # The handler stage reaches C at O + 0x708 with O = [[future + 8] + 8]; the ArcInner holds C at that offset.
    handler_c = int(re.fullmatch(r"lea rax, \[rdi \+ (0x[0-9a-f]+)\]", dec.text_at(0x29695CE)).group(1), 16)
    if c_in_arc != {handler_c}:
        raise AssertionError("C at %r in the ArcInner, handler adds %#x" % (sorted(c_in_arc), handler_c))
    rec["startup_construction"] = starts
    rec["handler_C"] = {"load": "O = [[future + 8] + 8] (0x29695c6, 0x29695ca)",
                        "C": "O + %#x (0x29695ce)" % handler_c, "C_in_arc_inner": "%#x" % handler_c}

    # 2b. The .data byte copied into C + 0x6c8 by setne: its value and every reference through its RELATIVE slot.
    refs_flag = references(img, dec, [FLAG_STATIC, SLOT_FLAG_PTR])
    readers = []
    for site in refs_flag["%#x" % SLOT_FLAG_PTR]:
        va = int(site.split()[0], 16)
        rows = dec.rows(va)
        k = next(i for i, r in enumerate(rows) if r[0] == va)
        if not re.fullmatch(r"movzx \w+, byte ptr \[rax\]", rows[k + 1][2]):
            raise AssertionError("flag pointer at %#x is not followed by a byte read" % va)
        readers.append("%#x" % img.fde(va)[0])
    if refs_flag["%#x" % FLAG_STATIC] != ["RELATIVE slot %#x" % SLOT_FLAG_PTR]:
        raise AssertionError("other references to the flag byte: %r" % refs_flag["%#x" % FLAG_STATIC])
    rec["flag_static"] = {"va": "%#x" % FLAG_STATIC, "section": ".data", "initial_byte": img.read(FLAG_STATIC, 1)[0],
                          "references": refs_flag["%#x" % FLAG_STATIC],
                          "slot_load_sites": len(readers), "reader_fdes": sorted(set(readers), key=lambda x: int(x, 16))}

    # 3. Clearinghouses::get inlined as the builder-context guard.
    get_loc, get_mut_loc = location(img, LOC_GET), location(img, LOC_GET_MUT)
    if get_loc != ("l1/src/dex_registry/clearinghouses.rs", 11, 29) or get_mut_loc[:2] != (get_loc[0], 17):
        raise AssertionError("Clearinghouses::get/get_mut Locations %r %r" % (get_loc, get_mut_loc))
    guard_err = {dec.text_at(v).split(", ")[1] for v in (0x238303B, 0x23833B9, 0x23834E8, 0x446B306, 0x446B31D)}
    if guard_err != {"0x156"}:
        raise AssertionError("guard and get error words differ: %r" % guard_err)
    stride = int(dec.text_at(0x446B2FB).split(", ")[2], 16)
    rec["context_guard"] = {
        "get": "0x446b2f0: idx < [list + 0x10] ? [list + 8] + idx * %#x : Err(0x156).unwrap()" % stride,
        "location": "%s:%d:%d" % get_loc, "get_mut_location": "%s:%d:%d" % get_mut_loc,
        "inlined_in": "0x2382fa0 at 0x2383024 and 0x23833a4: [Q + 0x1340] != 0, then [Q + 0x1338] (index 0)",
        "list": "Q + 0x1330 (len Q + 0x1340, ptr Q + 0x1338)",
    }

    # 4. Context words and their uses inside the vault amount.
    no_writes(dec, 0x44A9444, 0x44A95BF, "r14")
    rows_amount = dec.rows(0x44A9430)
    k_add = next(i for i, r in enumerate(rows_amount) if r[0] == 0x44A9671)
    if Flow(img, rows_amount).reaching(k_add, "r14") != {"load [r14 + 0x10]"}:
        raise AssertionError("r14 at 0x44a9671 is not ctx[2] on every path")
    no_writes(dec, 0x44A9447, 0x44A9480, "r15")
    for x in [0, 1, 99, 100, 101, 12345, (1 << 63) + 7, MASK64]:
        if ((((x >> 2) * 0x28F5C28F5C28F5C3) >> 64) >> 2) != x // 100:
            raise AssertionError("magic division is not / 100 at %d" % x)
    ctx_off = [int(re.search(r"\+ (0x[0-9a-f]+)\]", dec.text_at(0x2383033)).group(1), 16),
               int(re.search(r"\+ (0x[0-9a-f]+)\]", dec.text_at(0x2383052)).group(1), 16),
               int(dec.text_at(0x238305A).split(", ")[1], 16)]
    names = {}
    for key_va, src_va in [(0x5481A90, 0x5481AAE), (0x5481AE0, 0x5481AFE), (0x56747AD, 0x5481BEB),
                           (0x5673E1E, 0x5481C73)]:
        kva = int(re.search(r"\[rip->(0x[0-9a-f]+)\]", dec.text_at(key_va)).group(1), 16)
        names[img.read(kva, 3).decode()] = int(re.search(r"\+ (0x[0-9a-f]+)\]", dec.text_at(src_va)).group(1), 16)
    no_writes(dec, 0x5481AAF, 0x5481C73, "r15")
    if (names["cls"] + 8, names["cls"] + 0x10, names["scl"], names["blp"]) != (
            ctx_off[0], ctx_off[0] + 8, ctx_off[1], ctx_off[2]):
        raise AssertionError("expanded writer offsets %r do not match the builder context %r" % (names, ctx_off))
    if names["vlt"] != 0x1588 or names["vlt"] + 0x18 != 0x15A0:
        raise AssertionError("vault table is not the vlt field")
    cls_writers = {}
    for site in references(img, dec, [0x92936D])["0x92936d"]:
        va = int(site.split()[0], 16)
        rows = dec.rows(va)
        k = next(i for i, r in enumerate(rows) if r[0] == va)
        field = next(m.group(1) for _, _, t, _ in rows[k + 1:k + 12]
                     for m in [re.fullmatch(r"lea \w+, \[r(?!ip|sp)\w+ \+ (0x[0-9a-f]+)\]", t)] if m)
        cls_writers["%#x" % img.fde(va)[0]] = field
    if sorted(cls_writers.values()) != ["0x1330", "0x1330", "0x7c0", "0x7c0"]:
        raise AssertionError("cls key writers: %r" % cls_writers)
    rec["context"] = {
        "words": ["[Q + %#x] = &cls[0]" % ctx_off[0], "Q + %#x = &scl" % ctx_off[1], "Q + %#x = &blp" % ctx_off[2]],
        "writer_0x5481900_fields": {k: "%#x" % v for k, v in sorted(names.items())},
        "cls_key_writers": cls_writers,
        "flow": "0x2383081 rdx -> builder r13 (0x2ed78ce) -> vault_equity rsi (0x2ed791f) -> rbx (0x44aad4e) -> "
                "vault amount rdi (0x44aad5b), with rsi = vault + 0x8c",
        "uses_in_0x44a9430": [
            "ctx = rdi, kept in r14 (0x44a9441); ctx[0] = [ctx] (0x44a9444); ctx[0] + 0x60 -> rdi of 0x4716be0 (0x44a9456, 0x44a945f)",
            "ctx[0] -> [rsp] and ctx[0] + 0x148 -> r9 of GOT 0x64e6d20 -> 0x3beb980 (0x44a9480..0x44a949d)",
            "ctx[1] = [ctx + 8]; ctx[1] + 0x370 -> rdi of 0x4716cc0 (0x44a94ad..0x44a94ca)",
            "ctx[2] = [ctx + 0x10] (0x44a95bf) -> rdi of GOT 0x64e6498 -> 0x369a210 (0x44a95d7, 0x44a95da); "
            "ctx[2] + 0x58 -> r8 of 0x3694920 (0x44a9671..0x44a9687)",
            "an unsigned division by 100 (shr 2, mul 0x28f5c28f5c28f5c3, shr 2) gives rdx; rax = r14 + rdx (0x44a96a9..0x44a96c1)",
        ],
        "vault_table": "Q + 0x1588 (vlt), count Q + 0x15a0 (0x2a5813d, 0x2a58165, 0x2a3677d)",
    }

    if census:
        refs = references(img, dec, [UPDATE, UPDATE_WRAPPER, CONSTRUCTOR, *INIT_FUTURES, *DROPS, 0x64E0FF0,
                                     SLOTS[0x64E0FF0]])
        rec["references"] = {k: v for k, v in refs.items() if k not in ("0x64e0ff0", "0x5bb2440")}
        c_arc = one(c_in_arc, "C offset in the ArcInner")
        containers = (c_arc - ARC_HEADER + LOCK_WORD, c_arc + LOCK_WORD)  # from &data and from the ArcInner pointer
        ops = {d: lock_ops(img, dec, d) for d in (LOCK_WORD,) + containers}
        summary = {}
        for d, rows_ in ops.items():
            groups = {}
            for o in rows_:
                groups.setdefault("%s / %s" % (o["target"], o["kind"]), set()).add("%#x" % o["fde"])
            summary["%#x" % d] = {k: sorted(v, key=lambda x: int(x, 16)) for k, v in sorted(groups.items())}
        rec["lock_census"] = summary
        on = [o for o in ops[LOCK_WORD] if o["target"] == "on +0x6a8"]
        odd = [o for o in on if not o["kind"].startswith(("exclusive_", "shared_acquire"))]
        held = [o for d in containers for o in ops[d] if o["target"].startswith("on ")]
        if odd or held:
            raise AssertionError("unclassified lock operations on the lock word: %r" % (odd + held)[:4])
        acquires = {}
        for o in on:
            if o["kind"] == "exclusive_acquire":
                acquires.setdefault(o["fde"], o["va"])
        writers = ["%#x" % f for f in sorted(acquires)]
        rec["unresolved_lock_ops"] = [
            {"fde": "%#x" % o["fde"], "va": "%#x" % o["va"], "kind": o["kind"], "where": o["where"]}
            for o in ops[LOCK_WORD] if o["target"] in ("unresolved", "loaded pointer")]
        for o in rec["unresolved_lock_ops"]:
            if o["kind"] == "exclusive_acquire" and o["fde"] not in writers:
                raise AssertionError("exclusive acquire on an unresolved lock outside the writers: %r" % o)
        feats = [writer_features(dec, img, f, acquires[f]) for f in sorted(acquires)]
        rec["exclusive_writers"] = feats
        match = [f["fde"] for f in feats if f["entry_flag_offset"] == "%#x" % WRITER_FLAG_OF_C
                 and f["calls_summary_element_drop"]]
        same_flag = [f["fde"] for f in feats if f["entry_flag_offset"] == "%#x" % WRITER_FLAG_OF_C]
        drops = [f["fde"] for f in feats if f["calls_summary_element_drop"]]
        if match != ["%#x" % UPDATE] or same_flag != match or drops != match or any(
                f["entry_flag_offset"] is None for f in feats):
            raise AssertionError("writers consistent with C: %r / %r / %r" % (match, same_flag, feats))
        rec["slow_path_census"] = slow_path_census(img, dec, refs, writers, containers)
        flags = constructor_flags(dec, [int(x, 16) for x in rec["flag_static"]["reader_fdes"]])
        rec["constructor_flags"] = {"%#x" % k: f for k, f in sorted(flags.items())}
        sixc8 = [k for k, f in sorted(flags.items()) if "%#x" % WRITER_FLAG_OF_C in f]
        if sixc8 != [CONSTRUCTOR]:
            raise AssertionError("constructors that initialise a +0x6c8 flag: %r" % sixc8)
        rec["pointer_census"] = pointer_census(img, dec, ops[LOCK_WORD], flags)
        want = {"0x2a5c2e0": ["0x29d5b6c jmp 0x2a5c2e0", "0x29d62d3 call 0x2a5c2e0"],
                "0x29d5ae0": ["0x2969610 call 0x29d5ae0"],
                "0x2504af0": ["0x2aed998 call 0x2504af0", "0x2cb8fb8 call 0x2504af0"]}
        for k, v in want.items():
            if refs[k] != v:
                raise AssertionError("references to %s: %r" % (k, refs[k]))
        if any(r.startswith("RELATIVE") for k in ("0x2aeaef0", "0x2cb6500") for r in refs[k]):
            raise AssertionError("init future is address-taken")
        if img.fde(0x2969610)[0] != HANDLER or {img.fde(int(r.split()[0], 16))[0] for r in refs["0x2a5c2e0"]} != {
                UPDATE_WRAPPER}:
            raise AssertionError("update chain owners")
        callers = sorted({dec.img.fde(int(r.split()[0], 16))[0] for k in ("0x2aeaef0", "0x2cb6500")
                          for r in refs[k]})
        locs = {}
        for c in callers:
            for a, _, t, _ in dec.rows(c):
                m = re.match(r"lea \w+, \[rip->(0x[0-9a-f]+)\]$", t)
                if m:
                    try:
                        f, line, col = location(img, int(m.group(1), 16))
                    except AssertionError:
                        continue
                    if f == "node/src/hl_node.rs":
                        locs.setdefault("%#x" % c, set()).add("%d:%d" % (line, col))
        rec["startup_callers"] = {k: sorted(v, key=lambda s: tuple(map(int, s.split(":")))) for k, v in
                                  sorted(locs.items())}
    if emulation:
        vectors = E.vectors(E.X.Image(bytes(img.data)))
        check_emulation(vectors, img.read(FLAG_STATIC, 1)[0])
        rec["emulation"] = vectors
    return rec


def check_emulation(v, flag_byte):
    """Assert the vector-level claims on the emulated constructor and update payload; a failure names every claim the
    vector breaks. `flag_byte` is the authentic .data byte 0x64fdc1c of #115."""
    want_ctor = ["0x0..0x8", "0x10..0x28", "0x128..0x6c9"]
    for (name, vec, nm, flag), (got_name, got) in zip(E.CONSTRUCT_CASES, v["constructor"]):
        expect_flag = int((flag_byte if flag is None else flag) != 0)
        bad = [claim for claim, ok in [
            ("case", got_name == name), ("returns C", got["returns_C"]), ("written ranges", got["written"] == want_ctor),
            ("lock word", got["lock_word"] == "0x0"), ("vector", got["vector"] == ["%#x" % w for w in vec]),
            ("flag", got["flag"] == expect_flag), ("no-instant nanos", got["no_instant_nanos"] == E.NANOS_NONE),
            ("head word", got["head_word"] == 0), ("metrics kinds", got["metrics_kinds"] == [1, 0]),
            ("lock id", got["lock_id_from_stub"]), ("metrics", got["metrics_from_stub"] == [True] * 2),
            ("name", got["name_string"][:2] == [len(nm), len(nm)])] if not ok]
        if bad:
            raise AssertionError("constructor vector %s: %s: %r" % (name, ", ".join(bad), got))
    if not v["constructor_negative_length"].startswith("panics: capacity overflow"):
        raise AssertionError("negative name length: %r" % v["constructor_negative_length"])
    for (name, old, new, flag, gate, word, slow), (got_name, got) in zip(E.UPDATE_CASES, v["update"]):
        kinds = [e[0] for e in got["events"]]
        expect = (["lock_exclusive_slow"] if word else []) + ["element_drop"] + (["dealloc"] if old[0] else []) + (
            ["unlock_exclusive_slow"] if slow != 8 else []) + (["sample"] if flag and gate == 1 else [])
        drop = got["events"][kinds.index("element_drop")] if "element_drop" in kinds else None
        bad = [claim for claim, ok in [
            ("case", got_name == name), ("external calls", kinds == expect),
            ("written ranges", got["written"] == ["0x6a8..0x6c8"]), ("lock word", got["lock_word"] == "0x0"),
            ("vector", got["vector"] == ["%#x" % w for w in new]),
            ("bytes outside lock and vector", got["unchanged_outside_lock_and_vector"]),
            ("element drop argument", drop is not None and drop[1:3] == ["C+0x6b0", ["%#x" % w for w in old]]),
            ("element drop under the write lock", drop is not None and drop[3] in ("lock word 0x8", "lock word 0x9"))]
            if not ok]
        if bad:
            raise AssertionError("update vector %s: %s: %r" % (name, ", ".join(bad), got))
        if old[0] and got["events"][kinds.index("dealloc")][1:3] != ["%#x" % old[1], "%#x" % (old[0] * E.RECORD)]:
            raise AssertionError("update dealloc %s: %r" % (name, got))
        if "sample" in kinds and got["events"][kinds.index("sample")] != ["sample", "0x32"]:
            raise AssertionError("update sample argument %s: %r" % (name, got))


# ---------------------------------------------------------------------------------------------------------------
# Negative controls: (name, census needed, mutation). Mutations: [(VA, old hex, new hex)], ("reloc", slot, addend)
# or ("data", VA, bytes).
# ---------------------------------------------------------------------------------------------------------------
CONTROLS = [
    ("update payload flag +0x6c8 -> +0x6d0", True, [(0x2A5C2F5, "0fb683c8060000", "0fb683d0060000")]),
    ("update payload write lock value 8 -> 0x10", True, [(0x2A5C327, "b908000000", "b910000000")]),
    ("vtable slot 0x6442ac0 -> update payload", True, ("reloc", 0x6442AC0, UPDATE)),
    ("constructor flag store +0x6c8 -> +0x6d0", False, [(0x2504F46, "410f9587c8060000", "410f9587d0060000")]),
    ("inner compute poll slot -> outer compute poll", False, ("reloc", 0x6442AD8, 0x297F560)),
    ("init copy 1 cache object +0x13e0 -> +0x13e8", False, [(0x2AED850, "4c8da3e0130000", "4c8da3e8130000")]),
    # These two sites carry no instruction obligation: the all-paths and census logic must catch them.
    ("init copy 1 resume-path cache object +0x13e0 -> +0x13e8", False,
     [(0x2AEE48F, "488d93e0130000", "488d93e8130000")]),
    ("init copy 2 resume-path cache object +0x13e0 -> +0x13e8", False,
     [(0x2CB99BF, "4c8db3e0130000", "4c8db3e8130000")]),
    ("writer 0x2a5d6a0 entry flag +0x718 -> +0x6c8", True, [(0x2A5D707, "0fb68318070000", "0fb683c8060000")]),
    # Pointer census: a second +0x6c8 constructor, a copy that fits inside C, and an Arc field read as a lock word.
    ("constructor 0x2505040 flag +0x730 -> +0x6c8", True, [(0x25054D5, "410f958730070000", "410f9587c8060000")]),
    ("constructor 0x2505040 memcpy size 0x88 -> 0x20", True, [(0x2505429, "ba88000000", "ba20000000")]),
    ("Arc drop 0x5a8c9f0 mov rbx, [rdi] -> mov rbx, rdi", True, [(0x5A8C9F4, "488b1f", "4889fb")]),
    ("guard error word 0x156 -> 0x157", False, [(0x238303B, "66c78424100100005601", "66c78424100100005701")]),
    ("Clearinghouses::get Location line 11 -> 12", False, ("data", LOC_GET + 16, b"\x0c")),
    ("builder context blp +0x670 -> +0x678", False, [(0x238305A, "4981c470060000", "4981c478060000")]),
    ("vault amount spot map +0x370 -> +0x378", False, [(0x44A94AD, "bf70030000", "bf78030000")]),
    ("expanded writer scl +0x80 -> +0x88", False, [(0x5481AFE, "498db780000000", "498db788000000")]),
    ("expanded writer key vlt -> vlu", False, ("data", 0x929390, b"u")),
    # Containers of C: its lock word seen from the ArcInner data (+0xda0) and from the ArcInner pointer (+0xdb0). An
    # unrelated RwLock (FDE 0x5ce7380, word at +0x130) is moved onto each; the lock census must reject both.
    ("FDE 0x5ce7380 lock word [rdi + 0x130] -> [rdi + 0xda0]", True, [
        (0x5CE74B0, "4c0fb1a730010000", "4c0fb1a7a00d0000"), (0x5CE74C9, "4c0fb1bf30010000", "4c0fb1bfa00d0000"),
        (0x5CE7517, "4c0fb1bf30010000", "4c0fb1bfa00d0000"), (0x5CE74D3, "488d8730010000", "488d87a00d0000"),
        (0x5CE74EF, "488d8730010000", "488d87a00d0000")]),
    ("FDE 0x5ce7380 lock word [rdi + 0x130] -> [rdi + 0xdb0]", True, [
        (0x5CE74B0, "4c0fb1a730010000", "4c0fb1a7b00d0000"), (0x5CE74C9, "4c0fb1bf30010000", "4c0fb1bfb00d0000"),
        (0x5CE7517, "4c0fb1bf30010000", "4c0fb1bfb00d0000"), (0x5CE74D3, "488d8730010000", "488d87b00d0000"),
        (0x5CE74EF, "488d8730010000", "488d87b00d0000")]),
    # ArcInner move chain and its drop: operands carry no obligation.
    ("init copy 1 user-role cache copy 0x6f8 -> 0x700 bytes", False, [(0x2AEDC0C, "baf8060000", "ba00070000")]),
    ("ArcInner drop 0x2a966c0 C field +0x708 -> +0x710", False, [(0x2A966D0, "488dbb08070000", "488dbb10070000")]),
    # Callee classification by every operand form (review of c27d39314b): the shared slow-path slot 0x64e0fd8 (107
    # sites pass lea [R + 0x6a8]) redirected to functions that touch the word's neighbours.
    ("slot 0x64e0fd8 -> 0x5ca5df0 ([rdi + 8] read and written)", True, ("reloc", 0x64E0FD8, 0x5CA5DF0)),
    ("slot 0x64e0fd8 -> 0x5d48460 (mov [rdi + 8], rsi)", True, ("reloc", 0x64E0FD8, 0x5D48460)),
    ("slot 0x64e0fd8 -> 0x14e5aa0 (lock inc [rdi - 0x10])", True, ("reloc", 0x64E0FD8, 0x14E5AA0)),
    ("slot 0x64e0fd8 -> 0x5d48460 rewritten as mov [rdi + rsi*8], rsi", True,
     [("reloc", 0x64E0FD8, 0x5D48460), (0x5D48464, "48897708", "488934f7")]),
    ("slot 0x64e0fd8 -> 0x5d48460 rewritten as lea rax, [rdi + 8]; mov [rax], rsi", True,
     [("reloc", 0x64E0FD8, 0x5D48460), (0x5D48460, "f30f1efa48897708", "488d470848893090")]),
    # Review of a193b878db: an address computed past C's end (lea, no access) must not hide the write at +0x8.
    ("slot 0x64e0fd8 -> 0x5d48460 rewritten as lea rax, [rdi + 0x28]; mov [rdi + 8], rsi", True,
     [("reloc", 0x64E0FD8, 0x5D48460), (0x5D48460, "f30f1efa48897708", "488d472848897708")]),
    ("park slot 0x64ec158 -> 0x5d48460: word-only slow paths forward the address to it", True,
     ("reloc", 0x64EC158, 0x5D48460)),
    ("writer 0x4fcbe60 store through lea [rbx + 0x6b0] made indexed", True,
     [(0x4FCC092, "660f114500", "660f110428")]),
    # Checks no earlier control reached: a non-writer calling the exclusive slow path on a +0x6a8 word (shared reader
    # 0x2a35640's slow-path call moved from slot 0x64e0fd8 to 0x64e0ff0), and a second C-like plain initialiser
    # (0x2ad7140's qword store at +0x6c8 made a byte store).
    ("shared reader 0x2a35640 calls the exclusive slow path", True, [(0x2A356C4, "ff150eb9aa03", "ff1526b9aa03")]),
    ("0x2ad7140 stores a byte flag at +0x6c8", True, [(0x2AD9408, "4889b3c8060000", "4088b3c8060000")]),
    # Residue typing: the copy of +0x678 that 0x5a806f0 stores at +0x6a8 (0x5a80c8d) replaced by 0, a lock word's
    # initial value (mov rdi, [rbx + 0x678] at 0x5a80c64 -> xor edi, edi; 5-byte nop).
    ("residue 0x5a806f0 stores 0 at +0x6a8", True, [(0x5A80C64, "488bbb78060000", "31ff0f1f440000")]),
]

# The check each control must trip: a substring (or several, all required) of the first line of the AssertionError
# it raises. A control that another check rejects, or that only changes the derived records, fails.
CONTROL_EXPECT = {
    "update payload flag +0x6c8 -> +0x6d0": "0x2a5c2f5: decoded",
    "update payload write lock value 8 -> 0x10": "unclassified lock operations on the lock word",
    "vtable slot 0x6442ac0 -> update payload": "references to 0x2a5c2e0",
    "constructor flag store +0x6c8 -> +0x6d0": "0x2504f46: decoded",
    "inner compute poll slot -> outer compute poll": "RELATIVE slot 0x6442ad8",
    "init copy 1 cache object +0x13e0 -> +0x13e8": "0x2aed850: decoded",
    "init copy 1 resume-path cache object +0x13e0 -> +0x13e8": "C is not unique",
    "init copy 2 resume-path cache object +0x13e0 -> +0x13e8": "C is not unique",
    "writer 0x2a5d6a0 entry flag +0x718 -> +0x6c8": "writers consistent with C",
    "constructor 0x2505040 flag +0x730 -> +0x6c8": "constructors that initialise a +0x6c8 flag",
    "constructor 0x2505040 memcpy size 0x88 -> 0x20": "a +0x6a8 pointer reaches import memcpy (GLOB_DAT 0x64df508) rdi",
    "Arc drop 0x5a8c9f0 mov rbx, [rdi] -> mov rbx, rdi": "a +0x6a8 pointer reaches 0x5a8c9f0 (slot 0x64e7270) rdi",
    "guard error word 0x156 -> 0x157": "0x238303b: decoded",
    "Clearinghouses::get Location line 11 -> 12": "Clearinghouses::get/get_mut Locations",
    "builder context blp +0x670 -> +0x678": "0x238305a: decoded",
    "vault amount spot map +0x370 -> +0x378": "0x44a94ad: decoded",
    "expanded writer scl +0x80 -> +0x88": "0x5481afe: decoded",
    "expanded writer key vlt -> vlu": "string at 0x92938e",
    "FDE 0x5ce7380 lock word [rdi + 0x130] -> [rdi + 0xda0]": "unclassified lock operations on the lock word",
    "FDE 0x5ce7380 lock word [rdi + 0x130] -> [rdi + 0xdb0]": "unclassified lock operations on the lock word",
    "init copy 1 user-role cache copy 0x6f8 -> 0x700 bytes": "ArcInner move chain: staging copies are not contiguous",
    "ArcInner drop 0x2a966c0 C field +0x708 -> +0x710": "ArcInner drop 0x2a966c0",
    "slot 0x64e0fd8 -> 0x5ca5df0 ([rdi + 8] read and written)":
        "a +0x6a8 pointer reaches 0x5ca5df0 (slot 0x64e0fd8) rdi (['inside C'])",
    "slot 0x64e0fd8 -> 0x5d48460 (mov [rdi + 8], rsi)":
        "a +0x6a8 pointer reaches 0x5d48460 (slot 0x64e0fd8) rdi (['inside C'])",
    "slot 0x64e0fd8 -> 0x14e5aa0 (lock inc [rdi - 0x10])":
        "a +0x6a8 pointer reaches 0x14e5aa0 (slot 0x64e0fd8) rdi (['negative offset'])",
    "slot 0x64e0fd8 -> 0x5d48460 rewritten as mov [rdi + rsi*8], rsi":
        "a +0x6a8 pointer reaches 0x5d48460 (slot 0x64e0fd8) rdi (['unresolved memory form'])",
    "slot 0x64e0fd8 -> 0x5d48460 rewritten as lea rax, [rdi + 8]; mov [rax], rsi":
        "a +0x6a8 pointer reaches 0x5d48460 (slot 0x64e0fd8) rdi (['inside C'])",
    "slot 0x64e0fd8 -> 0x5d48460 rewritten as lea rax, [rdi + 0x28]; mov [rdi + 8], rsi":
        "a +0x6a8 pointer reaches 0x5d48460 (slot 0x64e0fd8) rdi (['inside C'])",
    "park slot 0x64ec158 -> 0x5d48460: word-only slow paths forward the address to it":
        "rdi (['word only, forwarded to unsafe code'])",
    "writer 0x4fcbe60 store through lea [rbx + 0x6b0] made indexed":
        "writes through a +0x6a8..0x6c8 pointer in a form not resolved",
    "shared reader 0x2a35640 calls the exclusive slow path": ("exclusive slow path at 0x2a356c4", "outside the writers"),
    "0x2ad7140 stores a byte flag at +0x6c8": "writers of a +0x6c8-flag lock word without a lock: ['0x2504af0', '0x2ad7140']",
    "residue 0x5a806f0 stores 0 at +0x6a8": "residue +0x6a8 store 0x5a80c8d at 0x5a806f0: value ['const 0']",
}
# Emulation controls (emulate.EMULATION_CONTROLS): the vector claim each must break in check_emulation.
EMULATION_EXPECT = {
    "constructor lock-word store +0x6a8 -> +0x6a0": "lock word",
    "constructor flag setne -> sete": "flag",
    "constructor vector length source rsi+0x10 -> rsi+0x8": "vector",
    "update vector length store [r12+0x10] -> [r12+0x18]": "vector",
    "update element drop and store base +0x6b0 -> +0x6b8": "element drop argument",
    "update dealloc size cap*0x78 -> cap*0x70": "update dealloc",
    "update writer value 8 -> 0x10": "element drop under the write lock",
    "update flag read +0x6c8 -> +0x6c9": "external calls",
    ".data flag byte 0x64fdc1c 1 -> 0": "flag",
}


def apply_control(data, img, spec):
    if isinstance(spec, list) and spec and isinstance(spec[0], tuple) and spec[0][0] in ("reloc", "data"):
        for item in spec:  # several relocation, data or code changes
            apply_control(data, img, item if item[0] in ("reloc", "data") else [item])
        return
    if isinstance(spec, tuple) and spec[0] == "reloc":
        _, slot, addend = spec
        _, _, off, size = img.sections[".rela.dyn"]
        for i in range(0, size, 24):
            s, info, _ = struct.unpack_from("<QQq", data, off + i)
            if s == slot and info & 0xFFFFFFFF == R_X86_64_RELATIVE:
                struct.pack_into("<q", data, off + i + 16, addend)
                return
        raise AssertionError("relocation %#x not found" % slot)
    if isinstance(spec, tuple) and spec[0] == "data":
        o = img.offset(spec[1])
        if bytes(data[o:o + len(spec[2])]) == spec[2]:
            raise SystemExit("control does not change %#x" % spec[1])
        data[o:o + len(spec[2])] = spec[2]
        return
    for va, old, new in spec:
        o = img.offset(va)
        if bytes(data[o:o + len(old) // 2]).hex() != old:
            raise SystemExit("control site %#x does not hold %s" % (va, old))
        data[o:o + len(new) // 2] = bytes.fromhex(new)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--controls", action="store_true", help="also run the negative controls")
    ap.add_argument("--write-records", action="store_true")
    args = ap.parse_args()
    data = bytearray(TARGET.read_bytes())
    check_identity(data)
    img = Image(data)
    records = derive(img)
    blob = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if args.write_records:
        RECORDS.write_text(blob)
        print("wrote", RECORDS.relative_to(ROOT))
    elif RECORDS.read_text() != blob:
        raise SystemExit("records.json does not match the re-derived observations")
    n = sum(len(c) for _, c in CLAIMS.values())
    print("ok: %d FDEs, %d instruction obligations, %d strings, %d relocations re-derived from %s" % (
        len(CLAIMS), n, len(STRINGS), len(SLOTS), SHA256))
    for d, groups in records["lock_census"].items():
        print("lock census [R + %s]: %s" % (d, "; ".join("%s %d FDEs" % (k, len(v)) for k, v in groups.items())
                                            or "no qword lock cmpxchg"))
    print("exclusive +0x6a8 writers: %d; flag +0x6c8 and summary element drop: %s" % (
        len(records["exclusive_writers"]), [f["fde"] for f in records["exclusive_writers"]
                                            if f["entry_flag_offset"] == "0x6c8" and f["calls_summary_element_drop"]]))
    print("vector writers: constructor 0x2504af0 <- %s; update 0x2a5c2e0 <- 0x29d5ae0 <- 0x2969610 in 0x2969340; "
          "drop glue %s" % (", ".join(records["references"]["0x2504af0"]), ", ".join("%#x" % d for d in DROPS)))
    print("builder context: %s" % "; ".join(records["context"]["words"]))
    pc = records["pointer_census"]
    by_class = collections.Counter()
    for rec in pc["passed"].values():
        by_class[rec["class"]] += rec["sites"]
    print("pointer census: %d FDEs, %d lea and %d add sites; passed to callees: %s; stack spills %s; "
          "plain word writes in %d FDEs" % (pc["fdes"], pc["lea_sites"], len(pc["add_sites"]),
                                            dict(sorted(by_class.items())), pc["stack_spills"],
                                            len(pc["plain_writes"])))
    emu = records["emulation"]
    print("emulation: %d constructor and %d update vectors match their claims" % (
        len(emu["constructor"]), len(emu["update"])))
    if args.controls:
        if set(CONTROL_EXPECT) != {c[0] for c in CONTROLS} or set(EMULATION_EXPECT) != {
                c[0] for c in E.EMULATION_CONTROLS}:
            raise SystemExit("every control needs exactly one expected check")
        rejected, total = 0, 0
        for name, census, spec in CONTROLS:
            total += 1
            mutated = bytearray(TARGET.read_bytes())
            apply_control(mutated, Image(mutated), spec)
            try:
                derive(Image(mutated), census=census, emulation=False)  # digest guard deliberately bypassed
            except AssertionError as exc:
                msg = str(exc).splitlines()[0]
                want = CONTROL_EXPECT[name]
                if all(w in msg for w in ((want,) if isinstance(want, str) else want)):
                    rejected += 1
                    print("control rejected: %s (%s)" % (name, msg[:120]))
                else:
                    print("CONTROL REJECTED BY ANOTHER CHECK: %s (expected %r; got %s)" % (
                        name, CONTROL_EXPECT[name], msg[:160]))
                continue
            print("CONTROL NOT REJECTED: %s (expected %r)" % (name, CONTROL_EXPECT[name]))
        for name, spec in E.EMULATION_CONTROLS:
            total += 1
            mutated = bytearray(TARGET.read_bytes())
            apply_control(mutated, Image(mutated), spec)
            try:
                check_emulation(E.vectors(E.X.Image(bytes(mutated))), img.read(FLAG_STATIC, 1)[0])
            except (E.X.Halt, E.X.Panicked, E.X.EvidenceError, AssertionError) as exc:
                msg = str(exc).splitlines()[0]
                claims = msg.split(": ")[1].split(", ") if msg.count(": ") >= 2 else []
                if EMULATION_EXPECT[name] in claims or msg.startswith(EMULATION_EXPECT[name] + " "):
                    rejected += 1
                    print("emulation control rejected: %s (%s)" % (name, ": ".join(msg.split(": ")[:2])[:120]))
                else:
                    print("EMULATION CONTROL REJECTED BY ANOTHER CHECK: %s (expected %r; got %s)" % (
                        name, EMULATION_EXPECT[name], msg[:160]))
                continue
            print("EMULATION CONTROL NOT REJECTED: %s (expected %r)" % (name, EMULATION_EXPECT[name]))
        print("controls: %d/%d rejected, each by its expected check" % (rejected, total))
        if rejected != total:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
