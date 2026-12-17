#!/usr/bin/env python3
"""RE-012 #3921: node #115 vaultSummaries cache read, refresh and record sources.

Static, offline verifier. It authenticates artifacts/node/115/hl-node, decodes only
FDE-bounded code with Capstone and re-derives every observation recorded in
records.json. It never executes, emulates or modifies the target. The direct-reference
census needs numpy.

    python3 research/work-items/RE-012-node115-vault-summaries-cache-read/verify.py
    python3 research/work-items/RE-012-node115-vault-summaries-cache-read/verify.py --controls
    python3 research/work-items/RE-012-node115-vault-summaries-cache-read/verify.py --write-records

emulate.py runs the builder, the cache read and the cutoff window under tools/x86_115.py (an interpreter over
the ELF bytes; nothing is executed natively). The ELF reader, FDE lookup and RIP-operand rendering follow
research/work-items/RE-012-node115-vault-summaries-response/verify.py (same lane, MIT).
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
ROOT = HERE.parents[2]
TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105_896_032
RECORDS = HERE / "records.json"
MASK64 = (1 << 64) - 1
R_X86_64_GLOB_DAT = 6
R_X86_64_RELATIVE = 8


class Image:
    """Minimal ELF reader: sections, RELATIVE/GLOB_DAT relocations and .eh_frame_hdr FDE lookup."""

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
        _, _, symoff, _ = self.sections[".dynsym"]
        _, _, stroff2, _ = self.sections[".dynstr"]
        _, _, off, size = self.sections[".rela.dyn"]
        self.relative, self.glob_dat = {}, {}
        for slot, info, addend in struct.iter_unpack("<QQq", bytes(data[off:off + size])):
            kind = info & 0xFFFFFFFF
            if kind == R_X86_64_RELATIVE:
                self.relative[slot] = addend
            elif kind == R_X86_64_GLOB_DAT:
                name_off = struct.unpack_from("<I", data, symoff + 24 * (info >> 32))[0]
                start = stroff2 + name_off
                self.glob_dat[slot] = bytes(data[start:data.index(b"\0", start)]).decode()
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

    def i32(self, va):
        return struct.unpack("<i", self.read(va, 4))[0]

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

    def table_target(self, base, index):
        return base + self.i32(base + 4 * index)


RIP = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
_MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def text(ins):
    """Capstone Intel text with RIP-relative operands replaced by their absolute target."""

    def resolve(m):
        disp = int(m.group(2), 0)
        disp = disp if m.group(1) == "+" else -disp
        return "[rip->%#x]" % ((ins.address + ins.size + disp) & MASK64)

    return RIP.sub(resolve, (ins.mnemonic + " " + ins.op_str).strip())


def decode_fde(img, start):
    begin, end = img.fde(start)
    if begin != start:
        raise AssertionError("%#x is not an FDE start (FDE %#x)" % (start, begin))
    out, last = {}, begin
    for ins in _MD.disasm(img.read(begin, end - begin), begin):
        out[ins.address] = text(ins)
        last = ins.address + ins.size
    if last != end:
        raise AssertionError("linear decode of %#x stops at %#x before FDE end %#x" % (begin, last, end))
    return end, out


# ---------------------------------------------------------------------------
# Observations. Each FDE start maps to (expected exclusive end, [(VA, decoded text)]).
# ---------------------------------------------------------------------------
FUNCTIONS = {
    # vaultSummaries inner future (abci_state_info_handler): num_vaults, get_len, compute, update, get
    0x2969340: (0x29698C1, [
        (0x2969372, "movups xmm0, xmmword ptr [rbx + 0x10]"),
        (0x2969376, "movups xmmword ptr [rbx + 0x26], xmm0"),
        (0x296937A, "mov rcx, qword ptr [rbx + 0x1d]"),
        (0x296937E, "mov qword ptr [rbx + 0x33], rcx"),
        (0x2969387, "lea rax, [rip->0x60172a]"),
        (0x2969393, "mov qword ptr [rsp + 0x18], 0xa"),
        (0x29693D5, "lea rax, [rip->0x6442ed0]"),
        (0x29693ED, "call qword ptr [rax + 0x18]"),
        (0x29693F0, "test al, 1"),
        (0x296942D, "mov r12, rdx"),
        (0x2969470, "mov rax, qword ptr [rbx + 8]"),
        (0x2969474, "mov rdi, qword ptr [rax + 8]"),
        (0x2969478, "lea rsi, [rdi + 0x708]"),
        (0x296947F, "lea rax, [rip->0x601734]"),
        (0x296948B, "mov qword ptr [rsp + 0x10], 0x1d"),
        (0x296949C, "add rdi, 0x838"),
        (0x29694A3, "lea r8, [rip->0x6441b08]"),
        (0x29694AF, "call 0x29b8740"),
        (0x29694B4, "cmp rax, r12"),
        (0x29694B7, "je 0x2969615"),
        (0x29694D6, "lea rax, [rip->0x60170d]"),
        (0x29694E2, "mov qword ptr [rsp + 0x18], 0x1d"),
        (0x29694F0, "mov edi, 0x30"),
        (0x2969520, "mov qword ptr [rbx + 0x48], rax"),
        (0x2969524, "lea rax, [rip->0x64430f0]"),
        (0x296952B, "mov qword ptr [rbx + 0x50], rax"),
        (0x2969531, "mov rsi, qword ptr [rbx + 0x48]"),
        (0x2969535, "mov rax, qword ptr [rbx + 0x50]"),
        (0x2969544, "call qword ptr [rax + 0x18]"),
        (0x2969549, "cmp rax, qword ptr [rsp + 0x38]"),
        (0x296954E, "jno 0x2969568"),
        (0x29695B3, "mov rax, qword ptr [rsp + 0x48]"),
        (0x29695B8, "mov qword ptr [rsp + 0x10], rax"),
        (0x29695BD, "movups xmm0, xmmword ptr [rsp + 0x38]"),
        (0x29695C2, "movaps xmmword ptr [rsp], xmm0"),
        (0x29695CE, "lea rax, [rdi + 0x708]"),
        (0x29695D5, "lea rcx, [rip->0x601751]"),
        (0x29695E1, "mov qword ptr [rsp + 0x48], 0x1c"),
        (0x29695F3, "add rdi, 0x838"),
        (0x29695FA, "mov qword ptr [rsp + 0x18], rax"),
        (0x2969604, "lea rcx, [rip->0x6441b20]"),
        (0x296960B, "mov rsi, rsp"),
        (0x2969610, "call 0x29d5ae0"),
        (0x2969618, "call qword ptr [rip->0x64e0990]"),
        (0x296961E, "mov edx, dword ptr [rsp]"),
        (0x2969621, "mov eax, dword ptr [rsp + 4]"),
        (0x2969625, "mov ecx, dword ptr [rsp + 8]"),
        (0x29696B5, "imul rcx, rdx, 0x3e8"),
        (0x29696BF, "xor eax, eax"),
        (0x29696C1, "test rcx, rcx"),
        (0x29696C4, "cmovle rcx, rax"),
        (0x29696C8, "sub rcx, 0x6ddd00"),
        (0x29696CF, "cmovb rcx, rax"),
        (0x29696D3, "mov qword ptr [rsp + 0x58], rcx"),
        (0x29696D8, "mov rax, qword ptr [rbx + 8]"),
        (0x29696DC, "mov rsi, qword ptr [rax + 8]"),
        (0x29696E0, "lea rax, [rsi + 0x708]"),
        (0x29696E7, "lea rcx, [rbx + 0x26]"),
        (0x29696EB, "lea rdx, [rip->0x60176d]"),
        (0x29696F7, "mov qword ptr [rsp + 0x48], 0x19"),
        (0x2969700, "mov qword ptr [rsp + 0x38], 0"),
        (0x2969709, "add rsi, 0x838"),
        (0x2969710, "mov qword ptr [rsp], rax"),
        (0x2969714, "mov qword ptr [rsp + 8], rcx"),
        (0x2969719, "lea rax, [rsp + 0x58]"),
        (0x296971E, "mov qword ptr [rsp + 0x10], rax"),
        (0x2969723, "lea rax, [rsp + 0x38]"),
        (0x2969728, "mov qword ptr [rsp + 0x18], rax"),
        (0x296972D, "lea r8, [rip->0x6441b38]"),
        (0x2969734, "lea rdi, [rsp + 0x60]"),
        (0x2969739, "mov rdx, rsp"),
        (0x296973C, "xor ecx, ecx"),
        (0x296973E, "call 0x29bb680"),
        (0x2969743, "mov rax, qword ptr [rsp + 0x70]"),
        (0x2969748, "mov qword ptr [r14 + 0x10], rax"),
        (0x296974C, "movups xmm0, xmmword ptr [rsp + 0x60]"),
        (0x2969751, "movups xmmword ptr [r14], xmm0"),
    ]),
    # LockId::track around the get payload: bypass and tracked paths call the same payload
    0x29BB680: (0x29BBFE8, [
        (0x29BB691, "mov qword ptr [rsp + 0x10], rsi"),
        (0x29BB696, "cmp byte ptr [rsi + 0x20], 0"),
        (0x29BB69A, "je 0x29bb6f4"),
        (0x29BB6F4, "mov rbx, rdi"),
        (0x29BB6F7, "mov rsi, rdx"),
        (0x29BB6FA, "call 0x2a4a560"),
        (0x29BB76D, "mov qword ptr [rsp + 0x70], rdx"),
        (0x29BB899, "mov rbp, qword ptr [rsp + 0x70]"),
        (0x29BBCD1, "mov rbp, qword ptr [rsp + 0x70]"),
        (0x29BBE98, "mov rdi, rbx"),
        (0x29BBE9B, "mov rsi, rbp"),
        (0x29BBE9E, "call 0x2a4a560"),
    ]),
    # small_vault_summaries_get payload: shared read lock, filtered clone of the cached Vec
    0x2A4A560: (0x2A4AC50, [
        (0x2A4A579, "mov r14, qword ptr [rsi]"),
        (0x2A4A57C, "mov r12, qword ptr [rsi + 8]"),
        (0x2A4A580, "mov rax, qword ptr [rsi + 0x10]"),
        (0x2A4A584, "mov qword ptr [rsp + 8], rax"),
        (0x2A4A589, "mov rax, qword ptr [rsi + 0x18]"),
        (0x2A4A5C1, "lea rbp, [r14 + 0x6a8]"),
        (0x2A4A5C8, "mov rax, qword ptr [r14 + 0x6a8]"),
        (0x2A4A5F4, "lea rcx, [rax + 0x10]"),
        (0x2A4A5F8, "lock cmpxchg qword ptr [rbp], rcx"),
        (0x2A4A67A, "mov rax, qword ptr [r14 + 0x6b8]"),
        (0x2A4A681, "imul rcx, qword ptr [r14 + 0x6c0], 0x78"),
        (0x2A4A689, "add rcx, rax"),
        (0x2A4A68C, "mov qword ptr [rsp + 0x10], rax"),
        (0x2A4A691, "mov qword ptr [rsp + 0x18], rcx"),
        (0x2A4A696, "mov qword ptr [rsp + 0x20], r12"),
        (0x2A4A69B, "mov rax, qword ptr [rsp + 8]"),
        (0x2A4A6A0, "mov qword ptr [rsp + 0x28], rax"),
        (0x2A4A6A5, "lea rdi, [rsp + 0x50]"),
        (0x2A4A6AA, "lea rsi, [rsp + 0x10]"),
        (0x2A4A6AF, "call 0x235d840"),
        (0x2A4A6B4, "movupd xmm0, xmmword ptr [rsp + 0x50]"),
        (0x2A4A6BA, "movapd xmmword ptr [rsp + 0x70], xmm0"),
        (0x2A4A6C0, "mov rax, qword ptr [rsp + 0x60]"),
        (0x2A4A6C5, "mov qword ptr [rsp + 0x80], rax"),
        (0x2A4A6D9, "mov rax, 0xfffffffffffffff0"),
        (0x2A4A6E0, "lea rdi, [r14 + 0x6a8]"),
        (0x2A4A6E7, "lock xadd qword ptr [rdi], rax"),
        (0x2A4A6EC, "and rax, 0xfffffffffffffff2"),
        (0x2A4A6F0, "cmp rax, 0x12"),
        (0x2A4A7D9, "cmp byte ptr [r14 + 0x6a0], 1"),
        (0x2A4A7E3, "mov edi, 0x32"),
        (0x2A4A7E8, "call qword ptr [rip->0x64e1028]"),
        (0x2A4A860, "ucomisd xmm0, qword ptr [rip->0x459608]"),
        (0x2A4A8A4, "mov rax, qword ptr [rsp + 0x80]"),
        (0x2A4A8AC, "mov rcx, qword ptr [rsp + 0xc8]"),
        (0x2A4A8B4, "mov qword ptr [rcx + 0x10], rax"),
        (0x2A4A8B8, "movaps xmm0, xmmword ptr [rsp + 0x70]"),
        (0x2A4A8BD, "movups xmmword ptr [rcx], xmm0"),
        (0x2A4A997, "mov rax, qword ptr [r14 + 0x6b8]"),
        (0x2A4A99E, "imul rcx, qword ptr [r14 + 0x6c0], 0x78"),
        (0x2A4A9A6, "add rcx, rax"),
        (0x2A4A9A9, "mov qword ptr [rsp + 0x10], rax"),
        (0x2A4A9AE, "mov qword ptr [rsp + 0x18], rcx"),
        (0x2A4A9B3, "mov qword ptr [rsp + 0x20], r12"),
        (0x2A4A9B8, "mov rax, qword ptr [rsp + 8]"),
        (0x2A4A9BD, "mov qword ptr [rsp + 0x28], rax"),
        (0x2A4A9CF, "call 0x235d840"),
    ]),
    # Vec::from_iter over the filtered iterator: None tag 3, first allocation 4 records
    0x235D840: (0x235DB58, [
        (0x235D85C, "call 0x294ef80"),
        (0x235D866, "cmp rbp, 3"),
        (0x235D86A, "jne 0x235d888"),
        (0x235D86C, "mov qword ptr [rbx], 0"),
        (0x235D873, "mov qword ptr [rbx + 8], 8"),
        (0x235D87B, "mov qword ptr [rbx + 0x10], 0"),
        (0x235D8BE, "mov edi, 0x1e0"),
        (0x235D938, "mov qword ptr [rsp + 8], 4"),
        (0x235D941, "mov qword ptr [rsp + 0x10], r14"),
        (0x235D946, "mov qword ptr [rsp + 0x18], 1"),
        (0x235D968, "mov ebx, 0x78"),
        (0x235DA06, "add rbx, 0x78"),
        (0x235DA10, "call 0x294ef80"),
        (0x235DA15, "cmp dword ptr [rsp + 0xf0], 3"),
        (0x235DA1D, "je 0x235da4f"),
        (0x235DA34, "mov r8d, 0x78"),
        (0x235DA40, "call 0x231e050"),
        (0x235DA4F, "mov rax, qword ptr [rsp + 0x18]"),
        (0x235DA58, "mov qword ptr [rbx + 0x10], rax"),
        (0x235DA61, "movups xmmword ptr [rbx], xmm0"),
    ]),
    # filtered iterator next(): leader equality or creation cutoff, then field clone
    0x294EF80: (0x294F19E, [
        (0x294EF8E, "mov r12, qword ptr [rsi]"),
        (0x294EF91, "mov rax, qword ptr [rsi + 8]"),
        (0x294EF95, "cmp r12, rax"),
        (0x294EF98, "je 0x294f061"),
        (0x294EF9E, "mov rcx, qword ptr [rsi + 0x10]"),
        (0x294EFA2, "mov rdx, qword ptr [rsi + 0x18]"),
        (0x294EFA6, "mov rdx, qword ptr [rdx]"),
        (0x294EFA9, "add r12, 0x5c"),
        (0x294EFB0, "cmp qword ptr [r12 - 0x1c], rdx"),
        (0x294EFB5, "jae 0x294f017"),
        (0x294EFB7, "lea r8, [r12 + 0x78]"),
        (0x294EFBC, "add r12, 0x1c"),
        (0x294EFC0, "cmp r12, rax"),
        (0x294EFC6, "je 0x294f05a"),
        (0x294EFCC, "mov r8, qword ptr [rcx + 0xd]"),
        (0x294EFD0, "mov qword ptr [rsp + 0xd], r8"),
        (0x294EFD5, "movdqu xmm0, xmmword ptr [rcx]"),
        (0x294EFD9, "movdqa xmmword ptr [rsp], xmm0"),
        (0x294EFDE, "cmp byte ptr [rsp], 1"),
        (0x294EFE2, "jne 0x294efb0"),
        (0x294EFE4, "movdqu xmm0, xmmword ptr [r12]"),
        (0x294EFEA, "movdqu xmm1, xmmword ptr [rsp + 1]"),
        (0x294EFF0, "pcmpeqb xmm1, xmm0"),
        (0x294EFF4, "movd xmm0, dword ptr [r12 + 0x10]"),
        (0x294EFFB, "movd xmm2, dword ptr [rsp + 0x11]"),
        (0x294F001, "pcmpeqb xmm2, xmm0"),
        (0x294F005, "pand xmm2, xmm1"),
        (0x294F009, "pmovmskb r8d, xmm2"),
        (0x294F00E, "cmp r8d, 0xffff"),
        (0x294F015, "jne 0x294efb7"),
        (0x294F017, "lea rax, [r12 + 0x1c]"),
        (0x294F01C, "mov qword ptr [rsi], rax"),
        (0x294F01F, "mov rbx, qword ptr [r12 - 0x2c]"),
        (0x294F024, "test rbx, rbx"),
        (0x294F02C, "mov r15, qword ptr [r12 - 0x34]"),
        (0x294F049, "mov rsi, r15"),
        (0x294F04C, "mov rdx, rbx"),
        (0x294F04F, "call qword ptr [rip->0x64df508]"),
        (0x294F05A, "add r8, -0x5c"),
        (0x294F05E, "mov qword ptr [rsi], r8"),
        (0x294F061, "mov qword ptr [rdi], 3"),
        (0x294F06D, "mov r14d, 1"),
        (0x294F073, "movq xmm1, qword ptr [r12 - 0x24]"),
        (0x294F07A, "movzx ebp, byte ptr [r12 + 0x14]"),
        (0x294F080, "mov r15, qword ptr [r12 - 0x5c]"),
        (0x294F085, "cmp r15, 2"),
        (0x294F089, "jne 0x294f0f0"),
        (0x294F08B, "cmp qword ptr [r12 - 0x44], 0"),
        (0x294F091, "je 0x294f0c2"),
        (0x294F099, "mov rsi, qword ptr [r12 - 0x54]"),
        (0x294F09E, "test rsi, rsi"),
        (0x294F0A1, "je 0x294f163"),
        (0x294F0AA, "mov rdx, qword ptr [r12 - 0x4c]"),
        (0x294F0AF, "mov rdi, rsp"),
        (0x294F0B2, "call 0x245e760"),
        (0x294F0C2, "mov qword ptr [rsp], 0"),
        (0x294F0CA, "mov qword ptr [rsp + 0x10], 0"),
        (0x294F0D3, "mov rax, qword ptr [rsp + 0x10]"),
        (0x294F0D8, "mov qword ptr [rsp + 0x30], rax"),
        (0x294F0DD, "mov rax, qword ptr [rsp]"),
        (0x294F0E1, "mov qword ptr [rsp + 0x20], rax"),
        (0x294F0E6, "mov rax, qword ptr [rsp + 8]"),
        (0x294F0EB, "mov qword ptr [rsp + 0x28], rax"),
        (0x294F0F0, "mov rax, qword ptr [r12 - 0x1c]"),
        (0x294F0F5, "mov qword ptr [rdi + 0x20], rbx"),
        (0x294F0F9, "mov qword ptr [rdi + 0x28], r14"),
        (0x294F0FD, "mov qword ptr [rdi + 0x30], rbx"),
        (0x294F101, "movups xmm0, xmmword ptr [r12 - 0x14]"),
        (0x294F107, "movups xmmword ptr [rdi + 0x48], xmm0"),
        (0x294F10B, "mov ecx, dword ptr [r12 - 4]"),
        (0x294F110, "mov dword ptr [rdi + 0x58], ecx"),
        (0x294F113, "movdqu xmm0, xmmword ptr [r12]"),
        (0x294F119, "movdqu xmmword ptr [rdi + 0x5c], xmm0"),
        (0x294F11E, "mov ecx, dword ptr [r12 + 0x10]"),
        (0x294F123, "mov dword ptr [rdi + 0x6c], ecx"),
        (0x294F126, "mov qword ptr [rdi], r15"),
        (0x294F129, "mov rcx, qword ptr [rsp + 0x20]"),
        (0x294F12E, "mov qword ptr [rdi + 8], rcx"),
        (0x294F132, "mov rcx, qword ptr [rsp + 0x28]"),
        (0x294F137, "mov qword ptr [rdi + 0x10], rcx"),
        (0x294F13B, "mov rcx, qword ptr [rsp + 0x30]"),
        (0x294F140, "mov qword ptr [rdi + 0x18], rcx"),
        (0x294F144, "movq qword ptr [rdi + 0x38], xmm1"),
        (0x294F149, "mov qword ptr [rdi + 0x40], rax"),
        (0x294F14D, "mov byte ptr [rdi + 0x70], bpl"),
        (0x294F163, "lea rdi, [rip->0x64304c0]"),
    ]),
    # compute_small_vault_summaries boxed future poll (vtable 0x64430f0 slot +0x18)
    0x297F560: (0x297F70D, [
        (0x297F574, "movzx eax, byte ptr [rsi + 0x29]"),
        (0x297F578, "lea rcx, [rip->0x60028c]"),
        (0x297F58B, "mov r12, qword ptr [rbx + 0x20]"),
        (0x297F593, "mov r13, qword ptr [rbx + 0x10]"),
        (0x297F597, "mov rbp, qword ptr [rbx + 0x18]"),
        (0x297F59B, "mov edi, 0x20"),
        (0x297F5A0, "call qword ptr [rip->0x64df480]"),
        (0x297F5B2, "mov qword ptr [rax], r12"),
        (0x297F5B5, "mov qword ptr [rax + 8], r13"),
        (0x297F5B9, "mov qword ptr [rax + 0x10], rbp"),
        (0x297F5BD, "mov byte ptr [rax + 0x18], 0"),
        (0x297F5C1, "mov qword ptr [rbx], rax"),
        (0x297F5C4, "lea rax, [rip->0x6442ac0]"),
        (0x297F5CB, "mov qword ptr [rbx + 8], rax"),
        (0x297F5DB, "lea rdi, [rsp + 0x20]"),
        (0x297F5E0, "call qword ptr [rax + 0x18]"),
        (0x297F5E3, "xor eax, eax"),
        (0x297F5E5, "cmp rax, qword ptr [rsp + 0x20]"),
        (0x297F5EA, "jno 0x297f5fd"),
        (0x297F5EC, "movabs rax, 0x8000000000000000"),
        (0x297F5F6, "mov qword ptr [r14], rax"),
        (0x297F5F9, "mov al, 3"),
        (0x297F5FD, "mov rax, qword ptr [rsp + 0x30]"),
        (0x297F607, "movups xmm0, xmmword ptr [rsp + 0x20]"),
        (0x297F651, "mov rax, qword ptr [rsp + 0x10]"),
        (0x297F656, "mov qword ptr [r14 + 0x10], rax"),
        (0x297F65A, "movaps xmm0, xmmword ptr [rsp]"),
        (0x297F65E, "movups xmmword ptr [r14], xmm0"),
        (0x297F662, "mov al, 1"),
        (0x297F664, "mov byte ptr [rbx + 0x29], al"),
    ]),
    # inner compute future poll (vtable 0x6442ac0 slot +0x18): LockId::track on the state lock
    0x2979C10: (0x2979CA6, [
        (0x2979C17, "movzx eax, byte ptr [rsi + 0x18]"),
        (0x2979C1B, "test eax, eax"),
        (0x2979C1D, "jne 0x2979c82"),
        (0x2979C1F, "mov rbx, rsi"),
        (0x2979C22, "mov r14, rdi"),
        (0x2979C25, "mov rax, qword ptr [rsi]"),
        (0x2979C28, "mov rsi, qword ptr [rax]"),
        (0x2979C2B, "lea rdx, [rsi + 0x10]"),
        (0x2979C2F, "movups xmm0, xmmword ptr [rbx + 8]"),
        (0x2979C33, "movups xmmword ptr [rsp + 0x28], xmm0"),
        (0x2979C38, "mov qword ptr [rsp + 0x20], 0"),
        (0x2979C41, "add rsi, 0x140"),
        (0x2979C48, "lea r9, [rip->0x6442de0]"),
        (0x2979C4F, "lea rdi, [rsp + 8]"),
        (0x2979C54, "lea rcx, [rsp + 0x20]"),
        (0x2979C59, "xor r8d, r8d"),
        (0x2979C5C, "call 0x29b1d20"),
        (0x2979C61, "mov rax, qword ptr [rsp + 0x18]"),
        (0x2979C66, "mov qword ptr [r14 + 0x10], rax"),
        (0x2979C6A, "movups xmm0, xmmword ptr [rsp + 8]"),
        (0x2979C6F, "movups xmmword ptr [r14], xmm0"),
        (0x2979C73, "mov byte ptr [rbx + 0x18], 1"),
    ]),
    # LockId::track around the compute payload
    0x29B1D20: (0x29B26ED, [
        (0x29B1D31, "mov qword ptr [rsp + 0x10], rsi"),
        (0x29B1D36, "cmp byte ptr [rsi + 0x20], 0"),
        (0x29B1D3A, "je 0x29b1d90"),
        (0x29B1D90, "mov rbx, rdi"),
        (0x29B1D93, "mov rsi, rdx"),
        (0x29B1D96, "mov rdx, rcx"),
        (0x29B1D99, "call 0x2a58040"),
        (0x29B1E30, "mov qword ptr [rsp + 0x120], rdx"),
        (0x29B1E38, "mov qword ptr [rsp + 0x80], rcx"),
        (0x29B1F03, "mov rbp, qword ptr [rsp + 0x80]"),
        (0x29B1F83, "mov rbp, qword ptr [rsp + 0x80]"),
        (0x29B23CB, "mov rbp, qword ptr [rsp + 0x80]"),
        (0x29B2594, "mov rdi, rbx"),
        (0x29B2597, "mov rsi, qword ptr [rsp + 0x120]"),
        (0x29B259F, "mov rdx, rbp"),
        (0x29B25A2, "call 0x2a58040"),
    ]),
    # compute payload: shared read lock on the state, map iterator over the vault table
    0x2A58040: (0x2A588CE, [
        (0x2A58051, "mov qword ptr [rsp + 8], rdx"),
        (0x2A58056, "mov r14, rsi"),
        (0x2A58078, "lea rbp, [r14 + 0x6a8]"),
        (0x2A58136, "mov rax, qword ptr [r14 + 0xb00]"),
        (0x2A5813D, "mov rcx, qword ptr [rax + 0x1588]"),
        (0x2A58144, "mov rdx, rcx"),
        (0x2A58147, "neg rdx"),
        (0x2A5814A, "jno 0x2a58292"),
        (0x2A58150, "mov rcx, qword ptr [rax + 0x1590]"),
        (0x2A58165, "mov rdi, qword ptr [rax + 0x15a0]"),
        (0x2A5816C, "mov rsi, qword ptr [rax + 0x1598]"),
        (0x2A58292, "mov rsi, qword ptr [rax + 0x15a0]"),
        (0x2A5829E, "mov rdx, qword ptr [rax + 0x1598]"),
        (0x2A58311, "mov rsi, qword ptr [rax + 0x1590]"),
        (0x2A58318, "imul r8, rdx, 0xd0"),
        (0x2A5831F, "add r8, rsi"),
        (0x2A58322, "imul rcx, rcx, 0xd0"),
        (0x2A5832C, "imul rdx, rdi, 0xd0"),
        (0x2A58336, "mov r9d, 2"),
        (0x2A5833C, "mov qword ptr [rsp + 0x30], r9"),
        (0x2A58341, "mov qword ptr [rsp + 0x38], r8"),
        (0x2A58346, "mov qword ptr [rsp + 0x40], rcx"),
        (0x2A5834B, "mov qword ptr [rsp + 0x48], rsi"),
        (0x2A58350, "mov qword ptr [rsp + 0x50], rdx"),
        (0x2A5836D, "mov qword ptr [rsp + 0x78], rax"),
        (0x2A58372, "lea rdi, [rsp + 0x10]"),
        (0x2A58377, "lea rsi, [rsp + 0x30]"),
        (0x2A5837C, "call 0x2382fa0"),
        (0x2A58381, "movupd xmm0, xmmword ptr [rsp + 0x10]"),
        (0x2A58387, "movapd xmmword ptr [rsp + 0x80], xmm0"),
        (0x2A58390, "mov rax, qword ptr [rsp + 0x20]"),
        (0x2A58395, "mov qword ptr [rsp + 0x90], rax"),
        (0x2A58576, "mov rax, qword ptr [rsp + 0x90]"),
        (0x2A5857E, "mov rcx, qword ptr [rsp + 0xe0]"),
        (0x2A58586, "mov qword ptr [rcx + 0x10], rax"),
        (0x2A5858A, "movaps xmm0, xmmword ptr [rsp + 0x80]"),
        (0x2A58592, "movups xmmword ptr [rcx], xmm0"),
        (0x2A5861C, "lea rsi, [rsp + 0x30]"),
        (0x2A58621, "call 0x2382fa0"),
    ]),
    # Vec::from_iter over map entries: every value goes through the summary builder
    0x2382FA0: (0x2383651, [
        (0x2382FB1, "mov r14, rsi"),
        (0x2382FB7, "cmp dword ptr [rsi], 2"),
        (0x2382FBA, "jne 0x2383003"),
        (0x2382FC0, "mov rax, qword ptr [r14 + 8]"),
        (0x2382FC4, "mov rdx, qword ptr [r14 + 0x10]"),
        (0x2382FEB, "lea rdx, [rax + 0xd0]"),
        (0x2382FF2, "mov qword ptr [rcx], rdx"),
        (0x2382FF5, "lea r15, [rax + 0x18]"),
        (0x2383006, "call 0x2390bf0"),
        (0x238300B, "mov r15, rdx"),
        (0x2383020, "mov r12, qword ptr [r14 + 0x48]"),
        (0x2383024, "cmp qword ptr [r12 + 0x1340], 0"),
        (0x238302D, "je 0x23834e8"),
        (0x2383033, "mov rbx, qword ptr [r12 + 0x1338]"),
        (0x238303B, "mov word ptr [rsp + 0x110], 0x156"),
        (0x2383052, "lea rax, [r12 + 0x80]"),
        (0x238305A, "add r12, 0x670"),
        (0x2383061, "mov qword ptr [rsp + 0xa0], rbx"),
        (0x2383069, "mov qword ptr [rsp + 0xa8], rax"),
        (0x2383071, "mov qword ptr [rsp + 0xb0], r12"),
        (0x2383079, "lea rdi, [rsp + 0x110]"),
        (0x2383081, "lea rdx, [rsp + 0xa0]"),
        (0x2383089, "mov rsi, r15"),
        (0x238308C, "call qword ptr [rip->0x64e5098]"),
        (0x2383092, "mov rbp, qword ptr [rsp + 0x110]"),
        (0x238309A, "cmp rbp, 3"),
        (0x2383148, "mov r12d, 4"),
        (0x2383162, "imul rsi, r12, 0x78"),
        (0x2383365, "lea rcx, [rax + 0xd0]"),
        (0x2383371, "lea rbp, [rax + 0x18]"),
        (0x2383385, "call 0x2390bf0"),
        (0x238338A, "mov rbp, rdx"),
        (0x238339F, "mov r15, qword ptr [rsp + 0x68]"),
        (0x23833A4, "cmp qword ptr [r15 + 0x1340], 0"),
        (0x23833AC, "je 0x23834b4"),
        (0x23833B2, "mov rbx, qword ptr [r15 + 0x1338]"),
        (0x23833D0, "lea rax, [r15 + 0x80]"),
        (0x23833D7, "add r15, 0x670"),
        (0x23833DE, "mov qword ptr [rsp + 0xa0], rbx"),
        (0x23833E6, "mov qword ptr [rsp + 0xa8], rax"),
        (0x23833EE, "mov qword ptr [rsp + 0xb0], r15"),
        (0x23833FE, "mov rsi, rbp"),
        (0x2383401, "lea rdx, [rsp + 0xa0]"),
        (0x2383409, "call qword ptr [rip->0x64e5098]"),
        (0x238340F, "cmp qword ptr [rsp + 0x190], 3"),
        (0x2383418, "je 0x2383494"),
        (0x23834E8, "mov word ptr [rsp + 0x110], 0x156"),
        (0x23834F2, "lea rdi, [rip->0x7d3212]"),
        (0x23834F9, "lea rcx, [rip->0x648c5f8]"),
        (0x2383500, "lea r8, [rip->0x648b990]"),
        (0x238350F, "mov esi, 0x2b"),
        (0x2383514, "call qword ptr [rip->0x64df6a0]"),
    ]),
    # per-vault summary builder (GOT 0x64e5098): copies, vault_equity / 1e6, creation millis
    0x2ED78C0: (0x2ED7B06, [
        (0x2ED78CE, "mov r13, rdx"),
        (0x2ED78D1, "mov r15, rsi"),
        (0x2ED78D4, "mov r14, rdi"),
        (0x2ED78D7, "movzx r12d, byte ptr [rsi + 0xb4]"),
        (0x2ED78DF, "mov rbx, qword ptr [rsi + 0x30]"),
        (0x2ED78E3, "test rbx, rbx"),
        (0x2ED78E8, "mov rbp, qword ptr [r15 + 0x28]"),
        (0x2ED7905, "mov rsi, rbp"),
        (0x2ED790B, "call qword ptr [rip->0x64df508]"),
        (0x2ED791C, "mov rdi, r15"),
        (0x2ED791F, "mov rsi, r13"),
        (0x2ED7922, "call qword ptr [rip->0x64e7920]"),
        (0x2ED7928, "mov r13, qword ptr [r15]"),
        (0x2ED792B, "cmp r13, 2"),
        (0x2ED7931, "cmp qword ptr [r15 + 0x18], 0"),
        (0x2ED7938, "mov rsi, qword ptr [r15 + 8]"),
        (0x2ED793F, "je 0x2ed7aca"),
        (0x2ED7945, "mov rdx, qword ptr [r15 + 0x10]"),
        (0x2ED794E, "mov rbp, rax"),
        (0x2ED7951, "call 0x2f0be20"),
        (0x2ED7956, "mov rax, rbp"),
        (0x2ED795B, "mov qword ptr [rsp + 8], 0"),
        (0x2ED7964, "mov qword ptr [rsp + 0x18], 0"),
        (0x2ED798B, "mov esi, dword ptr [r15 + 0x80]"),
        (0x2ED7992, "mov ecx, dword ptr [r15 + 0x84]"),
        (0x2ED7999, "mov edx, dword ptr [r15 + 0x88]"),
        (0x2ED79A0, "mov r9d, esi"),
        (0x2ED79A3, "sar r9d, 0xd"),
        (0x2ED79A7, "lea edi, [r9 - 1]"),
        (0x2ED79AB, "xor r8d, r8d"),
        (0x2ED79AE, "test r9d, r9d"),
        (0x2ED79B1, "jg 0x2ed79db"),
        (0x2ED79B3, "mov r8d, 1"),
        (0x2ED79B9, "sub r8d, r9d"),
        (0x2ED79BC, "imul r8, r8, 0x51eb851f"),
        (0x2ED79C3, "shr r8, 0x27"),
        (0x2ED79C7, "inc r8d"),
        (0x2ED79CA, "imul r9d, r8d, 0x190"),
        (0x2ED79D1, "add edi, r9d"),
        (0x2ED79D4, "imul r8d, r8d, 0xfffdc54f"),
        (0x2ED79DB, "shr esi, 4"),
        (0x2ED79DE, "and esi, 0x1ff"),
        (0x2ED79E4, "add esi, r8d"),
        (0x2ED79E7, "imul r8d, edi, 0x5b5"),
        (0x2ED79EE, "sar r8d, 2"),
        (0x2ED79F2, "movsxd rdi, edi"),
        (0x2ED79F5, "imul rdi, rdi, 0x51eb851f"),
        (0x2ED79FC, "mov r9, rdi"),
        (0x2ED79FF, "shr r9, 0x3f"),
        (0x2ED7A03, "sar rdi, 0x25"),
        (0x2ED7A07, "add edi, r9d"),
        (0x2ED7A0A, "sub esi, edi"),
        (0x2ED7A0C, "sar edi, 2"),
        (0x2ED7A0F, "add esi, r8d"),
        (0x2ED7A12, "add esi, edi"),
        (0x2ED7A14, "add esi, 0xfff506c5"),
        (0x2ED7A1A, "movsxd rsi, esi"),
        (0x2ED7A1D, "imul rsi, rsi, 0x15180"),
        (0x2ED7A24, "add rsi, rcx"),
        (0x2ED7A27, "mov ecx, edx"),
        (0x2ED7A29, "imul rcx, rcx, 0x431bde83"),
        (0x2ED7A30, "shr rcx, 0x32"),
        (0x2ED7A34, "imul rdx, rsi, 0x3e8"),
        (0x2ED7A3B, "add rdx, rcx"),
        (0x2ED7A3E, "xor ecx, ecx"),
        (0x2ED7A40, "test rdx, rdx"),
        (0x2ED7A43, "cmovg rcx, rdx"),
        (0x2ED7A47, "cvtsi2sd xmm0, rax"),
        (0x2ED7A4C, "divsd xmm0, qword ptr [rip->0x4599a0]"),
        (0x2ED7A54, "mov qword ptr [r14 + 0x20], rbx"),
        (0x2ED7A58, "mov rax, qword ptr [rsp]"),
        (0x2ED7A5C, "mov qword ptr [r14 + 0x28], rax"),
        (0x2ED7A60, "mov qword ptr [r14 + 0x30], rbx"),
        (0x2ED7A64, "movups xmm1, xmmword ptr [r15 + 0x8c]"),
        (0x2ED7A6C, "movups xmmword ptr [r14 + 0x48], xmm1"),
        (0x2ED7A71, "mov eax, dword ptr [r15 + 0x9c]"),
        (0x2ED7A78, "mov dword ptr [r14 + 0x58], eax"),
        (0x2ED7A7C, "movups xmm1, xmmword ptr [r15 + 0xa0]"),
        (0x2ED7A84, "movups xmmword ptr [r14 + 0x5c], xmm1"),
        (0x2ED7A89, "mov eax, dword ptr [r15 + 0xb0]"),
        (0x2ED7A90, "mov dword ptr [r14 + 0x6c], eax"),
        (0x2ED7A94, "movsd qword ptr [r14 + 0x38], xmm0"),
        (0x2ED7A9A, "mov byte ptr [r14 + 0x70], r12b"),
        (0x2ED7A9E, "mov qword ptr [r14], r13"),
        (0x2ED7AA1, "movaps xmm0, xmmword ptr [rsp + 0x20]"),
        (0x2ED7AA6, "movups xmmword ptr [r14 + 8], xmm0"),
        (0x2ED7AAB, "mov rax, qword ptr [rsp + 0x30]"),
        (0x2ED7AB0, "mov qword ptr [r14 + 0x18], rax"),
        (0x2ED7AB4, "mov qword ptr [r14 + 0x40], rcx"),
        (0x2ED7ACA, "lea rdi, [rip->0x6461750]"),
    ]),
    # LockId::track around the update payload (no output pointer)
    0x29D5AE0: (0x29D6484, [
        (0x29D5B58, "mov rdi, r13"),
        (0x29D5B6C, "jmp 0x2a5c2e0"),
        (0x29D62D0, "mov rdi, r13"),
        (0x29D62D3, "call 0x2a5c2e0"),
    ]),
    # small_vault_summaries_update payload: exclusive lock, drop old Vec, move the new one in
    0x2A5C2E0: (0x2A5C7E0, [
        (0x2A5C2EE, "mov r14, rdi"),
        (0x2A5C2F1, "mov rbx, qword ptr [rdi + 0x18]"),
        (0x2A5C31B, "lea rax, [rbx + 0x6a8]"),
        (0x2A5C327, "mov ecx, 8"),
        (0x2A5C32C, "xor eax, eax"),
        (0x2A5C32E, "lock cmpxchg qword ptr [rbx + 0x6a8], rcx"),
        (0x2A5C3CE, "lea rax, [rbx + 0x6a8]"),
        (0x2A5C3E1, "lock cmpxchg qword ptr [rbx + 0x6a8], rcx"),
        (0x2A5C486, "lea r12, [rbx + 0x6b0]"),
        (0x2A5C48D, "mov rdi, r12"),
        (0x2A5C490, "call 0x23297e0"),
        (0x2A5C495, "mov rax, qword ptr [r12]"),
        (0x2A5C49E, "mov rdi, qword ptr [rbx + 0x6b8]"),
        (0x2A5C4A5, "imul rsi, rax, 0x78"),
        (0x2A5C4B1, "mov rax, qword ptr [r14 + 0x10]"),
        (0x2A5C4B5, "mov qword ptr [r12 + 0x10], rax"),
        (0x2A5C4BA, "movupd xmm0, xmmword ptr [r14]"),
        (0x2A5C4BF, "movupd xmmword ptr [r12], xmm0"),
        (0x2A5C4C5, "xor ecx, ecx"),
        (0x2A5C4C7, "mov eax, 8"),
        (0x2A5C4CC, "mov rdi, qword ptr [rsp + 0x10]"),
        (0x2A5C4D1, "lock cmpxchg qword ptr [rdi], rcx"),
    ]),
    # LockId::track around the get_len payload
    0x29B8740: (0x29B90B2, [
        (0x29B87B5, "mov rdi, rsi"),
        (0x29B87CC, "jmp 0x2a42560"),
        (0x29B8F5D, "mov rdi, qword ptr [rsp + 0x70]"),
        (0x29B8F65, "call 0x2a42560"),
    ]),
    # small_vault_summaries_get_len payload: cached Vec length under the shared lock
    0x2A42560: (0x2A42A5C, [
        (0x2A42571, "mov rbx, rdi"),
        (0x2A4258F, "lea r13, [rbx + 0x6a8]"),
        (0x2A42632, "mov r14, qword ptr [rbx + 0x6c0]"),
        (0x2A42640, "lock xadd qword ptr [rbx + 0x6a8], rax"),
        (0x2A42710, "mov rax, qword ptr [rbx + 0x6c0]"),
        (0x2A4295F, "mov rax, r14"),
        (0x2A42970, "ret"),
    ]),
    # num_vaults boxed future poll (vtable 0x6442ed0 slot +0x18): Ready returns rdx = count
    0x297EC20: (0x297ED90, [
        (0x297EC2C, "movzx eax, byte ptr [rdi + 0x29]"),
        (0x297EC43, "mov r15, qword ptr [rbx + 0x20]"),
        (0x297EC4B, "mov r12, qword ptr [rbx + 0x10]"),
        (0x297EC4F, "mov r13, qword ptr [rbx + 0x18]"),
        (0x297EC6A, "mov qword ptr [rax], r15"),
        (0x297EC6D, "mov qword ptr [rax + 8], r12"),
        (0x297EC71, "mov qword ptr [rax + 0x10], r13"),
        (0x297EC75, "mov byte ptr [rax + 0x18], 0"),
        (0x297EC7C, "lea rax, [rip->0x6442c20]"),
        (0x297EC93, "call qword ptr [rax + 0x18]"),
        (0x297EC96, "test al, 1"),
        (0x297ECA5, "mov r14, rdx"),
        (0x297ECE9, "mov byte ptr [rbx + 0x29], 1"),
        (0x297ECED, "xor eax, eax"),
        (0x297ECEF, "mov rdx, r14"),
    ]),
    # inner num_vaults future poll (vtable 0x6442c20 slot +0x18)
    0x2979780: (0x29797F9, [
        (0x2979785, "movzx eax, byte ptr [rdi + 0x18]"),
        (0x2979790, "mov rax, qword ptr [rdi]"),
        (0x2979793, "mov rdi, qword ptr [rax]"),
        (0x2979796, "lea rsi, [rdi + 0x10]"),
        (0x297979A, "movups xmm0, xmmword ptr [rbx + 8]"),
        (0x29797A3, "mov qword ptr [rsp + 8], 0"),
        (0x29797AC, "add rdi, 0x140"),
        (0x29797B3, "lea r8, [rip->0x6442de0]"),
        (0x29797BA, "lea rdx, [rsp + 8]"),
        (0x29797BF, "xor ecx, ecx"),
        (0x29797C1, "call 0x29d7770"),
        (0x29797C6, "mov rdx, rax"),
        (0x29797C9, "mov byte ptr [rbx + 0x18], 1"),
        (0x29797CD, "xor eax, eax"),
    ]),
    # LockId::track around the num_vaults payload
    0x29D7770: (0x29D80E2, [
        (0x29D77E5, "mov rdi, rsi"),
        (0x29D77FC, "jmp 0x2a366a0"),
        (0x29D7F8D, "mov rdi, qword ptr [rsp + 0x70]"),
        (0x29D7F95, "call 0x2a366a0"),
    ]),
    # num_vaults payload: length of the same vault table under the state read lock
    0x2A366A0: (0x2A36BB2, [
        (0x2A366B1, "mov rbx, rdi"),
        (0x2A366CF, "lea r13, [rbx + 0x6a8]"),
        (0x2A36776, "mov rax, qword ptr [rbx + 0xb00]"),
        (0x2A3677D, "mov r14, qword ptr [rax + 0x15a0]"),
        (0x2A3678B, "lock xadd qword ptr [rbx + 0x6a8], rax"),
        (0x2A3685F, "mov rax, qword ptr [rbx + 0xb00]"),
        (0x2A36866, "mov rax, qword ptr [rax + 0x15a0]"),
        (0x2A36AB5, "mov rax, r14"),
        (0x2A36AC6, "ret"),
    ]),
    # wall clock: SystemTime (clock id 0) -> NaiveDateTime, as chrono Utc::now does
    0x1629690: (0x1629795, [
        (0x162969A, "mov rbx, rdi"),
        (0x162969D, "xor edi, edi"),
        (0x162969F, "call 0x5c842e0"),
        (0x16296AD, "mov qword ptr [rsp + 0x28], 0"),
        (0x16296B6, "mov dword ptr [rsp + 0x30], 0"),
        (0x16296CB, "call 0x5c84210"),
        (0x16296D9, "cmp dword ptr [rsp], 1"),
        (0x16296DD, "je 0x162975d"),
        (0x1629712, "add rax, -0x7ff506c5"),
        (0x162972A, "add edx, 0xaf93b"),
        (0x1629746, "mov dword ptr [rbx], eax"),
        (0x162974C, "mov dword ptr [rbx + 8], ebp"),
        (0x1629765, "lea rdi, [rip->0x46c5fb]"),
        (0x162977D, "mov esi, 0x1d"),
    ]),
    # node115-base time::unix_millis standalone body (RE-001-node115-foundation-utc-time): the inlined twin
    0x1567990: (0x1567A38, [
        (0x1567990, "mov edx, dword ptr [rdi]"),
        (0x1567992, "mov eax, dword ptr [rdi + 4]"),
        (0x1567995, "mov ecx, dword ptr [rdi + 8]"),
        (0x1567A04, "add edx, 0xfff506c5"),
        (0x1567A2E, "xor eax, eax"),
        (0x1567A30, "test rcx, rcx"),
        (0x1567A33, "cmovg rax, rcx"),
        (0x1567A37, "ret"),
    ]),
    # std Timespec::now(clock): clock_gettime through the GOT
    0x5C842E0: (0x5C843A9, [
        (0x5C842E9, "lea rsi, [rbp - 0x20]"),
        (0x5C842ED, "call qword ptr [rip->0x64e1248]"),
    ]),
}

STRINGS = {
    0x60172A: b"num_vaults",
    0x601734: b"small_vault_summaries_get_len",
    0x60170D: b"compute_small_vault_summaries",
    0x601751: b"small_vault_summaries_update",
    0x60176D: b"small_vault_summaries_get",
    0x46C5FB: b"system time before Unix epoch",
    0x432B83: b"info_server/src/abci_state_info_handler.rs",
    0x7D3212: b"called `Result::unwrap()` on an `Err` value",
}

BTREE_MAP_RS = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs"
# Panic Location records: (path, line, column).
LOCATION_RECORDS = {
    0x648B990: ("l1/src/dex_registry/clearinghouses.rs", 11, 29),  # builder-context unwrap in 0x2382fa0
    0x64304C0: (BTREE_MAP_RS, 306, 46),  # read clone: child-set root unwrap (0x294f163)
    0x6461750: (BTREE_MAP_RS, 306, 46),  # builder: child-set root unwrap (0x2ed7aca)
}

RELOCATIONS = {
    0x6442ED0: 0x29ECF10, 0x6442EE8: 0x297EC20,  # num_vaults boxed future: drop, poll
    0x64430F0: 0x29ECF10, 0x6443108: 0x297F560,  # compute boxed future: drop, poll
    0x6442C20: 0x29EC2E0, 0x6442C38: 0x2979780,  # inner num_vaults future: drop, poll
    0x6442AC0: 0x29EC2E0, 0x6442AD8: 0x2979C10,  # inner compute future: drop, poll
    0x64E5098: 0x2ED78C0,  # GOT: per-vault summary builder
    0x64E7920: 0x44AAD40,  # GOT: Vault::vault_equity (RE-007 vaults closure)
    0x64E0990: 0x1629690,  # GOT: wall clock -> NaiveDateTime
    0x64E1028: 0x1562120,  # GOT: flag-gated call in the get payload (effect unresolved)
    0x64DF6A0: 0x1680C30,  # GOT: unwrap-failed panic helper
    0x648C5F8: 0x44E0810,  # Err value vtable passed to the unwrap panic
    0x6441B08: 0x432B83, 0x6441B20: 0x432B83, 0x6441B38: 0x432B83, 0x6442DE0: 0x432B83,
}

QWORDS = {
    0x6442ED8: 0x30, 0x6442EE0: 8, 0x64430F8: 0x30, 0x6443100: 8,  # boxed stage size, align
    0x6442C28: 0x20, 0x6442C30: 8, 0x6442AC8: 0x20, 0x6442AD0: 8,  # inner future size, align
    0x6441B10: 0x2A, 0x6441B18: (46 << 32) | 602,  # get_len Location
    0x6441B28: 0x2A, 0x6441B30: (47 << 32) | 604,  # update Location
    0x6441B40: 0x2A, 0x6441B48: (43 << 32) | 611,  # get Location
    0x6442DE8: 0x2A, 0x6442DF0: (16 << 32) | 82,   # shared state-read Location
    0x4599A0: 0x412E848000000000,  # f64 1e6 (tvl divisor)
    0x459608: 0x4008000000000000,  # f64 3.0 (slow-lock threshold, not on the result path)
}

GLOB_DAT = {0x64E1248: "clock_gettime"}

# (table base, owning FDE start, index, expected target)
TABLES = [
    (0x60028C, 0x297F560, 0, 0x297F588),  # compute poll: initial state
    (0x60028C, 0x297F560, 3, 0x297F5D4),  # compute poll: resume after Pending
    (0x5FFF38, 0x2969340, 0, 0x296936B),  # request future: initial state copies the request
]

# Direct-reference census targets: E8/E9 rel32 sites and RIP-relative disp32 sites.
CENSUS_DIRECT = [0x2969340, 0x29BB680, 0x2A4A560, 0x235D840, 0x294EF80, 0x29B8740, 0x2A42560,
                 0x29D5AE0, 0x2A5C2E0, 0x29B1D20, 0x2A58040, 0x2382FA0, 0x2ED78C0]
CENSUS_GOT = [0x64E5098, 0x64E7920]


def check_identity(data):
    if len(data) != SIZE:
        raise AssertionError("target size %d != %d" % (len(data), SIZE))
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise AssertionError("target digest %s" % digest)


def s32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >> 31 else v


def s64(v):
    v &= MASK64
    return v - (1 << 64) if v >> 63 else v


def last_imm(t):
    return int(t.rsplit(", ", 1)[1], 0)


def mem(t, reg):
    """Signed displacement of the [reg +/- d] (or [reg]) operand in t."""
    m = re.search(r"\[%s(?: ([+-]) (0x[0-9a-f]+|\d+))?\]" % reg, t)
    if not m:
        raise AssertionError("no [%s ...] operand in %r" % (reg, t))
    if m.group(1) is None:
        return 0
    d = int(m.group(2), 0)
    return d if m.group(1) == "+" else -d


def target_of(t):
    m = re.match(r"(?:call|jmp|j[a-z]+) (0x[0-9a-f]+)$", t)
    if not m:
        raise AssertionError("no direct target in %r" % t)
    return int(m.group(1), 16)


def rip_of(t):
    m = re.search(r"\[rip->(0x[0-9a-f]+)\]", t)
    if not m:
        raise AssertionError("no RIP operand in %r" % t)
    return int(m.group(1), 16)


WIDTH = {"byte": 1, "dword": 4, "qword": 8, "xmmword": 16}
REG64 = {"ebp": "rbp", "bpl": "rbp", "ecx": "rcx", "eax": "rax", "r12d": "r12", "r12b": "r12"}


def width_of(t):
    m = re.search(r"\b(byte|dword|qword|xmmword) ptr", t)
    return WIDTH[m.group(1)]


GPR = {}
for _fam, _names in {"a": "rax eax ax al", "c": "rcx ecx cx cl", "d": "rdx edx dx dl", "b": "rbx ebx bx bl",
                     "sp": "rsp esp sp spl", "bp": "rbp ebp bp bpl", "si": "rsi esi si sil",
                     "di": "rdi edi di dil"}.items():
    for _w, _n in zip((8, 4, 2, 1), _names.split()):
        GPR[_n] = (_fam, _w)
for _i in range(8, 16):
    for _w, _suffix in ((8, ""), (4, "d"), (2, "w"), (1, "b")):
        GPR["r%d%s" % (_i, _suffix)] = ("r%d" % _i, _w)
GPR_RE = re.compile(r"\b(%s)\b" % "|".join(sorted(GPR, key=len, reverse=True)))


def canonical(decoded, start, stop, seed):
    """Instruction texts of [start, stop) with registers renamed by role and branch targets as window indices.

    seed maps the input register families (date, seconds, nanoseconds) to fixed names; every other register
    family is named by first appearance, so two windows compare equal only under one consistent renaming."""
    names = dict(seed)
    window = sorted(a for a in decoded if start <= a < stop)
    out = []
    for va in window:
        t = decoded[va]
        jm = re.match(r"(j\w+) (0x[0-9a-f]+)$", t)
        if jm:
            target = int(jm.group(2), 16)
            t = "%s @%s" % (jm.group(1), window.index(target) if target in window else "outside")

        def sub(mo):
            fam, width = GPR[mo.group(0)]
            return "%s:%d" % (names.setdefault(fam, "t%d" % len(names)), width)

        out.append(GPR_RE.sub(sub, t))
    return out


def emulate_creation_millis(c, ymdf, secs, frac):
    """0x2ed798b..0x2ed7a43 with the constants decoded from the target; returns (raw, stored)."""
    year = s32(ymdf) >> c["year_shift"]
    edi = s32(year - 1)
    r8 = 0
    if not year > 0:
        r8 = (1 - year) & 0xFFFFFFFF
        r8 = ((r8 * c["div400_mul"]) & MASK64) >> c["div400_shift"]
        r8 = (r8 + 1) & 0xFFFFFFFF
        edi = s32(edi + s32(r8 * c["years_per_cycle"]))
        r8 = s32(r8 * c["days_per_cycle"])
    ordinal = ((ymdf & 0xFFFFFFFF) >> c["ordinal_shift"]) & c["ordinal_mask"]
    esi = s32(ordinal + r8)
    quad = s32(edi * c["days_per_4y"]) >> c["days_per_4y_shift"]
    prod = s64(edi * c["div100_mul"])
    div100 = s32((prod >> c["div100_shift"]) + ((prod & MASK64) >> 63))
    esi = s32(esi - div100)
    esi = s32(esi + quad + (div100 >> 2))
    esi = s32(esi + c["epoch_days"])
    seconds = s64(esi * c["day_seconds"] + secs)
    raw = s64(seconds * c["millis"] + (((frac * c["div1e6_mul"]) & MASK64) >> c["div1e6_shift"]))
    return raw, raw if raw > 0 else 0


def reference_millis(year, ordinal, secs, frac):
    """Independent proleptic-Gregorian count (Python floor division), checked against datetime."""
    y = year - 1
    days = 365 * y + y // 4 - y // 100 + y // 400 + ordinal - 719_163
    return (days * 86_400 + secs) * 1000 + frac // 1_000_000


TIME_SAMPLES = [
    (1970, 1, 0, 0), (1970, 1, 0, 999_999), (1970, 1, 0, 1_000_000), (1969, 365, 86_399, 999_000_000),
    (2000, 60, 0, 0), (2024, 366, 86_399, 1_999_999_999), (2026, 350, 3_723, 123_456_789),
    (1, 1, 0, 0), (0, 1, 0, 0), (-1, 365, 43_200, 0), (-400, 1, 0, 0), (-401, 120, 5, 7),
    (9999, 365, 86_399, 999_999_999), (262_143, 365, 86_399, 999_999_999), (-262_144, 1, 0, 0),
]


def check_emulation(v, select_records):
    """Compare interpreter results with independent models of the claimed semantics."""
    for date, millis in v["unix_millis"]:
        if millis != max(reference_millis(*date), 0):
            raise AssertionError("emulated unix_millis %r -> %d" % (date, millis))
    for millis, cutoff in v["cutoff"]:
        if cutoff != max(millis - 7_200_000, 0):
            raise AssertionError("emulated cutoff %d -> %d" % (millis, cutoff))
    bits = lambda x: struct.unpack("<Q", struct.pack("<d", x))[0]  # noqa: E731
    for equity, millis, tvl_bits, created in v["builder"]:
        if bits(equity / 1e6) != tvl_bits or created != millis:
            raise AssertionError("emulated builder %d/%d -> %#x/%d" % (equity, millis, tvl_bits, created))
    # The vectors must tell division by 1e6 from multiplication by its reciprocal.
    if all(bits(equity * (1 / 1e6)) == tvl_bits for equity, _, tvl_bits, _ in v["builder"]):
        raise AssertionError("builder vectors do not separate / 1e6 from * (1 / 1e6)")
    for kind, leader_hex, cutoff, chosen in v["select"]:
        leader = bytes.fromhex(leader_hex)
        if kind == "some":
            want = [i for i, r in enumerate(select_records) if r["leader"] == leader]
        else:
            want = [i for i, r in enumerate(select_records) if r["create_time_millis"] >= cutoff]
        if chosen != want:
            raise AssertionError("emulated selection %s %s %d -> %r" % (kind, leader_hex, cutoff, chosen))
    if v["select_empty_cache"] != [[], []]:
        raise AssertionError("emulated empty cache")


def derive(img, census=True, emulated=True):
    """Re-derive every observation; raises AssertionError on the first mismatch."""
    functions, decoded_all = {}, {}
    for start, (end, claims) in FUNCTIONS.items():
        got_end, decoded = decode_fde(img, start)
        if got_end != end:
            raise AssertionError("FDE %#x ends at %#x, expected %#x" % (start, got_end, end))
        for va, want in claims:
            got = decoded.get(va)
            if got != want:
                raise AssertionError("%#x: decoded %r, expected %r" % (va, got, want))
        decoded_all.update(decoded)
        functions["%#x" % start] = {"end": "%#x" % end, "bytes": end - start,
                                     "sha256": hashlib.sha256(img.read(start, end - start)).hexdigest(),
                                     "checked_instructions": len(claims)}
    for va, want in STRINGS.items():
        if img.read(va, len(want)) != want:
            raise AssertionError("string at %#x" % va)
    for slot, target in RELOCATIONS.items():
        if img.relative.get(slot) != target:
            raise AssertionError("RELATIVE %#x -> %r, expected %#x" % (slot, img.relative.get(slot), target))
    for va, want in QWORDS.items():
        if img.u64(va) != want:
            raise AssertionError("qword at %#x" % va)
    panic_locations = {}
    for rec, (path, line, column) in LOCATION_RECORDS.items():
        ptr, size, lc = img.relative.get(rec), img.u64(rec + 8), img.u64(rec + 16)
        if ptr is None or img.read(ptr, size) != path.encode() or (lc & 0xFFFFFFFF, lc >> 32) != (line, column):
            raise AssertionError("Location %#x" % rec)
        panic_locations["%#x" % rec] = "%s:%d:%d" % (path, line, column)
    for slot, name in GLOB_DAT.items():
        if img.glob_dat.get(slot) != name:
            raise AssertionError("GLOB_DAT %#x -> %r" % (slot, img.glob_dat.get(slot)))
    for base, owner, index, target in TABLES:
        lo, hi = img.fde(owner)
        got = img.table_target(base, index)
        if got != target or not lo <= got < hi:
            raise AssertionError("table %#x[%d] -> %#x" % (base, index, got))

    T = decoded_all.__getitem__

    # 1. Operation labels: (lea of the text, length immediate) pairs in the request future.
    label_sites = {"num_vaults": (0x2969387, 0x2969393),
                   "small_vault_summaries_get_len": (0x296947F, 0x296948B),
                   "compute_small_vault_summaries": (0x29694D6, 0x29694E2),
                   "small_vault_summaries_update": (0x29695D5, 0x29695E1),
                   "small_vault_summaries_get": (0x29696EB, 0x29696F7)}
    labels = {}
    for name, (lea, length) in label_sites.items():
        va, n = rip_of(T(lea)), last_imm(T(length))
        if img.read(va, n).decode() != name:
            raise AssertionError("label %s" % name)
        labels[name] = {"va": "%#x" % va, "len": n}

    # 2. Stage chains, recovered from vtables, relocations and direct call targets.
    def boxed(vtable_site, inner_site, track_site):
        vt = rip_of(T(vtable_site))
        poll = img.relative[vt + 0x18]
        inner_vt = rip_of(T(inner_site))
        inner_poll = img.relative[inner_vt + 0x18]
        track = target_of(T(track_site))
        return {"vtable": "%#x" % vt, "size": img.u64(vt + 8), "poll": "%#x" % poll,
                "inner_vtable": "%#x" % inner_vt, "inner_size": img.u64(inner_vt + 8),
                "inner_poll": "%#x" % inner_poll, "lock_track": "%#x" % track}

    def payload(track, sites):
        targets = {target_of(T(s)) for s in sites}
        if len(targets) != 1:
            raise AssertionError("LockId::track %#x reaches %r" % (track, targets))
        return "%#x" % targets.pop()

    stages = {
        "num_vaults": boxed(0x29693D5, 0x297EC7C, 0x29797C1),
        "compute_small_vault_summaries": boxed(0x2969524, 0x297F5C4, 0x2979C5C),
        "small_vault_summaries_get_len": {"lock_track": "%#x" % target_of(T(0x29694AF))},
        "small_vault_summaries_update": {"lock_track": "%#x" % target_of(T(0x2969610))},
        "small_vault_summaries_get": {"lock_track": "%#x" % target_of(T(0x296973E))},
    }
    stages["num_vaults"]["payload"] = payload(0x29D7770, [0x29D77FC, 0x29D7F95])
    stages["compute_small_vault_summaries"]["payload"] = payload(0x29B1D20, [0x29B1D99, 0x29B25A2])
    stages["small_vault_summaries_get_len"]["payload"] = payload(0x29B8740, [0x29B87CC, 0x29B8F65])
    stages["small_vault_summaries_update"]["payload"] = payload(0x29D5AE0, [0x29D5B6C, 0x29D62D3])
    stages["small_vault_summaries_get"]["payload"] = payload(0x29BB680, [0x29BB6FA, 0x29BBE9E])
    expect = {"num_vaults": ("0x297ec20", "0x2979780", "0x29d7770", "0x2a366a0"),
              "compute_small_vault_summaries": ("0x297f560", "0x2979c10", "0x29b1d20", "0x2a58040")}
    for name, (poll, inner, track, pay) in expect.items():
        s = stages[name]
        if (s["poll"], s["inner_poll"], s["lock_track"], s["payload"]) != (poll, inner, track, pay):
            raise AssertionError("stage chain %s: %r" % (name, s))
    for name, (track, pay) in {"small_vault_summaries_get_len": ("0x29b8740", "0x2a42560"),
                               "small_vault_summaries_update": ("0x29d5ae0", "0x2a5c2e0"),
                               "small_vault_summaries_get": ("0x29bb680", "0x2a4a560")}.items():
        if (stages[name]["lock_track"], stages[name]["payload"]) != (track, pay):
            raise AssertionError("stage chain %s" % name)
    # Binding correction: the 0x297f560 poll slot belongs to the compute stage's boxed future.
    poll_owner = [n for n, s in stages.items() if s.get("poll") == "0x297f560"]
    if poll_owner != ["compute_small_vault_summaries"]:
        raise AssertionError("0x297f560 owner %r" % poll_owner)

    # 3. Cache layout relative to the owner and to the cache object.
    owner_to_cache = {mem(T(0x29696E0), "rsi"), mem(T(0x2969478), "rdi"), mem(T(0x29695CE), "rdi")}
    owner_to_lock_id = {last_imm(T(0x2969709)), last_imm(T(0x296949C)), last_imm(T(0x29695F3))}
    if len(owner_to_cache) != 1 or len(owner_to_lock_id) != 1:
        raise AssertionError("cache/lock-id offsets disagree")
    owner_to_cache, owner_to_lock_id = owner_to_cache.pop(), owner_to_lock_id.pop()
    lock_word = {mem(T(0x2A4A5C1), "r14"), mem(T(0x2A4258F), "rbx"), mem(T(0x2A5C31B), "rbx"),
                 mem(T(0x2A4A6E0), "r14")}
    if len(lock_word) != 1:
        raise AssertionError("cache lock word offsets disagree")
    lock_word = lock_word.pop()
    vec_cap = mem(T(0x2A5C486), "rbx")
    vec_ptr = {mem(T(0x2A4A67A), "r14"), mem(T(0x2A5C49E), "rbx")}
    vec_len = {mem(T(0x2A4A681), "r14"), mem(T(0x2A42632), "rbx"), mem(T(0x2A42710), "rbx")}
    stride = {last_imm(T(0x2A4A681)), last_imm(T(0x2A5C4A5)), last_imm(T(0x235D968))}
    if len(vec_ptr) != 1 or len(vec_len) != 1 or len(stride) != 1:
        raise AssertionError("cache Vec offsets disagree")
    vec_ptr, vec_len, stride = vec_ptr.pop(), vec_len.pop(), stride.pop()
    if (vec_ptr, vec_len) != (vec_cap + 8, vec_cap + 16) or vec_cap != lock_word + 8:
        raise AssertionError("cache Vec is not (cap, ptr, len) right after the lock word")
    state_lock_id = mem(T(0x2979C41).replace("add rsi, ", "[rsi + ") + "]", "rsi") - mem(T(0x2979C2B), "rsi")
    num_lock_id = mem(T(0x29797AC).replace("add rdi, ", "[rdi + ") + "]", "rdi") - mem(T(0x2979796), "rdi")
    if not owner_to_lock_id - owner_to_cache == state_lock_id == num_lock_id:
        raise AssertionError("LockId is not at one offset inside the locked object")
    reader = mem(T(0x2A4A5F4), "rax")
    release = (last_imm(T(0x2A4A6D9)) ^ MASK64) + 1
    writer = last_imm(T(0x2A5C327))
    if (reader, release, writer, last_imm(T(0x2A5C4C7))) != (0x10, 0x10, 8, 8):
        raise AssertionError("lock word protocol")
    cache = {"owner_to_cache": owner_to_cache, "owner_to_lock_id": owner_to_lock_id,
             "lock_id_in_locked_object": state_lock_id, "rwlock_state": lock_word,
             "reader_increment": reader, "writer_bit": writer,
             "release_slow_mask": "%#x" % last_imm(T(0x2A4A6EC)), "release_slow_value": last_imm(T(0x2A4A6F0)),
             "vec_cap": vec_cap, "vec_ptr": vec_ptr, "vec_len": vec_len, "record_size": stride}

    # 4. Read filter (0x294ef80) and the request bytes it reads.
    req_src, req_dst = mem(T(0x2969372), "rbx"), mem(T(0x2969376), "rbx")
    req_len = mem(T(0x296937E), "rbx") + 8 - req_dst
    if (mem(T(0x296937A), "rbx") - req_src, mem(T(0x296937E), "rbx") - req_dst) != (0xD, 0xD):
        raise AssertionError("request copy halves")
    if mem(T(0x29696E7), "rbx") != req_dst or mem(T(0x294EFCC), "rcx") + 8 != req_len:
        raise AssertionError("request record passed to the filter")
    leader_off = last_imm(T(0x294EFA9))
    creation_off = leader_off + mem(T(0x294EFB0), "r12")
    some_tag = last_imm(T(0x294EFDE))
    lanes = (mem(T(0x294EFEA), "rsp"), mem(T(0x294EFFB), "rsp"))
    leader_bytes = 16 + 4
    if (lanes, mem(T(0x294EFF4), "r12"), last_imm(T(0x294F00E))) != ((1, 0x11), 0x10, 0xFFFF):
        raise AssertionError("leader compare lanes")
    accept, skip, cutoff_cmp = 0x294F017, 0x294EFB7, 0x294EFB0
    cfg = (target_of(T(0x294EFE2)), T(0x294EFB5).split()[0], target_of(T(0x294EFB5)),
           target_of(T(0x294F015)))
    if cfg != (cutoff_cmp, "jae", accept, skip):
        raise AssertionError("filter control flow %r" % (cfg,))
    none_tag = last_imm(T(0x294F061))
    if none_tag != 3 or last_imm(T(0x235D866)) != 3 or last_imm(T(0x235DA15)) != 3:
        raise AssertionError("Option<record> None tag")
    first_alloc, first_cap = last_imm(T(0x235D8BE)), last_imm(T(0x235D938))
    if first_alloc != first_cap * stride:
        raise AssertionError("first allocation is not capacity * stride")
    read_filter = {"request_offset_in_future": req_src, "request_copy_offset": req_dst,
                   "request_bytes": req_len, "leader_some_tag": some_tag,
                   "leader_request_bytes": "%d..%d" % (lanes[0], lanes[0] + leader_bytes),
                   "leader_record_offset": leader_off, "leader_bytes": leader_bytes,
                   "creation_record_offset": creation_off, "creation_compare": "unsigned_ge",
                   "leader_match_skips_cutoff": True, "none_tag": none_tag,
                   "initial_capacity": first_cap, "empty_vec": [0, 8, 0]}

    # 5. Clone map of the read path: record-to-record copies at the same offsets.
    base = leader_off  # r12 = record + leader_off throughout the accept block

    def flow(load, store, src_reg, dst_reg):
        lt, st = T(load), T(store)
        dst_op = lt.split(" ", 1)[1].split(",")[0].strip()
        src_op = st.rsplit(", ", 1)[1].strip()
        if REG64.get(src_op, src_op) != REG64.get(dst_op, dst_op):
            raise AssertionError("register flow %r -> %r" % (lt, st))
        return base + mem(lt, src_reg) if src_reg == "r12" else mem(lt, src_reg), mem(st, dst_reg), width_of(st)

    clone = []
    for field, load, store in [("relationship tag", 0x294F080, 0x294F126), ("tvl", 0x294F073, 0x294F144),
                               ("createTimeMillis", 0x294F0F0, 0x294F149),
                               ("vaultAddress[0..16]", 0x294F101, 0x294F107),
                               ("vaultAddress[16..20]", 0x294F10B, 0x294F110),
                               ("leader[0..16]", 0x294F113, 0x294F119), ("leader[16..20]", 0x294F11E, 0x294F123),
                               ("isClosed", 0x294F07A, 0x294F14D), ("name len -> cap", 0x294F01F, 0x294F0F5),
                               ("name len -> len", 0x294F01F, 0x294F0FD)]:
        src, dst, width = flow(load, store, "r12", "rdi")
        clone.append({"field": field, "src": src, "dst": dst, "bytes": width})
    for c in clone:
        if c["field"].startswith("name len"):
            if c["src"] != 0x30:
                raise AssertionError("name length source")
        elif c["src"] != c["dst"]:
            raise AssertionError("read clone moves %s" % c["field"])
    name_ptr_src = base + mem(T(0x294F02C), "r12")
    if (name_ptr_src, mem(T(0x294F0F9), "rdi")) != (0x28, 0x28):
        raise AssertionError("name pointer copy")
    rel_payload = [base + mem(T(v), "r12") for v in (0x294F099, 0x294F0AA, 0x294F08B)]
    if rel_payload != [0x08, 0x10, 0x18] or last_imm(T(0x294F085)) != 2:
        raise AssertionError("relationship payload clone")

    # 6. Compute path: map entries and the per-vault builder.
    entry = {last_imm(T(0x2A58318)), mem(T(0x2382FEB), "rax"), mem(T(0x2383365), "rax")}
    value = {mem(T(0x2382FF5), "rax"), mem(T(0x2383371), "rax")}
    if len(entry) != 1 or len(value) != 1:
        raise AssertionError("map entry geometry")
    table_ptr = {mem(T(0x2A58136), "r14"), mem(T(0x2A36776), "rbx"), mem(T(0x2A3685F), "rbx")}
    table_len = {mem(T(0x2A58292), "rax"), mem(T(0x2A58165), "rax"), mem(T(0x2A3677D), "rax"),
                 mem(T(0x2A36866), "rax")}
    if len(table_ptr) != 1 or len(table_len) != 1:
        raise AssertionError("num_vaults and compute read different tables")
    ctx = [mem(T(0x2383033), "r12"), mem(T(0x2383052), "r12"),
           mem(T(0x238305A).replace("add r12, ", "[r12 + ") + "]", "r12")]
    if ctx != [mem(T(0x23833B2), "r15"), mem(T(0x23833D0), "r15"),
               mem(T(0x23833D7).replace("add r15, ", "[r15 + ") + "]", "r15")]:
        raise AssertionError("builder context differs between first and later entries")
    if mem(T(0x2383020), "r14") != mem(T(0x2A5836D), "rsp") - mem(T(0x2A58377), "rsp"):
        raise AssertionError("builder context base is not the vault table owner")
    builder = rip_of(T(0x238308C))
    if (builder, rip_of(T(0x2383409)), img.relative[builder]) != (0x64E5098, 0x64E5098, 0x2ED78C0):
        raise AssertionError("summary builder binding")
    compute = {"state_table_pointer": table_ptr.pop(), "table_len": table_len.pop(),
               "table_niche_word": mem(T(0x2A5813D), "rax"), "entry_size": entry.pop(),
               "value_offset_in_entry": value.pop(),
               "builder_context": ["[owner + %#x]" % ctx[0], "owner + %#x" % ctx[1], "owner + %#x" % ctx[2]],
               "builder_context_guard": "%#x" % mem(T(0x2383024), "r12"), "guard_error_tag": "%#x" % last_imm(
                   T(0x238303B)), "builder_got": "%#x" % builder, "builder": "0x2ed78c0"}

    def bflow(load, store, src_reg):
        src, dst, width = flow(load, store, src_reg, "r14")
        return {"src": src, "dst": dst, "bytes": width}

    if mem(T(0x2ED78D7), "rsi") != 0xB4 or T(0x2ED78D1) != "mov r15, rsi":
        raise AssertionError("isClosed source")
    sources = [
        dict(field="relationship tag", **bflow(0x2ED7928, 0x2ED7A9E, "r15")),
        dict(field="name len -> cap", **bflow(0x2ED78DF, 0x2ED7A54, "rsi")),
        dict(field="name len -> len", **bflow(0x2ED78DF, 0x2ED7A60, "rsi")),
        dict(field="vaultAddress[0..16]", **bflow(0x2ED7A64, 0x2ED7A6C, "r15")),
        dict(field="vaultAddress[16..20]", **bflow(0x2ED7A71, 0x2ED7A78, "r15")),
        dict(field="leader[0..16]", **bflow(0x2ED7A7C, 0x2ED7A84, "r15")),
        dict(field="leader[16..20]", **bflow(0x2ED7A89, 0x2ED7A90, "r15")),
        dict(field="isClosed", **bflow(0x2ED78D7, 0x2ED7A9A, "rsi")),
    ]
    equity_got = rip_of(T(0x2ED7922))
    divisor = struct.unpack("<d", img.read(rip_of(T(0x2ED7A4C)), 8))[0]
    if (img.relative[equity_got], T(0x2ED791C), T(0x2ED791F), mem(T(0x2ED7A94), "r14")) != (
            0x44AAD40, "mov rdi, r15", "mov rsi, r13", 0x38):
        raise AssertionError("tvl source")
    if T(0x2ED794E) != "mov rbp, rax" or T(0x2ED7956) != "mov rax, rbp" or T(0x2ED7A47) != "cvtsi2sd xmm0, rax":
        raise AssertionError("vault_equity result does not reach the conversion")
    sources.append({"field": "tvl", "src": "vault_equity(value, context) as f64 / %r" % divisor,
                    "dst": 0x38, "bytes": 8})
    time_fields = [mem(T(v), "r15") for v in (0x2ED798B, 0x2ED7992, 0x2ED7999)]
    sources.append({"field": "createTimeMillis", "src": "max(timestamp_millis(value + %#x), 0)" % time_fields[0],
                    "dst": mem(T(0x2ED7AB4), "r14"), "bytes": 8})
    if [s["dst"] for s in sources] != [0x00, 0x20, 0x30, 0x48, 0x58, 0x5C, 0x6C, 0x70, 0x38, 0x40]:
        raise AssertionError("builder destinations")
    if mem(T(0x2ED78E8), "r15") != 0x28 or mem(T(0x2ED7A5C), "r14") != 0x28:
        raise AssertionError("builder name pointer")

    # 7. createTimeMillis arithmetic: emulate with decoded constants, compare with a reference.
    c = {"year_shift": last_imm(T(0x2ED79A3)), "div400_mul": last_imm(T(0x2ED79BC)),
         "div400_shift": last_imm(T(0x2ED79C3)), "years_per_cycle": last_imm(T(0x2ED79CA)),
         "days_per_cycle": last_imm(T(0x2ED79D4)), "ordinal_shift": last_imm(T(0x2ED79DB)),
         "ordinal_mask": last_imm(T(0x2ED79DE)), "days_per_4y": last_imm(T(0x2ED79E7)),
         "days_per_4y_shift": last_imm(T(0x2ED79EE)), "div100_mul": last_imm(T(0x2ED79F5)),
         "div100_shift": last_imm(T(0x2ED7A03)), "epoch_days": s32(last_imm(T(0x2ED7A14))),
         "day_seconds": last_imm(T(0x2ED7A1D)), "div1e6_mul": last_imm(T(0x2ED7A29)),
         "div1e6_shift": last_imm(T(0x2ED7A30)), "millis": last_imm(T(0x2ED7A34))}
    import datetime
    epoch = datetime.datetime(1970, 1, 1)
    checked = []
    for year, ordinal, secs, frac in TIME_SAMPLES:
        ymdf = ((year << 13) | (ordinal << 4) | 0xF) & 0xFFFFFFFF  # chrono flags bits are ignored
        raw, stored = emulate_creation_millis(c, ymdf, secs, frac)
        want = reference_millis(year, ordinal, secs, frac)
        if 1 <= year <= 9999:
            dt = datetime.datetime(year, 1, 1) + datetime.timedelta(days=ordinal - 1, seconds=secs)
            if want != (dt - epoch) // datetime.timedelta(milliseconds=1) + frac // 1_000_000:
                raise AssertionError("reference disagrees with datetime for %r" % ((year, ordinal),))
        if raw != want or stored != max(want, 0):
            raise AssertionError("creation millis %r: %d/%d != %d" % ((year, ordinal, secs, frac), raw, stored, want))
        checked.append([year, ordinal, secs, frac, stored])

    # 8. Cutoff passed to the get payload and the clock that feeds it.
    window = last_imm(T(0x29696C8))
    if (T(0x29696C4).split()[0], T(0x29696CF).split()[0], mem(T(0x2969719), "rsp"),
            mem(T(0x29696D3), "rsp")) != ("cmovle", "cmovb", 0x58, 0x58):
        raise AssertionError("cutoff clamp")
    clock = {"got": "0x64e0990", "function": "0x1629690", "clock_id": 0 if T(0x162969D) == "xor edi, edi" else None,
             "clock_gettime_slot": "%#x" % rip_of(T(0x5C842ED)),
             "symbol": img.glob_dat[rip_of(T(0x5C842ED))],
             "expect_message": img.read(rip_of(T(0x1629765)), last_imm(T(0x162977D))).decode(),
             "unix_epoch_days": s32(last_imm(T(0x162972A)))}
    if clock["clock_id"] != 0 or clock["unix_epoch_days"] != 719_163:
        raise AssertionError("wall clock")

    # 9. Refresh rule: count equality skips compute/update; the update stores the compute Vec.
    refresh = {"compare": T(0x29694B4), "equal_target": "%#x" % target_of(T(0x29694B7)),
               "count_register_from_num_vaults_ready": T(0x296942D),
               "update_env": {"vec_from_compute": [mem(T(0x29695BD), "rsp"), mem(T(0x29695B3), "rsp")],
                              "cache": mem(T(0x29695FA), "rsp")},
               "update_payload_cache_field": mem(T(0x2A5C2F1), "rdi")}
    if refresh["equal_target"] != "0x2969615" or refresh["update_env"]["cache"] != refresh[
            "update_payload_cache_field"]:
        raise AssertionError("refresh rule")

    # 10. The standalone unix_millis body and both inlined copies are one sequence under register renaming.
    a = canonical(decoded_all, 0x1567998, 0x1567A37, {"d": "D", "a": "S", "c": "F"})
    b = canonical(decoded_all, 0x2ED79A0, 0x2ED7A47, {"si": "D", "c": "S", "d": "F"})
    h = canonical(decoded_all, 0x2969629, 0x29696BF, {"d": "D", "a": "S", "c": "F"})
    if a != b or h != a[:len(h)] or len(a) - len(h) != 3:
        raise AssertionError("inlined unix_millis sequences differ")
    if (T(0x29696BF), T(0x29696C1), T(0x29696C4)) != ("xor eax, eax", "test rcx, rcx", "cmovle rcx, rax"):
        raise AssertionError("handler clamp")
    loads = [(mem(T(x), r), T(x).split()[1].rstrip(",")) for x, r in ((0x1567990, "rdi"), (0x1567992, "rdi"),
                                                                         (0x1567995, "rdi"))]
    if loads != [(0, "edx"), (4, "eax"), (8, "ecx")] or [mem(T(x), "rsp") for x in (0x296961E, 0x2969621,
                                                                                      0x2969625)] != [0, 4, 8]:
        raise AssertionError("unix_millis input loads")
    inline_unix_millis = {"standalone": "0x1567998..0x1567a37", "builder": "0x2ed79a0..0x2ed7a47",
                          "handler": "0x2969629..0x29696bf, then cmovle max(0)", "instructions": len(a),
                          "seeds": "date, seconds, nanoseconds registers"}

    locations = {}
    for name, rec in {"get_len": 0x6441B08, "update": 0x6441B20, "get": 0x6441B38, "state_read": 0x6442DE0}.items():
        lc = img.u64(rec + 16)
        locations[name] = {"record": "%#x" % rec, "line": lc & 0xFFFFFFFF, "column": lc >> 32}

    records = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256, "size": SIZE},
        "coordinate_system": "linked ELF virtual addresses; FDE extents are half-open",
        "functions": functions,
        "strings": {"%#x" % va: s.decode() for va, s in STRINGS.items()},
        "relative_relocations": {"%#x" % s: "%#x" % t for s, t in RELOCATIONS.items()},
        "derived": {
            "labels": labels,
            "stages": stages,
            "compute_poll_binding": {"poll": "0x297f560", "vtable_slot": "0x6443108",
                                     "stage": poll_owner[0], "built_at": "0x2969524"},
            "locations": locations,
            "cache": cache,
            "read_filter": read_filter,
            "read_clone": clone,
            "compute": compute,
            "summary_sources": sources,
            "tvl_divisor": divisor,
            "creation_time_fields": {"date": time_fields[0], "secs": time_fields[1], "frac": time_fields[2]},
            "creation_millis_constants": c,
            "creation_millis_samples": checked,
            "window_millis": window,
            "cutoff_rule": "max(now_millis, 0) saturating_sub window_millis",
            "clock": clock,
            "refresh": refresh,
            "inline_unix_millis": inline_unix_millis,
            "panic_locations": panic_locations,
        },
    }
    if emulated:
        import emulate

        v = emulate.vectors(emulate.X.Image(bytes(img.data)))
        check_emulation(v, emulate.SELECT_RECORDS)
        records["derived"]["emulation"] = {
            "interpreter": "tools/x86_115.py",
            "stubs": {"alloc": "0x64df480 -> 0x6355830 bump arena", "memcpy": "0x64df508 GLOB_DAT",
                      "vault_equity": "0x64e7920 -> 0x44aad40 returns the case equity; args checked",
                      "subtree_clone": "0x245e760 / 0x2f0be20 write a marked root, the height and 0x77",
                      "grow": "0x231e050 doubles capacity (layout 8, 0x78 checked)",
                      "unwrap": "0x64df830 -> 0x1680c10 raises"},
            "unix_millis": v["unix_millis"],
            "cutoff_vectors": ["%d %d" % tuple(r) for r in v["cutoff"]],
            "builder_vectors": ["%d %d %016x %d" % tuple(r) for r in v["builder"]],
            "select_records": ["%s %d" % (r["leader"].hex(), r["create_time_millis"]) for r in emulate.SELECT_RECORDS],
            "select_vectors": ["%s %s %d :%s" % (k, hx, c, "".join(" %d" % i for i in chosen))
                               for k, hx, c, chosen in v["select"]],
            "select_empty_cache": v["select_empty_cache"],
        }
    if census:
        records["derived"]["reference_census"] = reference_census(img)
    return records


def reference_census(img):
    """E8/E9 rel32 and RIP-relative disp32 references to the listed entries, instruction-checked."""
    import numpy as np

    _, addr, off, size = img.sections[".text"]
    buf = np.frombuffer(img.data, dtype=np.uint8, count=size, offset=off)
    disp = (buf[:-4].astype(np.int64) | (buf[1:-3].astype(np.int64) << 8)
            | (buf[2:-2].astype(np.int64) << 16) | (buf[3:-1].astype(np.int64) << 24))
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    nxt = np.arange(len(disp), dtype=np.int64) + addr + 4
    out = {}
    for t in CENSUS_DIRECT + CENSUS_GOT:
        sites = []
        for p in (nxt[(nxt + disp) == t] - 4).tolist():
            try:
                lo, hi = img.fde(p)
            except AssertionError:
                sites.append("%#x outside every FDE" % p)
                continue
            for ins in _MD.disasm(img.read(lo, hi - lo), lo):
                if ins.address + ins.size == p + 4:
                    t_ = text(ins)
                    if t_.endswith(" %#x" % t) or ("[rip->%#x]" % t) in t_:
                        sites.append("%#x %s" % (ins.address, t_))
                    break
                if ins.address >= p:
                    break
        out["%#x" % t] = sites
    for t in CENSUS_DIRECT:
        slots = sorted("%#x" % s for s, a in img.relative.items() if a == t)
        if slots:
            out["%#x RELATIVE" % t] = slots
    return out


# Negative controls: real-byte corruptions that must each be rejected.
# (name, [(VA, original hex, replacement hex)]) or (name, ("reloc", slot, addend)) or ("data", VA, bytes)
CONTROLS = [
    ("leader record offset 0x5c -> 0x5d", [(0x294EFA9, "4983c45c", "4983c45d")]),
    ("creation compare jae -> jb", [(0x294EFB5, "7360", "7260")]),
    ("Some tag 1 -> 0", [(0x294EFDE, "803c2401", "803c2400")]),
    ("leader compare mask 0xffff -> 0xfffe", [(0x294F00E, "4181f8ffff0000", "4181f8feff0000")]),
    ("creation field displacement -0x1c -> -0x1b", [(0x294EFB0, "49395424e4", "49395424e5")]),
    ("isClosed clone source +0x14 -> +0x15", [(0x294F07A, "410fb66c2414", "410fb66c2415")]),
    ("cached record stride 0x78 -> 0x70", [(0x2A4A681, "496b8ec006000078", "496b8ec006000070")]),
    ("cache lock word 0x6a8 -> 0x6b0", [(0x2A4A5C1, "498daea8060000", "498daeb0060000")]),
    ("collector first allocation 0x1e0 -> 0x1e8", [(0x235D8BE, "bfe0010000", "bfe8010000")]),
    ("tvl divisor 1e6 -> 1e5", ("data", 0x4599A0, struct.pack("<d", 1e5))),
    ("summary builder GOT relocation +1", ("reloc", 0x64E5098, 0x2ED78C1)),
    ("vault_equity GOT relocation -> vault_amount", ("reloc", 0x64E7920, 0x44A9430)),
    ("compute poll slot -> num_vaults poll", ("reloc", 0x6443108, 0x297EC20)),
    ("creation window 0x6ddd00 -> 0x6ddd01", [(0x29696C8, "4881e900dd6d00", "4881e901dd6d00")]),
    ("createTimeMillis clamp cmovg -> cmovl", [(0x2ED7A43, "480f4fca", "480f4cca")]),
    ("days per 400 years -146097 -> -146096", [(0x2ED79D4, "4569c04fc5fdff", "4569c050c5fdff")]),
    ("unix epoch day -719163 -> -719162", [(0x2ED7A14, "81c6c506f5ff", "81c6c606f5ff")]),
    ("vaultAddress source +0x8c -> +0x8d", [(0x2ED7A64, "410f108f8c000000", "410f108f8d000000")]),
    ("leader source +0xa0 -> +0xa1", [(0x2ED7A7C, "410f108fa0000000", "410f108fa1000000")]),
    ("isClosed source +0xb4 -> +0xb5", [(0x2ED78D7, "440fb6a6b4000000", "440fb6a6b5000000")]),
    ("update store base 0x6b0 -> 0x6b8", [(0x2A5C486, "4c8da3b0060000", "4c8da3b8060000")]),
    ("num_vaults length 0x15a0 -> 0x1598", [(0x2A3677D, "4c8bb0a0150000", "4c8bb098150000")]),
    ("get label length 0x19 -> 0x18", [(0x29696F7, "48c744244819000000", "48c744244818000000")]),
    ("wall clock id xor edi, edi -> xor edi, edx", [(0x162969D, "31ff", "31d7")]),
    ("get label text 'summaries_get' -> 'summaries_gat'", ("data", 0x60176D + 23, b"a")),
    ("builder-context unwrap Location line 11 -> 12", ("data", 0x648B9A0, b"\x0c")),
]


def apply_control(data, img, spec):
    """Mutate the bytearray in place; return a list of (offset, original bytes) for restoration."""
    saved = []

    def put(va, new):
        o = img.offset(va)
        saved.append((o, bytes(data[o:o + len(new)])))
        data[o:o + len(new)] = new

    if isinstance(spec, tuple) and spec[0] == "reloc":
        _, slot, addend = spec
        _, _, off, size = img.sections[".rela.dyn"]
        for i in range(0, size, 24):
            s, info, _ = struct.unpack_from("<QQq", data, off + i)
            if s == slot and info & 0xFFFFFFFF == R_X86_64_RELATIVE:
                saved.append((off + i + 16, bytes(data[off + i + 16:off + i + 24])))
                struct.pack_into("<q", data, off + i + 16, addend)
                break
        else:
            raise AssertionError("relocation %#x not found" % slot)
    elif isinstance(spec, tuple) and spec[0] == "data":
        put(spec[1], spec[2])
    else:
        for va, old, new in spec:
            if img.read(va, len(old) // 2).hex() != old:
                raise SystemExit("control site %#x does not hold %s" % (va, old))
            put(va, bytes.fromhex(new))
    return saved


def EMULATION_CONTROLS_NAMES():
    import emulate

    return [c[0] for c in emulate.EMULATION_CONTROLS]


def emulation_controls(data, img):
    """Each code or data mutation must change the interpreter vectors or stop the interpreter."""
    import emulate

    ximg = emulate.X.Image(bytes(data))
    base = emulate.vectors(ximg)
    rejected = 0
    for name, *spec in emulate.EMULATION_CONTROLS:
        try:
            if len(spec) == 1 and isinstance(spec[0], dict):
                for va, byte in spec[0].items():
                    if img.read(va, 1)[0] == byte:
                        raise SystemExit("emulation control %s does not change %#x" % (name, va))
                got = emulate.vectors(ximg, spec[0])
            else:
                mutated = bytearray(data)
                for va, new in spec[0] if len(spec) == 1 else [spec]:
                    o = img.offset(va)
                    if bytes(mutated[o:o + len(new)]) == new:
                        raise SystemExit("emulation control %s does not change %#x" % (name, va))
                    mutated[o:o + len(new)] = new
                got = emulate.vectors(emulate.X.Image(bytes(mutated)))
        except (emulate.X.Halt, emulate.X.Panicked, AssertionError) as exc:
            rejected += 1
            print("emulation control rejected: %s (%s)" % (name, str(exc).splitlines()[0][:80]))
            continue
        changed = sorted(k for k in base if base[k] != got[k])
        if changed:
            rejected += 1
            print("emulation control rejected: %s (changed %s)" % (name, ", ".join(changed)))
        else:
            print("EMULATION CONTROL ACCEPTED: %s" % name)
    print("emulation controls: %d/%d rejected" % (rejected, len(emulate.EMULATION_CONTROLS)))
    return rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--controls", action="store_true", help="also run negative controls")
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
    n_ins = sum(len(c) for _, c in FUNCTIONS.values())
    print("ok: %d FDEs, %d instructions, %d strings, %d relocations, %d qwords re-derived from %s" % (
        len(FUNCTIONS), n_ins, len(STRINGS), len(RELOCATIONS), len(QWORDS), SHA256))
    d = records["derived"]
    f = d["read_filter"]
    print("get: leader tag %d -> record +%#x (%d B) == request; else record +%#x %s cutoff; window %d ms" % (
        f["leader_some_tag"], f["leader_record_offset"], f["leader_bytes"], f["creation_record_offset"],
        f["creation_compare"], d["window_millis"]))
    print("compute: value +%#x of %#x-byte entries -> builder %s; tvl = vault_equity / %r" % (
        d["compute"]["value_offset_in_entry"], d["compute"]["entry_size"], d["compute"]["builder"],
        d["tvl_divisor"]))
    e = d["emulation"]
    print("emulated: %d unix_millis, %d cutoff, %d builder and %d selection vectors match the claimed models" % (
        len(e["unix_millis"]), len(e["cutoff_vectors"]), len(e["builder_vectors"]), len(e["select_vectors"])))
    if args.controls:
        base = derive(img, census=False, emulated=False)
        rejected = 0
        for name, spec in CONTROLS:
            saved = apply_control(data, img, spec)
            try:
                got = derive(Image(data), census=False, emulated=False)  # digest guard deliberately bypassed
            except AssertionError as exc:
                rejected += 1
                print("control rejected: %s (%s)" % (name, str(exc).splitlines()[0][:90]))
            else:
                if got != base:
                    rejected += 1
                    print("control rejected: %s (derived records differ)" % name)
                else:
                    print("CONTROL ACCEPTED: %s" % name)
            finally:
                for o, b in saved:
                    data[o:o + len(b)] = b
        check_identity(data)
        print("controls: %d/%d rejected" % (rejected, len(CONTROLS)))
        erejected = emulation_controls(data, img)
        if rejected != len(CONTROLS) or erejected != len(EMULATION_CONTROLS_NAMES()):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
