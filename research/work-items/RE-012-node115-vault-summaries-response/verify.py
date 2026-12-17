#!/usr/bin/env python3
"""RE-012 #3921: node #115 `vaultSummaries` request binding, handler envelope and JSON writer.

Static, offline verifier. It authenticates artifacts/node/115/hl-node, decodes only
FDE-bounded code with Capstone and re-derives every observation recorded in
records.json. It never executes, emulates or modifies the target.

    python3 research/work-items/RE-012-node115-vault-summaries-response/verify.py
    python3 research/work-items/RE-012-node115-vault-summaries-response/verify.py --controls
    python3 research/work-items/RE-012-node115-vault-summaries-response/verify.py --write-records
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
ROOT = HERE.parents[2]
TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105_896_032
RECORDS = HERE / "records.json"
MASK64 = (1 << 64) - 1
R_X86_64_RELATIVE = 8


class Image:
    """Minimal ELF reader: sections, RELATIVE relocations and .eh_frame_hdr FDE lookup."""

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

    def table_extent(self, base, lo, hi, limit=512):
        n = 0
        while n < limit and lo <= self.table_target(base, n) < hi:
            n += 1
        return n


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
    # serde field matcher for NodeInfoRequest tags (length-indexed dispatch, then 2x8-byte compare)
    0x2744200: (0x2744BFA, [
        (0x2744203, "lea rcx, [rdx - 4]"),
        (0x2744207, "cmp rcx, 0x17"),
        (0x274420B, "ja 0x2744a88"),
        (0x2744211, "lea rdi, [rip->0x5f4ee8]"),
        (0x2744704, "movabs rdi, 0x6d7553746c756176"),
        (0x274470E, "xor rdi, qword ptr [rsi]"),
        (0x2744711, "movabs rcx, 0x73656972616d6d75"),
        (0x274471B, "mov r8, qword ptr [rsi + 6]"),
        (0x274471F, "xor r8, rcx"),
        (0x2744722, "or r8, rdi"),
        (0x2744725, "je 0x2744b4f"),
        (0x2744B4F, "mov byte ptr [rax + 1], 0xe"),
        (0x2744B53, "xor ecx, ecx"),
        (0x2744B55, "mov byte ptr [rax], cl"),
        (0x2744B57, "ret"),
    ]),
    # internally tagged NodeInfoRequest deserializer: tag "type", 55-way variant table
    0x273EBC0: (0x273F3AD, [
        (0x273EBCA, "lea rax, [rip->0x45a144]"),
        (0x273EBD6, "mov qword ptr [rsp + 0x50], 4"),
        (0x273EBDF, "lea rax, [rip->0x5f64a6]"),
        (0x273EBEB, "mov qword ptr [rsp + 0x60], 0x26"),
        (0x273EBFC, "call 0x26f8c40"),
        (0x273EC0A, "cmp cl, 0x16"),
        (0x273EC13, "movabs rax, 0x8000000000000036"),
        (0x273EC43, "movzx eax, al"),
        (0x273EC46, "lea rcx, [rip->0x5f46ac]"),
        (0x273EE22, "lea rsi, [rsp + 0x28]"),
        (0x273EE27, "mov rdi, rbx"),
        (0x273EE2A, "call 0x1fbc350"),
        (0x273EE2F, "jmp 0x273ec20"),
    ]),
    # VaultSummaries struct-variant content deserializer (map path and sequence path)
    0x1FBC350: (0x1FBCE6F, [
        (0x1FBC392, "lea rdx, [rip->0x6438178]"),
        (0x1FBC8B4, "movabs rbx, 0x8000000000000036"),
        (0x1FBC8BE, "lea rax, [rbx - 0x29]"),
        (0x1FBC8C2, "mov qword ptr [r14], rax"),
        (0x1FBC8C5, "mov byte ptr [r14 + 8], cl"),
        (0x1FBC8D0, "mov dword ptr [r14 + 9], eax"),
        (0x1FBC8DC, "mov word ptr [r14 + 0xd], ax"),
        (0x1FBC8E1, "mov qword ptr [r14 + 0xf], rdx"),
        (0x1FBC8EC, "mov word ptr [r14 + 0x1b], ax"),
        (0x1FBC8F1, "mov dword ptr [r14 + 0x17], r15d"),
        (0x1FBC9F9, "movabs rdi, 0x8000000000000036"),
        (0x1FBCA08, "mov word ptr [r13 + 0xd], dx"),
        (0x1FBCA11, "mov dword ptr [r13 + 9], edx"),
        (0x1FBCA15, "lea rdx, [rdi - 0x29]"),
        (0x1FBCA19, "mov qword ptr [r13], rdx"),
        (0x1FBCA1D, "mov byte ptr [r13 + 8], al"),
        (0x1FBCA21, "mov qword ptr [r13 + 0xf], rcx"),
        (0x1FBCA25, "mov dword ptr [r13 + 0x17], esi"),
        (0x1FBCA2D, "mov word ptr [r13 + 0x1b], si"),
    ]),
    # Visitor::expecting for the struct variant (slot +0x18 of Expected vtable 0x6438178)
    0x2773310: (0x2773329, [
        (0x277331B, "lea rsi, [rip->0x641196]"),
        (0x2773322, "mov edx, 0x2e"),
        (0x2773327, "jmp rax"),
    ]),
    # abci_state_info_handler request future poll (vtable 0x6441e80 slot +0x18)
    0x29738E0: (0x2977559, [
        (0x29738F7, "movzx eax, byte ptr [rsi + 0xb3]"),
        (0x29738FE, "lea rcx, [rip->0x5fff80]"),
        (0x297396D, "mov rax, qword ptr [rbx + 0x60]"),
        (0x2973971, "movabs rcx, 0x8000000000000000"),
        (0x297397B, "add rcx, rax"),
        (0x297397E, "inc rcx"),
        (0x2973981, "sar rax, 0x3f"),
        (0x2973985, "and rax, rcx"),
        (0x2973988, "lea rcx, [rip->0x600060]"),
        (0x2975B46, "mov rax, qword ptr [rbx + 0x15]"),
        (0x2975B52, "movups xmm0, xmmword ptr [rbx + 8]"),
        (0x2975B5E, "mov qword ptr [rbx + 0xd0], rdi"),
        (0x2975B94, "mov byte ptr [rbx + 0xf5], 0"),
        (0x2975B9B, "lea r12, [rbx + 0xd0]"),
        (0x2975BA2, "lea rdi, [rsp + 0x70]"),
        (0x2975BA7, "mov rsi, r12"),
        (0x2975BAA, "call 0x2969340"),
        (0x2975BAF, "mov r15, qword ptr [rsp + 0x70]"),
        (0x2975BB4, "mov rax, r15"),
        (0x2975BB7, "neg rax"),
        (0x2975BBA, "jno 0x2975bca"),
        (0x2975BBC, "mov qword ptr [r14], 0x3a"),
        (0x2975BC3, "mov al, 0x10"),
        (0x2975BC5, "jmp 0x2975c58"),
        (0x2975BCA, "movdqu xmm0, xmmword ptr [rsp + 0x78]"),
        (0x2975BD0, "movdqa xmmword ptr [rsp], xmm0"),
        (0x2975BD5, "mov rdi, r12"),
        (0x2975BD8, "call 0x29e9e00"),
        (0x2975BDD, "mov r12, r15"),
        (0x2975BE0, "and r12, 0xffffffffffffff00"),
        (0x2975BE7, "mov r13d, 0x11"),
        (0x2975BED, "movdqa xmm0, xmmword ptr [rsp]"),
        (0x2975BF2, "movzx eax, r15b"),
        (0x2975BF6, "or rax, r12"),
        (0x2975BF9, "movdqa xmm7, xmm0"),
        (0x2975C0C, "mov qword ptr [r14], r13"),
        (0x2975C0F, "mov qword ptr [r14 + 8], rax"),
        (0x2975C13, "movdqa xmmword ptr [r14 + 0x10], xmm7"),
        (0x2975C56, "mov al, 1"),
        (0x2975C58, "mov byte ptr [rbx + 0xb3], al"),
        (0x297635A, "lea r8, [rip->0x6441eb8]"),
        (0x2976B43, "lea rcx, [rip->0x6441ea0]"),
    ]),
    # HTTP /info handler: boxes the 0x1f0-byte request future, polls it, converts the result
    0x2E3ED10: (0x2E414D3, [
        (0x2E401C3, "mov edi, 0x1f0"),
        (0x2E401C8, "call qword ptr [rip->0x64df480]"),
        (0x2E401F7, "lea rax, [rip->0x6441e80]"),
        (0x2E401FE, "mov qword ptr [rbx + 0x648], rax"),
        (0x2E4021A, "call qword ptr [rax + 0x18]"),
        (0x2E40225, "cmp r12, 0x3a"),
        (0x2E404CB, "call qword ptr [rip->0x64e8930]"),
    ]),
    # drop_in_place of the request future (vtable 0x6441e80 slot 0)
    0x29EBCA0: (0x29EBD83, [
        (0x29EBCA1, "movzx eax, byte ptr [rdi + 0xb3]"),
        (0x29EBCA8, "cmp rax, 0x37"),
        (0x29EBCAE, "lea rcx, [rip->0x600a70]"),
        (0x29EBCEF, "add rdi, 0xd0"),
        (0x29EBCF6, "pop rbx"),
        (0x29EBCF7, "jmp 0x29e9e00"),
    ]),
    # drop_in_place of the inline vault-summary future (state byte +0x25)
    0x29E9E00: (0x29E9EB1, [
        (0x29E9E05, "movzx eax, byte ptr [rdi + 0x25]"),
        (0x29E9E09, "cmp eax, 3"),
        (0x29E9E0C, "je 0x29e9e30"),
        (0x29E9E0E, "cmp eax, 4"),
        (0x29E9E11, "jne 0x29e9e74"),
        (0x29E9E13, "cmp byte ptr [rdi + 0x58], 3"),
        (0x29E9E17, "jne 0x29e9e74"),
        (0x29E9E19, "mov r14, qword ptr [rdi + 0x48]"),
        (0x29E9E1D, "mov r15, qword ptr [rdi + 0x50]"),
        (0x29E9E30, "mov r14, qword ptr [rdi + 0x40]"),
        (0x29E9E34, "mov r15, qword ptr [rdi + 0x48]"),
        (0x29E9E74, "pop rbx"),
    ]),
    # vault-summary request future poll: same state byte +0x25
    0x2969340: (0x29698C1, [
        (0x2969357, "movzx eax, byte ptr [rsi + 0x25]"),
        (0x296935B, "lea rcx, [rip->0x5fff38]"),
    ]),
    # handler result -> HTTP response dispatch (GOT 0x64e8930)
    0x2F00C30: (0x2F018B9, [
        (0x2F00C3F, "mov rax, qword ptr [rsi]"),
        (0x2F00C42, "sub rax, 2"),
        (0x2F00C46, "mov ecx, 0x15"),
        (0x2F00C4B, "cmovae rcx, rax"),
        (0x2F00C52, "lea rax, [rip->0x642598]"),
        (0x2F01059, "add r14, 8"),
        (0x2F0105D, "mov rdi, rbx"),
        (0x2F01060, "mov rsi, r14"),
        (0x2F01063, "call 0x2ef7330"),
        (0x2F01068, "mov rdi, r14"),
        (0x2F0106B, "call 0x2f03ca0"),
        (0x2F01070, "jmp 0x2f01595"),
    ]),
    # JSON body + content type + status for the vault-summary payload
    0x2EF7330: (0x2EF76DB, [
        (0x2EF7344, "mov edi, 0x80"),
        (0x2EF7349, "call qword ptr [rip->0x64df480]"),
        (0x2EF7381, "call 0x2eb9880"),
        (0x2EF7389, "test rax, rax"),
        (0x2EF738C, "je 0x2ef73a7"),
        (0x2EF73B9, "mov word ptr [r14 + 0x10], 0xc2"),
        (0x2EF73C0, "mov qword ptr [r14 + 0x18], rbx"),
        (0x2EF73C4, "mov qword ptr [r14], 1"),
        (0x2EF7472, "lea rax, [rip->0x453040]"),
        (0x2EF7481, "mov qword ptr [rsp + 0x108], 0x10"),
        (0x2EF74BB, "call 0x2f043f0"),
        (0x2EF7618, "mov word ptr [r14 + 0x88], 0xc8"),
        (0x2EF7622, "mov qword ptr [r14], 0"),
    ]),
    # serde_json sequence writer over 0x78-byte records
    0x2EB9880: (0x2EB999D, [
        (0x2EB988B, "mov r14, qword ptr [rsi + 8]"),
        (0x2EB988F, "mov r12, qword ptr [rsi + 0x10]"),
        (0x2EB98A7, "mov byte ptr [rax + rsi], 0x5b"),
        (0x2EB98B2, "test r12, r12"),
        (0x2EB98B5, "je 0x2eb993c"),
        (0x2EB98C1, "call 0x2ed7b10"),
        (0x2EB98CF, "imul r12, r12, 0x78"),
        (0x2EB98D3, "add r14, 0x78"),
        (0x2EB98F5, "mov byte ptr [rax + rsi], 0x2c"),
        (0x2EB9906, "call 0x2ed7b10"),
        (0x2EB990B, "add r14, 0x78"),
        (0x2EB993C, "cmp qword ptr [r15], rsi"),
        (0x2EB9945, "mov byte ptr [rax + rsi], 0x5d"),
    ]),
    # record writer (field order, record offsets and per-field helpers)
    0x2ED7B10: (0x2ED7CD6, [
        (0x2ED7B30, "mov byte ptr [rcx + rax], 0x7b"),
        (0x2ED7B3B, "mov word ptr [rsp + 8], 0x100"),
        (0x2ED7B47, "lea rcx, [rbx + 0x20]"),
        (0x2ED7B4B, "lea rsi, [rip->0x45a108]"),
        (0x2ED7B57, "mov edx, 4"),
        (0x2ED7B5C, "call 0x2ebc990"),
        (0x2ED7B75, "lea rcx, [rbx + 0x48]"),
        (0x2ED7B79, "lea rsi, [rip->0x641cc1]"),
        (0x2ED7B85, "mov edx, 0xc"),
        (0x2ED7B8A, "call 0x2ec45d0"),
        (0x2ED7BA3, "lea rcx, [rbx + 0x5c]"),
        (0x2ED7BA7, "lea rsi, [rip->0x641ccd]"),
        (0x2ED7BB3, "mov edx, 6"),
        (0x2ED7BB8, "call 0x2ec45d0"),
        (0x2ED7BD1, "lea rcx, [rbx + 0x38]"),
        (0x2ED7BD5, "lea rsi, [rip->0x641cd3]"),
        (0x2ED7BE1, "mov edx, 3"),
        (0x2ED7BE6, "call 0x2ebfd30"),
        (0x2ED7BFF, "lea rcx, [rbx + 0x70]"),
        (0x2ED7C03, "lea rsi, [rip->0x4597b0]"),
        (0x2ED7C0F, "mov edx, 8"),
        (0x2ED7C14, "call 0x2ebc090"),
        (0x2ED7C27, "mov rsi, rbx"),
        (0x2ED7C2A, "call 0x2ed9040"),
        (0x2ED7C3B, "add rbx, 0x40"),
        (0x2ED7C3F, "lea rsi, [rip->0x4527f0]"),
        (0x2ED7C4B, "mov edx, 0x10"),
        (0x2ED7C50, "mov rcx, rbx"),
        (0x2ED7C53, "call 0x2ebf720"),
        (0x2ED7C5F, "test byte ptr [rsp + 8], 1"),
        (0x2ED7C66, "cmp byte ptr [rsp + 9], 0"),
        (0x2ED7C75, "lea rsi, [rip->0x641ae0]"),
        (0x2ED7C7C, "mov edx, 1"),
        (0x2ED7C81, "call 0x2ee9e50"),
    ]),
    # serde_json SerializeStruct::serialize_field helpers share one prologue: ',' unless the
    # compound state byte (+1) is First, state := Rest, '"' key '"' via 0x2ecabd0, ':'.
    # String field: value String (cap, ptr, len) -> '"' escaped '"'
    0x2EBC990: (0x2EBCBB3, [
        (0x2EBC9AB, "cmp byte ptr [rdi + 1], 1"),
        (0x2EBC9C5, "mov byte ptr [rcx + rax], 0x2c"),
        (0x2EBC9D0, "mov byte ptr [rdi + 1], 2"),
        (0x2EBC9E8, "mov byte ptr [rcx + rax], 0x22"),
        (0x2EBC9F6, "call 0x2ecabd0"),
        (0x2EBCA0C, "mov byte ptr [rax + rsi], 0x22"),
        (0x2EBCA17, "mov rsi, qword ptr [rbx + 8]"),
        (0x2EBCA1B, "mov rdx, qword ptr [rbx + 0x10]"),
        (0x2EBCA33, "mov byte ptr [rcx + rax], 0x3a"),
        (0x2EBCA52, "mov byte ptr [rcx + rax], 0x22"),
        (0x2EBCA60, "call 0x2ecabd0"),
        (0x2EBCA76, "mov byte ptr [rax + rsi], 0x22"),
    ]),
    # 20-byte address field: 42-byte scratch, 20 input bytes
    0x2EC45D0: (0x2EC4772, [
        (0x2EC45E7, "mov rbx, rcx"),
        (0x2EC45EE, "cmp byte ptr [rdi + 1], 1"),
        (0x2EC4608, "mov byte ptr [rcx + rax], 0x2c"),
        (0x2EC4613, "mov byte ptr [rdi + 1], 2"),
        (0x2EC4639, "call 0x2ecabd0"),
        (0x2EC466E, "mov byte ptr [rax + rsi], 0x3a"),
        (0x2EC468D, "mov esi, 0x2a"),
        (0x2EC4692, "mov ecx, 0x14"),
        (0x2EC4697, "mov rdx, rbx"),
        (0x2EC469A, "mov r8, r14"),
        (0x2EC469D, "call 0x2ede1b0"),
    ]),
    # impl-serde serialize_raw shape: empty -> "0x"; else to_hex_raw(.., false) as a JSON string
    0x2EDE1B0: (0x2EDE2B4, [
        (0x2EDE1B5, "mov rbx, r8"),
        (0x2EDE1B8, "test rcx, rcx"),
        (0x2EDE1BB, "je 0x2ede210"),
        (0x2EDE1BD, "xor r8d, r8d"),
        (0x2EDE1C0, "call qword ptr [rip->0x64e4d08]"),
        (0x2EDE1DA, "mov byte ptr [rcx + rsi], 0x22"),
        (0x2EDE1E8, "mov rsi, rax"),
        (0x2EDE1EB, "call 0x2ecabd0"),
        (0x2EDE1FD, "mov byte ptr [rax + rsi], 0x22"),
        (0x2EDE22B, "lea rsi, [rip->0x641fec]"),
        (0x2EDE232, "mov edx, 2"),
    ]),
    # to_hex_raw: "0x", then nibbles from "0123456789abcdef"; the first high nibble is skipped only
    # when r8b (skip_leading_zero) is set and that nibble is zero
    0x2EABB50: (0x2EABCDE, [
        (0x2EABB51, "lea rax, [rcx*2 + 1]"),
        (0x2EABB59, "cmp rsi, rax"),
        (0x2EABB62, "mov word ptr [rdi], 0x7830"),
        (0x2EABB7B, "sete r11b"),
        (0x2EABB84, "test r8b, r11b"),
        (0x2EABB89, "lea rax, [rip->0x455d40]"),
        (0x2EABBA6, "and r9d, 0xf"),
        (0x2EABBAA, "lea r10, [rip->0x455d40]"),
    ]),
    0x2EBFD30: (0x2EBFEB0, [
        (0x2EBFD4B, "cmp byte ptr [rdi + 1], 1"),
        (0x2EBFD65, "mov byte ptr [rcx + rax], 0x2c"),
        (0x2EBFD70, "mov byte ptr [rdi + 1], 2"),
        (0x2EBFD96, "call 0x2ecabd0"),
        (0x2EBFDCB, "mov byte ptr [rax + rsi], 0x3a"),
        (0x2EBFDD6, "mov rdi, rbx"),
        (0x2EBFDEA, "jmp 0x2edf980"),
    ]),
    # binary64 -> normalized decimal text -> quoted JSON string
    0x2EDF980: (0x2EDFA63, [
        (0x2EDF98C, "movsd xmm0, qword ptr [rdi]"),
        (0x2EDF995, "call qword ptr [rip->0x64e5bd8]"),
        (0x2EDF9B5, "mov byte ptr [rax + rsi], 0x22"),
        (0x2EDF9C9, "call 0x2ecabd0"),
        (0x2EDF9DB, "mov byte ptr [rax + rsi], 0x22"),
    ]),
    0x44A61D0: (0x44A6312, [
        (0x44A61F6, "lea rsi, [rip->0x459898]"),
        (0x44A6220, "cmp byte ptr [r14 + rax - 1], 0x30"),
        (0x44A6236, "cmp word ptr [r14 + rax - 2], 0x302e"),
        (0x44A625F, "cmp dword ptr [r14], 0x302e302d"),
        (0x44A6278, "mov byte ptr [rax + 2], 0x30"),
        (0x44A627C, "mov word ptr [rax], 0x2e30"),
    ]),
    # bool field
    0x2EBC090: (0x2EBC2A7, [
        (0x2EBC0AB, "cmp byte ptr [rdi + 1], 1"),
        (0x2EBC0C5, "mov byte ptr [rcx + rax], 0x2c"),
        (0x2EBC0D0, "mov byte ptr [rdi + 1], 2"),
        (0x2EBC0F6, "call 0x2ecabd0"),
        (0x2EBC117, "movzx ebp, byte ptr [rbx]"),
        (0x2EBC12E, "mov byte ptr [rax + rsi], 0x3a"),
        (0x2EBC13C, "test bpl, 1"),
        (0x2EBC140, "je 0x2ebc167"),
        (0x2EBC15A, "mov dword ptr [rax + rsi], 0x65757274"),
        (0x2EBC17F, "mov byte ptr [rax + rsi + 4], 0x65"),
        (0x2EBC184, "mov dword ptr [rax + rsi], 0x736c6166"),
    ]),
    # relationship field: Compound::Map check, key, then the enum writer with the record base
    0x2ED9040: (0x2ED9077, [
        (0x2ED9040, "cmp byte ptr [rdi], 0"),
        (0x2ED9043, "jne 0x2ed9059"),
        (0x2ED9045, "mov rcx, rsi"),
        (0x2ED9048, "lea rsi, [rip->0x641cd6]"),
        (0x2ED904F, "mov edx, 0xc"),
        (0x2ED9054, "jmp 0x2ec0590"),
    ]),
    0x2EC0590: (0x2EC0710, [
        (0x2EC05AB, "cmp byte ptr [rdi + 1], 1"),
        (0x2EC05C5, "mov byte ptr [rcx + rax], 0x2c"),
        (0x2EC05D0, "mov byte ptr [rdi + 1], 2"),
        (0x2EC05F6, "call 0x2ecabd0"),
        (0x2EC062B, "mov byte ptr [rax + rsi], 0x3a"),
        (0x2EC0636, "mov rdi, rbx"),
        (0x2EC064A, "jmp 0x2ed8c30"),
    ]),
    # VaultRelationship: '{' "type": <variant name> [ ,"data": <payload> ] '}'
    0x2ED8C30: (0x2ED8E75, [
        (0x2ED8C39, "mov rax, qword ptr [rdi]"),
        (0x2ED8C3C, "test rax, rax"),
        (0x2ED8C3F, "je 0x2ed8c84"),
        (0x2ED8C41, "cmp eax, 1"),
        (0x2ED8C44, "jne 0x2ed8d0a"),
        (0x2ED8C5E, "mov byte ptr [rcx + rax], 0x7b"),
        (0x2ED8C69, "mov word ptr [rsp], 0x100"),
        (0x2ED8C74, "lea rsi, [rip->0x45a144]"),
        (0x2ED8C7B, "lea rcx, [rip->0x6460f50]"),
        (0x2ED8C98, "mov byte ptr [rcx + rax], 0x7b"),
        (0x2ED8CAE, "lea rsi, [rip->0x45a144]"),
        (0x2ED8CB5, "lea rcx, [rip->0x6460f28]"),
        (0x2ED8CBF, "mov edx, 4"),
        (0x2ED8CC4, "call 0x2ebd0a0"),
        (0x2ED8CF8, "mov byte ptr [rax + rsi], 0x7d"),
        (0x2ED8D21, "mov byte ptr [rcx + rax], 0x7b"),
        (0x2ED8D38, "lea rsi, [rip->0x45a144]"),
        (0x2ED8D3F, "lea rcx, [rip->0x6460f78]"),
        (0x2ED8D4B, "mov edx, 4"),
        (0x2ED8D50, "call 0x2ebd0a0"),
        (0x2ED8D5A, "add r14, 8"),
        (0x2ED8D6A, "lea rsi, [rip->0x45a158]"),
        (0x2ED8D7B, "mov edx, 4"),
        (0x2ED8D80, "call 0x2ec9560"),
        (0x2ED8DB9, "jne 0x2ed8cf4"),
    ]),
    # tag field: key, ':', then the variant name (record +0x10 ptr, +0x18 len) as a JSON string
    0x2EBD0A0: (0x2EBD2B4, [
        (0x2EBD0BB, "cmp byte ptr [rdi + 1], 1"),
        (0x2EBD0D5, "mov byte ptr [rcx + rax], 0x2c"),
        (0x2EBD0E0, "mov byte ptr [rdi + 1], 2"),
        (0x2EBD106, "call 0x2ecabd0"),
        (0x2EBD13B, "mov byte ptr [rax + rsi], 0x3a"),
        (0x2EBD146, "mov rsi, qword ptr [rbx + 0x10]"),
        (0x2EBD14A, "mov rdx, qword ptr [rbx + 0x18]"),
        (0x2EBD162, "mov byte ptr [rcx + rax], 0x22"),
        (0x2EBD170, "call 0x2ecabd0"),
        (0x2EBD186, "mov byte ptr [rax + rsi], 0x22"),
    ]),
    0x2EC9560: (0x2EC96E0, [
        (0x2EC957B, "cmp byte ptr [rdi + 1], 1"),
        (0x2EC9595, "mov byte ptr [rcx + rax], 0x2c"),
        (0x2EC95A0, "mov byte ptr [rdi + 1], 2"),
        (0x2EC95C6, "call 0x2ecabd0"),
        (0x2EC95FB, "mov byte ptr [rax + rsi], 0x3a"),
        (0x2EC961A, "jmp 0x2ed8660"),
    ]),
    # parent payload: '{' "childAddresses": [...] '}'
    0x2ED8660: (0x2ED8736, [
        (0x2ED8669, "mov rcx, qword ptr [rdi]"),
        (0x2ED867C, "mov byte ptr [rdx + rax], 0x7b"),
        (0x2ED8687, "mov word ptr [rsp], 0x100"),
        (0x2ED8692, "lea rsi, [rip->0x641dbc]"),
        (0x2ED869C, "mov edx, 0xe"),
        (0x2ED86A1, "call 0x2ec1b70"),
        (0x2ED86CD, "mov byte ptr [rcx + rsi], 0x7d"),
    ]),
    # childAddresses: in-order walk of a B-tree (root, height, length) holding 20-byte keys
    0x2EC1B70: (0x2EC2189, [
        (0x2EC1B8E, "cmp byte ptr [rdi + 1], 1"),
        (0x2EC1BAD, "mov byte ptr [rcx + rax], 0x2c"),
        (0x2EC1BB8, "mov byte ptr [rdi + 1], 2"),
        (0x2EC1BDE, "call 0x2ecabd0"),
        (0x2EC1C18, "mov byte ptr [rax + rsi], 0x3a"),
        (0x2EC1C23, "mov r12, qword ptr [r14]"),
        (0x2EC1C2E, "mov rbx, qword ptr [r14 + 0x10]"),
        (0x2EC1C32, "mov r15, qword ptr [r14 + 8]"),
        (0x2EC1C4A, "mov byte ptr [rax + rsi], 0x5b"),
        (0x2EC1C55, "test rbx, rbx"),
        (0x2EC1C58, "je 0x2ec1cf2"),
        (0x2EC1C80, "mov r12, qword ptr [r12 + 0xe8]"),
        (0x2EC1CDF, "cmp word ptr [r12 + 0xe6], 0"),
        (0x2EC1CFF, "mov byte ptr [rax + rsi], 0x5d"),
        (0x2EC1D33, "movzx ecx, word ptr [r12 + 0xe4]"),
        (0x2EC1D43, "cmp cx, word ptr [rax + 0xe6]"),
        (0x2EC1D60, "lea rcx, [rcx + rcx*4]"),
        (0x2EC1D64, "lea rdx, [rax + rcx*4]"),
        (0x2EC1D68, "add rdx, 8"),
        (0x2EC1D83, "mov esi, 0x2a"),
        (0x2EC1D88, "mov ecx, 0x14"),
        (0x2EC1D8D, "call 0x2ede1b0"),
        (0x2EC1ECB, "mov byte ptr [rax + rsi], 0x2c"),
        (0x2EC1EE5, "mov esi, 0x2a"),
        (0x2EC1EEA, "mov ecx, 0x14"),
        (0x2EC1EF4, "call 0x2ede1b0"),
        (0x2EC1F64, "mov byte ptr [rax + rsi], 0x5d"),
    ]),
    # u64 field
    0x2EBF720: (0x2EBF8AC, [
        (0x2EBF73B, "cmp byte ptr [rdi + 1], 1"),
        (0x2EBF755, "mov byte ptr [rcx + rax], 0x2c"),
        (0x2EBF760, "mov byte ptr [rdi + 1], 2"),
        (0x2EBF786, "call 0x2ecabd0"),
        (0x2EBF7A7, "mov rsi, qword ptr [rbx]"),
        (0x2EBF7BE, "mov byte ptr [rcx + rax], 0x3a"),
        (0x2EBF7C9, "mov rdi, qword ptr [r15]"),
        (0x2EBF7CC, "call 0x2eac1f0"),
    ]),
    # unsigned 64-bit decimal: 20-byte buffer, 4-digit and 2-digit table steps, no sign path
    0x2EAC1F0: (0x2EAC3A2, [
        (0x2EAC1FE, "mov r12d, 0x14"),
        (0x2EAC204, "cmp rsi, 0x2710"),
        (0x2EAC216, "movabs rdi, 0x346dc5d63886594b"),
        (0x2EAC220, "lea r8, [rip->0x640929]"),
        (0x2EAC2BA, "or dl, 0x30"),
        (0x2EAC324, "mov r14d, 0x14"),
    ]),
    # Vec<record> drop after serialization: (cap, ptr, len), stride 0x78
    0x2F03CA0: (0x2F03D7B, [
        (0x2F03CAE, "mov rbx, qword ptr [rdi + 8]"),
        (0x2F03CB2, "mov r13, qword ptr [rdi + 0x10]"),
        (0x2F03CBB, "lea r15, [rbx + 0x78]"),
        (0x2F03CD9, "mov rsi, qword ptr [r15 - 0x58]"),
        (0x2F03CE2, "mov rdi, qword ptr [r15 - 0x50]"),
        (0x2F03CEB, "cmp dword ptr [r15 - 0x78], 2"),
        (0x2F03CF0, "jb 0x2f03cd0"),
        (0x2F03CF2, "lea rdi, [r15 - 0x70]"),
        (0x2F03CF6, "call 0x2f0c9d0"),
        (0x2F03CFD, "mov rax, qword ptr [r14]"),
        (0x2F03D05, "imul rsi, rax, 0x78"),
    ]),
}

STRINGS = {
    0x5F6256: b"vaultSummaries",
    0x45A144: b"type",
    0x5F64A6: b"internally tagged enum NodeInfoRequest",
    0x641196: b"struct variant NodeInfoRequest::VaultSummaries",
    0x453040: b"application/json",
    0x45A108: b"name",
    0x641CC1: b"vaultAddress",
    0x641CCD: b"leader",
    0x641CD3: b"tvl",
    0x4597B0: b"isClosed",
    0x641CD6: b"relationship",
    0x4527F0: b"createTimeMillis",
    0x641AE0: b"}",
    0x641FEC: b"0x",
    0x45A158: b"data",
    0x641DBC: b"childAddresses",
    0x641E18: b"VaultRelationship",
    0x641E29: b"normal",
    0x641E2F: b"child",
    0x641DB6: b"parent",
    0x455D40: b"0123456789abcdef",                            # to_hex_raw nibble table
    0x640929: b"0001020304050607080910111213141516171819",    # decimal digit-pair table (prefix)
    0x432B83: b"info_server/src/abci_state_info_handler.rs",  # poll panic Location file
}

RELOCATIONS = {
    0x643A9E0 + 16 * 14: 0x5F6256,  # VARIANTS[14] pointer
    0x6438178 + 0x18: 0x2773310,     # Expected vtable fmt slot
    0x6441E80: 0x29EBCA0,            # request future vtable: drop_in_place
    0x6441E80 + 0x18: 0x29738E0,     # request future vtable: poll
    0x64E8930: 0x2F00C30,            # GOT slot called by the HTTP handler
    0x64E4D08: 0x2EABB50,            # impl-serde hex formatter
    0x64E5BD8: 0x44A61D0,            # float text normalizer
    0x6460F28: 0x641E18, 0x6460F38: 0x641E29,
    0x6460F50: 0x641E18, 0x6460F60: 0x641E2F,
    0x6460F78: 0x641E18, 0x6460F88: 0x641DB6,
    0x6441EA0: 0x432B83, 0x6441EB8: 0x432B83,  # Location.file of the two poll panic sites
}

QWORDS = {
    0x643A9E0 + 16 * 14 + 8: 14,  # VARIANTS[14] length
    0x6441E88: 0x1F0, 0x6441E90: 8,  # request future size / align
    0x6460F30: 0x11, 0x6460F40: 6, 0x6460F48: 0,
    0x6460F58: 0x11, 0x6460F68: 5, 0x6460F70: 1,
    0x6460F80: 0x11, 0x6460F90: 6, 0x6460F98: 2,
    0x6441EA8: 0x2A, 0x6441EB0: (21 << 32) | 156,  # Location: file length, line 156, column 21
    0x6441EC0: 0x2A, 0x6441EC8: (72 << 32) | 198,  # Location: file length, line 198, column 72
}

RAW_BYTES = {
    0x459898: bytes.fromhex("c5200000700a0000"),  # {:.10} template (resolved by the delegator-summary packet)
}

# (table base, owning FDE start, index, expected target, expected in-FDE extent)
TABLES = [
    (0x5F4EE8, 0x2744200, 14 - 4, 0x27446E0, 24),
    (0x5F46AC, 0x273EBC0, 14, 0x273EE22, 55),
    (0x5FFF80, 0x29738E0, 0, 0x297390E, 56),
    (0x5FFF80, 0x29738E0, 16, 0x2975B9B, 56),
    (0x600060, 0x29738E0, 14, 0x2975B46, 55),
    (0x600A70, 0x29EBCA0, 16, 0x29EBCEF, 56),
    (0x642598, 0x2F00C30, 0x11 - 2, 0x2F01059, 55),
    (0x5FFF38, 0x2969340, 0, 0x296936B, 9),
]

FIELDS = [
    ("name", 0x20, 0x2EBC990, "JSON string from String"),
    ("vaultAddress", 0x48, 0x2EC45D0, "0x + 40 lowercase hex digits of [u8;20]"),
    ("leader", 0x5C, 0x2EC45D0, "0x + 40 lowercase hex digits of [u8;20]"),
    ("tvl", 0x38, 0x2EBFD30, "quoted {:.10} decimal of f64 after zero trimming"),
    ("isClosed", 0x70, 0x2EBC090, "true/false from bit 0 of a byte"),
    ("relationship", 0x00, 0x2ED9040, "adjacently tagged VaultRelationship"),
    ("createTimeMillis", 0x40, 0x2EBF720, "unsigned decimal u64"),
]


def check_identity(data):
    if len(data) != SIZE:
        raise AssertionError("target size %d != %d" % (len(data), SIZE))
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise AssertionError("target digest %s" % digest)


def derive(img):
    """Re-derive every observation; raises AssertionError on the first mismatch."""
    functions = {}
    for start, (end, claims) in FUNCTIONS.items():
        got_end, decoded = decode_fde(img, start)
        if got_end != end:
            raise AssertionError("FDE %#x ends at %#x, expected %#x" % (start, got_end, end))
        for va, want in claims:
            got = decoded.get(va)
            if got != want:
                raise AssertionError("%#x: decoded %r, expected %r" % (va, got, want))
        functions["%#x" % start] = {"end": "%#x" % end, "bytes": end - start,
                                     "sha256": hashlib.sha256(img.read(start, end - start)).hexdigest(),
                                     "instructions": {"%#x" % va: t for va, t in claims}}
    for va, want in STRINGS.items():
        if img.read(va, len(want)) != want:
            raise AssertionError("string at %#x" % va)
    for slot, target in RELOCATIONS.items():
        if img.relative.get(slot) != target:
            raise AssertionError("RELATIVE %#x -> %r, expected %#x" % (slot, img.relative.get(slot), target))
    for va, want in QWORDS.items():
        if img.u64(va) != want:
            raise AssertionError("qword at %#x" % va)
    for va, want in RAW_BYTES.items():
        if img.read(va, len(want)) != want:
            raise AssertionError("bytes at %#x" % va)
    tables = []
    for base, owner, index, target, extent in TABLES:
        lo, hi = img.fde(owner)
        got = img.table_target(base, index)
        if got != target:
            raise AssertionError("table %#x[%d] -> %#x, expected %#x" % (base, index, got, target))
        n = img.table_extent(base, lo, hi)
        if n != extent:
            raise AssertionError("table %#x extent %d, expected %d" % (base, n, extent))
        tables.append({"base": "%#x" % base, "owner": "%#x" % owner, "index": index,
                       "target": "%#x" % target, "entries_in_owner": n})

    # Derived relations (computed from the decoded immediates, not restated constants).
    def imm(fde, va):
        return int(dict(FUNCTIONS[fde][1])[va].rsplit(", ", 1)[1], 16)

    lo_word = imm(0x2744200, 0x2744704).to_bytes(8, "little")
    hi_word = imm(0x2744200, 0x2744711).to_bytes(8, "little")  # compared at string offset 6
    tag_text = (lo_word[:6] + hi_word).decode()
    if tag_text != "vaultSummaries" or lo_word[6:] != hi_word[:2]:
        raise AssertionError("visit_str comparison words")
    field_index = imm(0x2744200, 0x2744B4F)
    err_disc = imm(0x1FBC350, 0x1FBC8B4)
    delta = int(dict(FUNCTIONS[0x1FBC350][1])[0x1FBC8BE].split("- ")[1].rstrip("]"), 16)
    discriminant = (err_disc - delta) & MASK64
    signed = discriminant - (1 << 64) if discriminant >> 63 else discriminant
    # 0x297396d..0x2973985: index = (d < 0) ? d + i64::MIN + 1 : 0
    dispatch_index = ((discriminant + 0x8000000000000000 + 1) & MASK64) if signed < 0 else 0
    arm = img.table_target(0x600060, dispatch_index)
    outer_tag = imm(0x29738E0, 0x2975BE7)
    pending_tag = imm(0x29738E0, 0x2975BBC)
    pending_state = imm(0x29738E0, 0x2975BC3)
    response_arm = img.table_target(0x642598, outer_tag - 2)
    if (field_index, dispatch_index, arm, outer_tag, pending_tag, pending_state, response_arm) != (
            14, 14, 0x2975B46, 0x11, 0x3A, 0x10, 0x2F01059):
        raise AssertionError("derived dispatch chain mismatch")
    if img.table_target(0x5FFF80, pending_state) != 0x2975B9B:
        raise AssertionError("pending state does not resume at the re-poll")
    if img.table_target(0x600A70, pending_state) != 0x29EBCEF:
        raise AssertionError("pending state drop arm")
    if img.table_target(0x5F46AC, field_index) != 0x273EE22:
        raise AssertionError("tag arm")

    # Record writer: recover (key, record offset, helper) triples in emission order.
    rec = FUNCTIONS[0x2ED7B10][1]
    order = []
    pending = {}
    for _, t in rec:
        m = re.match(r"lea rsi, \[rip->(0x[0-9a-f]+)\]", t)
        if m:
            pending["key"] = int(m.group(1), 16)
        m = re.match(r"mov edx, (0x[0-9a-f]+|\d+)$", t)
        if m:
            pending["len"] = int(m.group(1), 0)
        m = re.match(r"lea rcx, \[rbx \+ (0x[0-9a-f]+)\]", t)
        if m:
            pending["off"] = int(m.group(1), 16)
        m = re.match(r"add rbx, (0x[0-9a-f]+)", t)
        if m:
            pending["off"] = int(m.group(1), 16)
        if t == "mov rsi, rbx":
            pending["off"] = 0
        m = re.match(r"call (0x[0-9a-f]+)", t)
        if m and int(m.group(1), 16) != 0x2EE9E50:
            helper = int(m.group(1), 16)
            if helper == 0x2ED9040:
                key = STRINGS[0x641CD6].decode()
            else:
                key = img.read(pending["key"], pending["len"]).decode()
            order.append((key, pending.get("off"), helper))
            pending = {}
    if order != [(n, o, h) for n, o, h, _ in FIELDS]:
        raise AssertionError("record field order %r" % order)

    # The response builder is a monomorphization twin of the perpDexs builder 0x2ef5530: after
    # resolving RIP-relative operands and rebasing internal branch targets, only the call to the
    # body serializer differs.
    twin = []
    for base in (0x2EF7330, 0x2EF5530):
        lo, hi = img.fde(base)
        if (lo, hi - lo) != (base, 939):
            raise AssertionError("twin FDE %#x" % base)

        def rebase(m, lo=lo, hi=hi):
            v = int(m.group(0), 16)
            return "@+%#x" % (v - lo) if lo <= v < hi else m.group(0)

        twin.append([re.sub(r"0x[0-9a-f]+", rebase, text(i))
                     for i in _MD.disasm(img.read(lo, hi - lo), lo)])
    twin_diff = [(x, y) for x, y in zip(*twin) if x != y]
    if len(twin[0]) != len(twin[1]) or twin_diff != [("call 0x2eb9880", "call 0x2eb4e10")]:
        raise AssertionError("response builder twin differs: %r" % twin_diff[:4])

    walk = dict(FUNCTIONS[0x2EC1B70][1])
    parent_idx_off = int(re.search(r"\+ (0x[0-9a-f]+)\]", walk[0x2EC1D33]).group(1), 16)
    len_off = int(re.search(r"\+ (0x[0-9a-f]+)\]", walk[0x2EC1D43]).group(1), 16)
    edge0_off = int(re.search(r"\+ (0x[0-9a-f]+)\]", walk[0x2EC1C80]).group(1), 16)
    key_size = imm(0x2EC1B70, 0x2EC1D88)
    keys_off = imm(0x2EC1B70, 0x2EC1D68)
    capacity, rem = divmod(parent_idx_off - keys_off, key_size)
    if (rem, capacity, len_off, edge0_off) != (0, 11, parent_idx_off + 2, len_off + 2):
        raise AssertionError("B-tree node geometry")
    locations = []
    for record in (0x6441EA0, 0x6441EB8):
        line_col = img.u64(record + 16)
        locations.append({"record": "%#x" % record,
                          "file": img.read(img.relative[record], img.u64(record + 8)).decode(),
                          "line": line_col & 0xFFFFFFFF, "column": line_col >> 32})

    relationship = []
    for record in (0x6460F28, 0x6460F50, 0x6460F78):
        enum = img.read(img.relative[record], img.u64(record + 8)).decode()
        variant = img.read(img.relative[record + 16], img.u64(record + 24)).decode()
        relationship.append({"record": "%#x" % record, "enum": enum, "variant": variant,
                             "index": img.u64(record + 32)})
    if [(r["variant"], r["index"]) for r in relationship] != [("normal", 0), ("child", 1), ("parent", 2)]:
        raise AssertionError("relationship variants")

    return {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256, "size": SIZE},
        "coordinate_system": "linked ELF virtual addresses; FDE extents are half-open",
        "functions": functions,
        "tables": tables,
        "strings": {"%#x" % va: s.decode() for va, s in STRINGS.items()},
        "relative_relocations": {"%#x" % s: "%#x" % t for s, t in RELOCATIONS.items()},
        "derived": {
            "request_tag": tag_text,
            "field_index": field_index,
            "in_memory_discriminant": "%#x" % discriminant,
            "dispatch_index": dispatch_index,
            "dispatch_arm": "%#x" % arm,
            "pending_result_tag": pending_tag,
            "pending_resume_state": pending_state,
            "ready_result_tag": outer_tag,
            "response_arm": "%#x" % response_arm,
            "response_builder_twin": {"builder": "0x2ef7330", "perpDexs_builder": "0x2ef5530",
                                      "instructions": len(twin[0]),
                                      "only_difference": list(twin_diff[0])},
            "record_stride": 0x78,
            "record_fields": [{"key": n, "record_offset": o, "helper": "%#x" % h, "encoding": e}
                              for n, o, h, e in FIELDS],
            "relationship_variants": relationship,
            "child_address_btree": {"keys_offset": keys_off, "key_size": key_size,
                                    "parent_idx_offset": parent_idx_off, "len_offset": len_off,
                                    "first_edge_offset": edge0_off, "capacity": capacity},
            "handler_panic_locations": locations,
        },
    }


# Negative controls: real-byte corruptions that must each be rejected. (VA, replacement bytes)
CONTROLS = [
    ("tag index immediate 0xe -> 0xf", [(0x2744B52, b"\x0f")]),
    ("compare word 'vaultSum' -> 'vaultSun'", [(0x274470D, b"\x6e")]),
    ("deserializer discriminant delta 0x29 -> 0x28", [(0x1FBC8C1, b"\xd8")]),
    ("dispatch table row 14 replaced by row 15", "swap-dispatch"),
    ("pending resume state 0x10 -> 0x11", [(0x2975BC4, b"\x11")]),
    ("ready result tag 0x11 -> 0x12", [(0x2975BE9, b"\x12")]),
    ("response table row 15 replaced by row 16", "swap-response"),
    ("record stride multiplier 0x78 -> 0x70", [(0x2EB98D2, b"\x70")]),
    ("field key length 6 -> 7 (leader)", [(0x2ED7BB4, b"\x07")]),
    ("isClosed record offset 0x70 -> 0x71", [(0x2ED7C02, b"\x71")]),
    ("address input length 0x14 -> 0x15", [(0x2EC4693, b"\x15")]),
    ("relationship child record index 1 -> 2", [(0x6460F70, b"\x02")]),
    ("poll vtable relocation -> drop_in_place", "reloc-poll"),
    ("cancellation drop arm offset 0xd0 -> 0xd8", [(0x29EBCF2, b"\xd8")]),
    ("JSON content type 'application/json' -> 'application/jsoN'", [(0x45304F, b"N")]),
    ("success status 0xc8 -> 0xc9 in the response builder", [(0x2EF7620, b"\xc9")]),
    ("hex table 'abcdef' -> 'ABCDEF'", [(0x455D4A, b"ABCDEF")]),
    ("hex skip-leading-zero argument cleared -> set", [(0x2EDE1BD, b"\x41\xb0\x01")]),
    ("relationship tag writer reads variant length from +0x20", [(0x2EBD14D, b"\x20")]),
    ("B-tree first-edge offset 0xe8 -> 0xf0", [(0x2EC1C84, b"\xf0")]),
]


def apply_control(data, img, spec):
    """Mutate the bytearray in place; return a list of (offset, original bytes) for restoration."""
    saved = []

    def put(va, new):
        o = img.offset(va)
        saved.append((o, bytes(data[o:o + len(new)])))
        data[o:o + len(new)] = new

    if spec == "swap-dispatch":
        put(0x600060 + 4 * 14, img.read(0x600060 + 4 * 15, 4))
    elif spec == "swap-response":
        put(0x642598 + 4 * 15, img.read(0x642598 + 4 * 16, 4))
    elif spec == "reloc-poll":
        _, _, off, size = img.sections[".rela.dyn"]
        for i in range(0, size, 24):
            slot, info, addend = struct.unpack_from("<QQq", data, off + i)
            if slot == 0x6441E98 and info & 0xFFFFFFFF == R_X86_64_RELATIVE:
                saved.append((off + i + 16, bytes(data[off + i + 16:off + i + 24])))
                struct.pack_into("<q", data, off + i + 16, 0x29EBCA0)
                break
        else:
            raise AssertionError("poll relocation not found")
    else:
        for va, new in spec:
            put(va, new)
    return saved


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
    print("ok: %d FDEs, %d instructions, %d strings, %d relocations, %d qwords, %d table rows re-derived from %s" % (
        len(FUNCTIONS), n_ins, len(STRINGS), len(RELOCATIONS), len(QWORDS), len(TABLES), SHA256))
    d = records["derived"]
    print("chain: %r -> field %d -> disc %s -> arm %s -> pending tag %#x/state %d, ready tag %#x -> %s" % (
        d["request_tag"], d["field_index"], d["in_memory_discriminant"], d["dispatch_arm"],
        d["pending_result_tag"], d["pending_resume_state"], d["ready_result_tag"], d["response_arm"]))
    if args.controls:
        rejected = 0
        for name, spec in CONTROLS:
            saved = apply_control(data, img, spec)
            try:
                derive(Image(data))  # digest guard deliberately bypassed for the mutated copy
            except AssertionError as exc:
                rejected += 1
                print("control rejected: %s (%s)" % (name, str(exc).splitlines()[0][:90]))
            else:
                print("CONTROL ACCEPTED: %s" % name)
            finally:
                for o, b in saved:
                    data[o:o + len(b)] = b
        check_identity(data)
        print("controls: %d/%d rejected" % (rejected, len(CONTROLS)))
        if rejected != len(CONTROLS):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
