#!/usr/bin/env python3
"""Re-derive the node #115 VoteEthFinalizedWithdrawal ledger event (0x2c02dd0).

Static only: the pinned ELF is read as bytes and never executed. Function
extents come from .eh_frame_hdr/.eh_frame and instructions from a Capstone
linear sweep of each FDE range. GOT slots, Location and vtable words come
from .rela.dyn. The full 0x2c02dd0 listing is recorded. Its duplicate
0x54f2b10 must match it instruction for instruction after RIP and branch
targets are resolved. A def-use pass over 0x3fbb2a0 lists every entry
register read before it is written and every memory write. The derived
record must equal records.json. Every single-byte negative control must be
rejected. The Rust constants in src/bridge/src/finalized_withdrawal.rs must
equal the decoded values.

    python3 verify.py [--target PATH] [--write]
"""
import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
RUST = ROOT / "src/bridge/src/finalized_withdrawal.rs"

BODY, DUPLICATE, RECORDING = 0x2C02DD0, 0x54F2B10, 0x54F2840
SINK = 0x3FBB2A0

# FDE start -> role. Ends are derived, then pinned in records.json.
FUNCS = {
    0x2BDBAA0: "direct action switch (RE-010 dispatch-switches arm 47)",
    BODY: "VoteEthFinalizedWithdrawal action body (dispatch arm 47)",
    DUPLICATE: "duplicate of 0x2c02dd0",
    RECORDING: "instantiation with other Exchange offsets and the recording sink",
    SINK: "ledger sink behind slot 0x64e6ad0",
    0x51FB310: "ledger sink behind slot 0x64ebc18",
    0x2A8B2E0: "Exchange clearinghouse lookup with the same Location",
    0x44E0810: "drop glue of the 0x70-byte error",
    0x46EF6D0: "Debug of the error",
    0x46DD810: "&T Display shim",
    0x46EF710: "Display of the error",
    0x53D2FF0: "LedgerDelta JSON serializer",
    0x4481B40: "19-field Clearinghouse serializer",
    0x419E240: "caller of 0x4481b40 over 0x510-byte elements",
}

# (va, enclosing FDE start, exact Capstone text, claim)
ANCHORS = [
    (0x2BDBD46, 0x2BDBAA0, "add r12, 8", "arm 47: RCX source is the payload at +8"),
    (0x2BDBD4A, 0x2BDBAA0, "mov eax, dword ptr [r13 + 0x10]", "arm 47: 20-byte copy, bytes 16..20"),
    (0x2BDBD55, 0x2BDBAA0, "movups xmm0, xmmword ptr [r13]", "arm 47: 20-byte copy, bytes 0..16"),
    (0x2BDBD62, 0x2BDBAA0, "mov rdi, rsp", "arm 47: RDI = result"),
    (0x2BDBD65, 0x2BDBAA0, "lea rdx, [rsp + 0xf0]", "arm 47: RDX = the 20-byte copy"),
    (0x2BDBD6D, 0x2BDBAA0, "mov rsi, r15", "arm 47: RSI passed through"),
    (0x2BDBD70, 0x2BDBAA0, "mov rcx, r12", "arm 47: RCX = payload"),
    (0x2BDBD73, 0x2BDBAA0, "call 0x2c02dd0", "arm 47 call"),
    (0x2C02DE0, BODY, "mov r15, rcx", "R15 = action input"),
    (0x2C02DE6, BODY, "mov r12, qword ptr [rcx + 0x28]", "usd at input +0x28"),
    (0x2C02DEA, BODY, "movabs rax, 0xccccccccccccccc", "amount bound"),
    (0x2C02DF4, BODY, "cmp r12, rax", "usd against the bound"),
    (0x2C02DF7, BODY, "jae 0x2c02f9e", "at or above the bound: 0x154"),
    (0x2C02DFD, BODY, "mov rcx, rdx", "third argument becomes the state step's RCX"),
    (0x2C02E03, BODY, "add rsi, 0xba0", "Bridge2 at Exchange +0xba0"),
    (0x2C02E0A, BODY, "lea r8, [r14 + 0x3f08]", "staking history at Exchange +0x3f08"),
    (0x2C02E11, BODY, "mov eax, dword ptr [r14 + 0x68]", "time bytes 8..12"),
    (0x2C02E1C, BODY, "mov rax, qword ptr [r14 + 0x60]", "time bytes 0..8"),
    (0x2C02E2D, BODY, "lea r9, [rsp + 0x100]", "R9 = copy of the time"),
    (0x2C02E35, BODY, "mov rdx, r15", "RDX = action input"),
    (0x2C02E38, BODY, "call qword ptr [rip + 0x38e4c2a]", "state step through slot 0x64e7a68"),
    (0x2C02E3E, BODY, "movzx ecx, word ptr [rsp + 0x50]", "result word"),
    (0x2C02E43, BODY, "movzx eax, byte ptr [rsp + 0x52]", "decision flag at result +2"),
    (0x2C02E48, BODY, "movups xmm0, xmmword ptr [rsp + 0x53]", "hash bytes 0..16 from result +3"),
    (0x2C02E52, BODY, "movups xmm0, xmmword ptr [rsp + 0x63]", "hash bytes 16..32 from result +0x13"),
    (0x2C02E5C, BODY, "cmp ecx, 0x1a2", "Ok word"),
    (0x2C02E62, BODY, "jne 0x2c02fa9", "other words are forwarded"),
    (0x2C02E68, BODY, "cmp al, 1", "flag compared with 1 only"),
    (0x2C02E6A, BODY, "jne 0x2c02f97", "no decision: Ok without an event"),
    (0x2C02E70, BODY, "cmp qword ptr [r14 + 0x7d0], 0", "clearinghouse count at Exchange +0x7d0"),
    (0x2C02E78, BODY, "je 0x2c03022", "empty: unwrap failure"),
    (0x2C02E7E, BODY, "mov r13, qword ptr [r15 + 0x20]", "nonce at input +0x20"),
    (0x2C02E85, BODY, "cvtsi2sd xmm0, r12", "usd converted as signed (below 2^63 here)"),
    (0x2C02E8A, BODY, "divsd xmm0, qword ptr [rip - 0x27a94f2]", "usd / 1e6 (0x4599a0)"),
    (0x2C02E97, BODY, "mov r12, qword ptr [r14 + 0x7c8]", "perp DEX 0 = first element"),
    (0x2C02E9E, BODY, "mov word ptr [rsp + 0x50], 0x156", "eager Err value Invalid perp DEX"),
    (0x2C02EAA, BODY, "call 0x44e0810", "Err value released on the Ok path"),
    (0x2C02EAF, BODY, "movsd xmm0, qword ptr [r12 + 0x4c0]", "bridge2_withdraw_fee at +0x4c0"),
    (0x2C02EB9, BODY, "unpcklps xmm0, xmmword ptr [rip - 0x27b1cb0]", "u64 to f64: exponent words 0x451210"),
    (0x2C02EC0, BODY, "subpd xmm0, xmmword ptr [rip - 0x27b2d58]", "u64 to f64: 2^52, 2^84 at 0x450170"),
    (0x2C02ECC, BODY, "unpckhpd xmm1, xmm0", "u64 to f64: high half"),
    (0x2C02ED0, BODY, "addsd xmm1, xmm0", "u64 to f64: one rounding"),
    (0x2C02ED4, BODY, "divsd xmm1, qword ptr [rip - 0x27a953c]", "fee / 1e6 (0x4599a0)"),
    (0x2C02EE1, BODY, "movsd qword ptr [rsp + 0x108], xmm0", "delta +0x08 usdc"),
    (0x2C02EEA, BODY, "mov qword ptr [rsp + 0x110], r13", "delta +0x10 nonce"),
    (0x2C02EF2, BODY, "movsd qword ptr [rsp + 0x118], xmm1", "delta +0x18 fee"),
    (0x2C02EFB, BODY, "movabs rax, 0x8000000000000000", "niche index 0"),
    (0x2C02F05, BODY, "mov qword ptr [rsp + 0x100], rax", "delta +0x00 tag"),
    (0x2C02F0D, BODY, "mov edi, 0x14", "20-byte users buffer"),
    (0x2C02F12, BODY, "call qword ptr [rip + 0x38dc568]", "allocation slot 0x64df480"),
    (0x2C02F25, BODY, "add r14, 0xb9b", "sink self = Exchange +0xb9b"),
    (0x2C02F2C, BODY, "mov edx, dword ptr [r15 + 0x40]", "user bytes 16..20 from input +0x40"),
    (0x2C02F33, BODY, "movups xmm0, xmmword ptr [r15 + 0x30]", "user bytes 0..16 from input +0x30"),
    (0x2C02F3B, BODY, "mov qword ptr [rsp + 0x18], 1", "users capacity 1"),
    (0x2C02F49, BODY, "mov qword ptr [rsp + 0x28], 1", "users length 1"),
    (0x2C02F52, BODY, "mov eax, dword ptr [rcx + 8]", "time re-read after the step"),
    (0x2C02F59, BODY, "mov rax, qword ptr [rcx]", "time re-read after the step"),
    (0x2C02F6E, BODY, "mov edx, 0xb0", "0xb0-byte delta moved"),
    (0x2C02F76, BODY, "call qword ptr [rip + 0x38dc58c]", "memcpy"),
    (0x2C02F7C, BODY, "lea rsi, [rsp + 0x18]", "RSI = users"),
    (0x2C02F81, BODY, "lea rdx, [rsp + 8]", "RDX = time"),
    (0x2C02F86, BODY, "lea rcx, [rsp + 0x30]", "RCX = hash (result +3..+0x23)"),
    (0x2C02F8B, BODY, "mov rdi, r14", "RDI = sink self"),
    (0x2C02F8E, BODY, "mov r8, r15", "R8 = delta"),
    (0x2C02F91, BODY, "call qword ptr [rip + 0x38e3b39]", "sink through slot 0x64e6ad0"),
    (0x2C02F97, BODY, "mov word ptr [rbx], 0x1a2", "success writes the word only"),
    (0x2C02F9E, BODY, "mov word ptr [rbx], 0x154", "Invalid input number"),
    (0x2C02FA3, BODY, "mov qword ptr [rbx + 8], r12", "with the usd at +8"),
    (0x2C02FB1, BODY, "movups xmmword ptr [rbx + 0x60], xmm0", "forward bytes 0x60..0x70"),
    (0x2C02FF6, BODY, "mov word ptr [rbx], cx", "forward the word"),
    (0x2C02FF9, BODY, "mov byte ptr [rbx + 2], al", "forward byte 2"),
    (0x2C03010, BODY, "mov edi, 1", "allocation failure: align 1"),
    (0x2C03015, BODY, "mov esi, 0x14", "allocation failure: size 0x14"),
    (0x2C0301A, BODY, "call qword ptr [rip + 0x38dc470]", "allocation failure slot 0x64df490"),
    (0x2C03022, BODY, "mov word ptr [rsp + 0x50], 0x156", "Err value for the unwrap"),
    (0x2C03029, BODY, "lea rdi, [rip - 0x242fe1e]", "unwrap message 0x7d3212"),
    (0x2C03030, BODY, "lea rcx, [rip + 0x38895c1]", "Debug vtable 0x648c5f8"),
    (0x2C03037, BODY, "lea r8, [rip + 0x3888952]", "Location 0x648b990"),
    (0x2C03043, BODY, "mov esi, 0x2b", "message length 43"),
    (0x2C03048, BODY, "call qword ptr [rip + 0x38dc652]", "unwrap failure slot 0x64df6a0"),
    (0x2C0304E, BODY, "ud2", "no return"),
    (0x54F2873, RECORDING, "add rsi, 0x1710", "Bridge2 at +0x1710 in this instantiation"),
    (0x54F287A, RECORDING, "lea r8, [r14 + 0x4a78]", "staking history at +0x4a78"),
    (0x54F28A2, RECORDING, "call qword ptr [rip + 0xff51c0]", "same state step slot 0x64e7a68"),
    (0x54F28E6, RECORDING, "cmp qword ptr [r14 + 0x1340], 0", "clearinghouse count at +0x1340"),
    (0x54F28F4, RECORDING, "mov r13, qword ptr [r15 + 0x20]", "nonce at input +0x20"),
    (0x54F290E, RECORDING, "mov r12, qword ptr [r14 + 0x1338]", "perp DEX 0 at +0x1338"),
    (0x54F292C, RECORDING, "movsd xmm0, qword ptr [r12 + 0x4c0]", "same fee field"),
    (0x54F295F, RECORDING, "movsd qword ptr [rsp + 0x88], xmm0", "delta +0x08 usdc"),
    (0x54F2968, RECORDING, "mov qword ptr [rsp + 0x90], r13", "delta +0x10 nonce"),
    (0x54F2970, RECORDING, "movsd qword ptr [rsp + 0x98], xmm1", "delta +0x18 fee"),
    (0x54F2979, RECORDING, "movabs rax, 0x8000000000000000", "niche index 0"),
    (0x54F2983, RECORDING, "mov qword ptr [rsp + 0x80], rax", "delta +0x00 tag"),
    (0x54F29A3, RECORDING, "add r14, 0x7c0", "sink self = +0x7c0"),
    (0x54F29FD, RECORDING, "lea rcx, [rsp + 0x40]", "RCX = hash"),
    (0x54F2A02, RECORDING, "lea r8, [rsp + 0x80]", "R8 = delta"),
    (0x54F2A0D, RECORDING, "call qword ptr [rip + 0xff9205]", "recording sink slot 0x64ebc18"),
    (0x54F2A13, RECORDING, "mov word ptr [rbx], 0x1a2", "success word"),
    (0x3FBB2AB, SINK, "mov r14, r8", "delta"),
    (0x3FBB2AE, SINK, "mov rbx, rsi", "users"),
    (0x3FBB2B1, SINK, "mov rsi, qword ptr [r8]", "delta word 0"),
    (0x3FBB2B4, SINK, "movabs rcx, 0x8000000000000000", "niche base"),
    (0x3FBB2C4, SINK, "mov eax, 0x15", "dataful variant 0x15"),
    (0x3FBB2C9, SINK, "cmovs rax, rcx", "niche index"),
    (0x3FBB2D3, SINK, "cmp rax, 0x17", "24-entry table"),
    (0x3FBB2DD, SINK, "lea rcx, [rip - 0x37fb94c]", "release table 0x7bf998"),
    (0x3FBB2EB, SINK, "jmp rax", "per-variant release"),
    (0x3FBB3A4, SINK, "mov rax, qword ptr [rbx]", "users capacity"),
    (0x3FBB3B0, SINK, "shl rax, 2", "capacity * 4"),
    (0x3FBB3B4, SINK, "lea rsi, [rax + rax*4]", "capacity * 20 bytes"),
    (0x3FBB3C8, SINK, "jmp qword ptr [rip + 0x25240d2]", "release slot 0x64df4a0 (tail call)"),
    (0x51FB321, 0x51FB310, "mov r15, r8", "delta"),
    (0x51FB324, 0x51FB310, "mov r13, rcx", "hash"),
    (0x51FB327, 0x51FB310, "mov rbp, rdx", "time"),
    (0x51FB32A, 0x51FB310, "mov r14, rsi", "users"),
    (0x51FB32D, 0x51FB310, "mov rbx, rdi", "self"),
    (0x51FB356, 0x51FB310, "mov edx, 0xb0", "delta copied"),
    (0x51FB367, 0x51FB310, "xor eax, eax", "zero"),
    (0x51FB369, 0x51FB310, "cmp rax, qword ptr [rbx + 0x798]", "0 - word overflows only for 2^63"),
    (0x51FB370, 0x51FB310, "jno 0x51fb39e", "present: record"),
    (0x51FB394, 0x51FB310, "call 0x51c1890", "absent: delta released"),
    (0x51FB39E, 0x51FB310, "movzx eax, byte ptr [rbx + 0xb68]", "untraced byte at self +0xb68"),
    (0x51FB3AE, 0x51FB310, "call qword ptr [rip + 0x12e55dc]", "untraced slot 0x64e0990"),
    (0x51FB3B4, 0x51FB310, "lea r12, [rbx + 0x798]", "recorder"),
    (0x51FB3BB, 0x51FB310, "mov eax, dword ptr [rbp + 8]", "time bytes 8..12"),
    (0x51FB3D1, 0x51FB310, "movups xmm0, xmmword ptr [r13]", "hash bytes 0..16"),
    (0x51FB42D, 0x51FB310, "mov edx, 0xc8", "users and delta, 0xc8 bytes"),
    (0x51FB46E, 0x51FB310, "call 0x51ca4e0", "record"),
    (0x2A8B2F9, 0x2A8B2E0, "cmp rdx, qword ptr [rdi + 0x7d0]", "index against the count"),
    (0x2A8B302, 0x2A8B2E0, "imul rbx, rdx, 0x510", "0x510-byte clearinghouses"),
    (0x2A8B309, 0x2A8B2E0, "add rbx, qword ptr [rdi + 0x7c8]", "base at Exchange +0x7c8"),
    (0x2A8B310, 0x2A8B2E0, "mov word ptr [rsp], 0x156", "same eager Err value"),
    (0x2A8B319, 0x2A8B2E0, "call 0x44e0810", "same release"),
    (0x2A8B33B, 0x2A8B2E0, "lea r8, [rip + 0x3a0064e]", "same Location 0x648b990"),
    (0x44E0815, 0x44E0810, "movzx eax, word ptr [rdi]", "error word"),
    (0x44E0818, 0x44E0810, "cmp eax, 0xef", "0x156 is above"),
    (0x44E081D, 0x44E0810, "jg 0x44e084b", "taken for 0x156"),
    (0x44E084B, 0x44E0810, "cmp eax, 0x15f", "0x156 is not above"),
    (0x44E0850, 0x44E0810, "jg 0x44e08a5", "not taken for 0x156"),
    (0x44E0852, 0x44E0810, "add eax, 0xffffff10", "0x156 - 0xf0 = 0x66"),
    (0x44E0857, 0x44E0810, "cmp eax, 0x19", "table covers 0..0x19"),
    (0x44E085A, 0x44E0810, "ja 0x44e09ca", "0x66: nothing to release"),
    (0x44E09CA, 0x44E0810, "pop rbx", "return path"),
    (0x44E09CF, 0x44E0810, "ret", "return"),
    (0x46EF6E0, 0x46EF6D0, "lea rax, [rip - 0x11ed7]", "argument formatter 0x46dd810"),
    (0x46EF6FF, 0x46EF6D0, "call qword ptr [rip + 0x1deffeb]", "fmt::write slot 0x64df6f0"),
    (0x46DD810, 0x46DD810, "mov rdi, qword ptr [rdi]", "deref"),
    (0x46DD813, 0x46DD810, "jmp qword ptr [rip + 0x1e05087]", "Display slot 0x64e28a0"),
    (0x46EF714, 0x46EF710, "movzx eax, word ptr [rdi]", "error word"),
    (0x46EF717, 0x46EF710, "lea rcx, [rip - 0x3f16b02]", "message table 0x7d8c1c"),
    (0x46F0908, 0x46EF710, "lea rsi, [rip - 0x3f12bd9]", "0x154 text 0x7ddd36"),
    (0x46F090F, 0x46EF710, "mov edx, 0x14", "20 bytes"),
    (0x46F0D6F, 0x46EF710, "lea rsi, [rip - 0x429b4d6]", "0x156 text 0x4558a0"),
    (0x46F0D76, 0x46EF710, "mov edx, 0x10", "16 bytes"),
    (0x53D3009, 0x53D2FF0, "xor rcx, rax", "niche index"),
    (0x53D300F, 0x53D2FF0, "mov eax, 0x15", "dataful variant 0x15"),
    (0x53D3014, 0x53D2FF0, "cmovs rax, rcx", "niche index"),
    (0x53D3018, 0x53D2FF0, "lea rcx, [rip - 0x4aaf86b]", "arm table 0x9237b4"),
    (0x53D3053, 0x53D2FF0, "lea rsi, [rip - 0x4f78f16]", "key type (0x45a144)"),
    (0x53D305A, 0x53D2FF0, "lea rcx, [rip - 0x4f79ec1]", "value withdraw (0x4591a0)"),
    (0x53D306B, 0x53D2FF0, "mov r8d, 8", "8 bytes"),
    (0x53D308A, 0x53D2FF0, "lea rcx, [rbx + 8]", "+0x08"),
    (0x53D308E, 0x53D2FF0, "lea rsi, [rip - 0x4f79139]", "usdc (0x459f5c)"),
    (0x53D309F, 0x53D2FF0, "call 0x507efc0", "float entry"),
    (0x53D30B8, 0x53D2FF0, "lea rcx, [rbx + 0x10]", "+0x10"),
    (0x53D30BC, 0x53D2FF0, "lea rsi, [rip - 0x4aaeb0e]", "nonce (0x9245b5)"),
    (0x53D30CD, 0x53D2FF0, "call 0x5079ee0", "integer entry"),
    (0x53D30E6, 0x53D2FF0, "add rbx, 0x18", "+0x18"),
    (0x53D30EA, 0x53D2FF0, "jmp 0x53d38ed", "shared fee tail"),
    (0x53D38ED, 0x53D2FF0, "lea rsi, [rip - 0x4aae663]", "fee (0x925291)"),
    (0x53D38F9, 0x53D2FF0, "mov edx, 3", "3 bytes"),
    (0x53D38FE, 0x53D2FF0, "jmp 0x53d3fc2", "tail"),
    (0x53D3FC2, 0x53D2FF0, "mov rcx, rbx", "value pointer +0x18"),
    (0x53D3FC5, 0x53D2FF0, "call 0x507efc0", "float entry"),
    (0x4481B6D, 0x4481B40, "mov edx, 0x13", "19 fields"),
    (0x4481BA0, 0x4481B40, "mov edx, 0x13", "19 fields"),
    (0x4481F1E, 0x4481B40, "mov r8, qword ptr [r15 + 0x4b8]", "adl_shortfall_remaining at +0x4b8"),
    (0x4481F25, 0x4481B40, "lea rdx, [rip - 0x3cb0507]", "0x7d1a25"),
    (0x4481F46, 0x4481B40, "mov r8, qword ptr [r15 + 0x4c0]", "bridge2_withdraw_fee at +0x4c0"),
    (0x4481F4D, 0x4481B40, "lea rdx, [rip - 0x3cb0518]", "0x7d1a3c"),
    (0x4481F57, 0x4481B40, "mov ecx, 0x14", "20 bytes"),
    (0x419E32B, 0x419E240, "call 0x4481b40", "element serializer"),
    (0x419E37C, 0x419E240, "add r12, 0x510", "0x510-byte stride"),
    (0x419E448, 0x419E240, "add rbp, -0x510", "0x510-byte stride"),
]

RIP_TARGETS = {
    0x2C02E38: 0x64E7A68, 0x2C02E8A: 0x4599A0, 0x2C02EB9: 0x451210, 0x2C02EC0: 0x450170,
    0x2C02ED4: 0x4599A0, 0x2C02F12: 0x64DF480, 0x2C02F76: 0x64DF508, 0x2C02F91: 0x64E6AD0,
    0x2C0301A: 0x64DF490, 0x2C03029: 0x7D3212, 0x2C03030: 0x648C5F8, 0x2C03037: 0x648B990,
    0x2C03048: 0x64DF6A0, 0x54F28A2: 0x64E7A68, 0x54F2A0D: 0x64EBC18, 0x3FBB2DD: 0x7BF998,
    0x3FBB3C8: 0x64DF4A0, 0x2A8B33B: 0x648B990, 0x46EF6E0: 0x46DD810, 0x46EF6FF: 0x64DF6F0,
    0x46DD813: 0x64E28A0, 0x46EF717: 0x7D8C1C, 0x46F0908: 0x7DDD36, 0x46F0D6F: 0x4558A0,
    0x53D3018: 0x9237B4, 0x53D3053: 0x45A144, 0x53D305A: 0x4591A0, 0x53D308E: 0x459F5C,
    0x53D30BC: 0x9245B5, 0x53D38ED: 0x925291, 0x4481F25: 0x7D1A25, 0x4481F4D: 0x7D1A3C,
    0x51FB3AE: 0x64E0990,
}

SLOTS = {
    0x64E7A68: "RELATIVE 0x44d7b10", 0x64E6AD0: "RELATIVE 0x3fbb2a0", 0x64EBC18: "RELATIVE 0x51fb310",
    0x64DF480: "RELATIVE 0x6355830", 0x64DF490: "RELATIVE 0x141e251", 0x64DF4A0: "RELATIVE 0x635de30",
    0x64DF508: "GLOB_DAT memcpy", 0x64DF6A0: "RELATIVE 0x1680c30", 0x64DF6F0: "RELATIVE 0x1680500",
    0x64E28A0: "RELATIVE 0x46ef710", 0x64E0990: "RELATIVE 0x1629690",
}

DATA = {
    0x4599A0: struct.pack("<d", 1e6),
    0x451210: struct.pack("<IIII", 0x43300000, 0x45300000, 0, 0),
    0x450170: struct.pack("<dd", 2.0**52, 2.0**84),
    0x7D3212: b"called `Result::unwrap()` on an `Err` value",
    0x4558A0: b"Invalid perp DEX",
    0x7DDD36: b"Invalid input number",
    0x45A144: b"type",
    0x4591A0: b"withdraw",
    0x459F5C: b"usdc",
    0x9245B5: b"nonce",
    0x925291: b"fee",
    0x925286: b"LedgerDelta",
    0x7D1A25: b"adl_shortfall_remaining",
    0x7D1A3C: b"bridge2_withdraw_fee",
    0x5CAD64: b"struct Clearinghouse with 19 elements",
}

# (table, index, expected target)
JUMP_TABLES = [
    (0x7BF998, 0, 0x3FBB3A4),
    (0x9237B4, 0, 0x53D3028),
    (0x7D8C1C, 0x154, 0x46F08FD),
    (0x7D8C1C, 0x156, 0x46F0D64),
]
LOCATIONS = {0x648B990: ("l1/src/dex_registry/clearinghouses.rs", 11, 29)}
VTABLE = 0x648C5F8
VTABLE_WANT = {"drop": "0x44e0810", "size": "0x70", "align": "0x10", "fmt": "0x46ef6d0"}

# Direct calls (E8) and indirect calls (FF 15) through the slots.
CENSUS_E8 = {
    BODY: [0x2BDBD73, 0x2C08451],
    DUPLICATE: [0x551FB28, 0x55F9C6F],
    RECORDING: [0x551C978, 0x55FAD3F],
}
CENSUS_SLOTS = {0x64E7A68: 3, 0x64E6AD0: 52, 0x64EBC18: 26}
# Callee-saved pushes, the alignment `push rax`, RSI (users) and R8 (delta).
ENTRY_READS_WANT = ["r12", "r13", "r14", "r15", "r8", "rax", "rbp", "rbx", "rsi", "rsp"]

# (name, va, replacement byte, address expected in the failure)
CONTROLS = [
    ("arm 47 copy offset", 0x2BDBD69, 0xF8, 0x2BDBD65),
    ("amount bound", 0x2C02DEC, 0xCD, 0x2C02DEA),
    ("jae to jb", 0x2C02DF8, 0x82, 0x2C02DF7),
    ("Bridge2 offset", 0x2C02E06, 0xA8, 0x2C02E03),
    ("Ok word 0x1a3", 0x2C02E5E, 0xA3, 0x2C02E5C),
    ("flag 2", 0x2C02E69, 0x02, 0x2C02E68),
    ("count offset", 0x2C02E73, 0xD8, 0x2C02E70),
    ("fee field +0x4c8", 0x2C02EB5, 0xC8, 0x2C02EAF),
    ("scale changed", 0x4599A5, 0x85, 0x4599A0),
    ("niche index 1", 0x2C02EFD, 0x01, 0x2C02EFB),
    ("user from +0x34", 0x2C02F37, 0x34, 0x2C02F33),
    ("sink slot moved", 0x2C02F93, 0x3A, 0x2C02F91),
    ("duplicate flag 2", 0x54F2BA9, 0x02, 0x54F2BA8),
    ("sink writes memory", 0x3FBB2B2, 0x89, 0x3FBB2B1),
    ("sink reads rdi", 0x3FBB2B0, 0xFB, 0x3FBB2AE),
    ("release table entry 0", 0x7BF998, 0x00, 0x7BF998),
    ("withdraw renamed", 0x4591A0, 0x57, 0x4591A0),
    ("Location line 12", 0x648B9A0, 0x0C, 0x648B990),
    ("0x156 text length", 0x46F0D77, 0x11, 0x46F0D76),
    ("recorder option offset", 0x51FB36C, 0x90, 0x51FB369),
    ("Clearinghouse field +0x4c8", 0x4481F49, 0xC8, 0x4481F46),
]


class Image:
    def __init__(self, data, patches=None):
        self.data = data
        self.patches = patches or {}
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        rows = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
        names = rows[shstrndx][4]
        self.secs = {}
        for r in rows:
            end = data.index(b"\0", names + r[0])
            self.secs[data[names + r[0]:end].decode()] = {"type": r[1], "addr": r[3], "offset": r[4], "size": r[5]}

    def off(self, va):
        for s in self.secs.values():
            if s["type"] != 8 and s["addr"] and s["addr"] <= va < s["addr"] + s["size"]:
                return s["offset"] + va - s["addr"]
        raise ValueError(f"{va:#x} is outside the section table")

    def read(self, va, n):
        o = self.off(va)
        out = bytearray(self.data[o:o + n])
        for a, b in self.patches.items():
            if va <= a < va + n:
                out[a - va] = b
        return bytes(out)


def leb(b, i, signed):
    r = s = 0
    while True:
        x = b[i]
        i += 1
        r |= (x & 0x7F) << s
        s += 7
        if x < 0x80:
            return (r - (1 << s) if signed and x & 0x40 else r), i


def fde_range(img, start):
    h = img.secs[".eh_frame_hdr"]
    hdr = img.data[h["offset"]:h["offset"] + h["size"]]
    if tuple(hdr[:4]) != (1, 0x1B, 0x03, 0x3B):
        raise ValueError("unexpected .eh_frame_hdr encodings")
    count = struct.unpack_from("<I", hdr, 8)[0]
    table = np.frombuffer(hdr, dtype="<i4", count=2 * count, offset=12).reshape(count, 2)
    locs = h["addr"] + table[:, 0].astype(np.int64)
    k = int(np.searchsorted(locs, start))
    if k >= count or int(locs[k]) != start:
        raise ValueError(f"no FDE starts at {start:#x}")
    fde = h["addr"] + int(table[k, 1])
    _, cie_delta, pc_rel, pc_len = struct.unpack("<IiiI", img.read(fde, 16))
    cie = fde + 4 - cie_delta
    clen = struct.unpack("<I", img.read(cie, 4))[0]
    c = img.read(cie, 4 + clen)
    if struct.unpack_from("<I", c, 4)[0] != 0:
        raise ValueError("bad CIE id")
    nul = c.index(b"\0", 9)
    aug = c[9:nul].decode()
    i = leb(c, leb(c, nul + 1, False)[1], True)[1]
    i = i + 1 if c[8] == 1 else leb(c, i, False)[1]
    enc = None
    if aug.startswith("z"):
        i = leb(c, i, False)[1]
        for ch in aug[1:]:
            if ch == "R":
                enc, i = c[i], i + 1
            elif ch == "L":
                i += 1
            elif ch == "P":
                i += 1 + {0x03: 4, 0x0B: 4, 0x04: 8, 0x0C: 8, 0x00: 8}[c[i] & 0x0F]
            else:
                raise ValueError(f"augmentation {aug}")
    begin = fde + 8 + pc_rel
    if enc != 0x1B or begin != start:
        raise ValueError(f"FDE at {fde:#x} does not encode {start:#x}")
    return begin, begin + pc_len


def relocations(img):
    r = img.secs[".rela.dyn"]
    return np.frombuffer(img.data, dtype=[("off", "<u8"), ("info", "<u8"), ("add", "<i8")],
                         count=r["size"] // 24, offset=r["offset"])


def symbol_name(img, index):
    d, s = img.secs[".dynsym"], img.secs[".dynstr"]
    name = struct.unpack_from("<I", img.data, d["offset"] + 24 * index)[0]
    end = img.data.index(b"\0", s["offset"] + name)
    return img.data[s["offset"] + name:end].decode()


def rip_target(ins):
    m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
    if not m:
        return None
    return ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)


def text(ins):
    return f"{ins.mnemonic} {ins.op_str}".strip()


def normalized(ins, base):
    """Instruction text with RIP targets absolute and direct branches relative to base."""
    t = text(ins)
    target = rip_target(ins)
    if target is not None:
        t = re.sub(r"\[rip [+-] 0x[0-9a-f]+\]", f"[{target:#x}]", t)
    if ins.mnemonic.startswith("j") and re.fullmatch(r"0x[0-9a-f]+", ins.op_str):
        t = f"{ins.mnemonic} +{int(ins.op_str, 16) - base:#x}"
    return t


CANON = {}
for full in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"):
    stem = full[1:]
    names = {full, "e" + stem}
    if stem in ("ax", "bx", "cx", "dx"):
        names |= {stem, stem[0] + "l", stem[0] + "h"}
    else:
        names |= {stem, stem + "l"}
    for n in names:
        CANON[n] = full
for k in range(8, 16):
    for suffix in ("", "d", "w", "b"):
        CANON[f"r{k}{suffix}"] = f"r{k}"
VOLATILE = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}


def sink_analysis(img, insns, table, entries):
    """Def-use pass: entry registers read before any write, and memory writes."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    by_va = {i.address: i for i in insns}
    order = sorted(by_va)
    targets = [table + struct.unpack("<i", img.read(table + 4 * k, 4))[0] for k in range(entries)]
    succ = {}
    for n, va in enumerate(order):
        ins = by_va[va]
        nxt = order[n + 1] if n + 1 < len(order) else None
        out = []
        if ins.mnemonic == "ret" or (ins.mnemonic == "jmp" and "qword ptr" in ins.op_str):
            pass
        elif ins.mnemonic == "jmp" and ins.op_str == "rax":
            out = list(targets)
        elif ins.mnemonic.startswith("j"):
            out.append(int(ins.op_str, 16))
            if ins.mnemonic != "jmp":
                out.append(nxt)
        elif ins.mnemonic != "int3" and nxt is not None:
            out.append(nxt)
        succ[va] = [t for t in out if t is not None]
    defined = {order[0]: frozenset()}
    work = [order[0]]
    reads, writes, calls = set(), [], set()
    seen_state = {}
    while work:
        va = work.pop()
        state = defined[va]
        if seen_state.get(va) == state:
            continue
        seen_state[va] = state
        ins = by_va.get(va)
        if ins is None:
            raise ValueError(f"successor {va:#x} is not an instruction start")
        d = md.disasm(ins.bytes, ins.address).__next__()
        rd, wr = d.regs_access()
        rd = {CANON.get(d.reg_name(r)) for r in rd} - {None}
        wr = {CANON.get(d.reg_name(r)) for r in wr} - {None}
        if d.mnemonic == "xor" and len(d.operands) == 2 and d.op_str.split(", ")[0] == d.op_str.split(", ")[1]:
            rd = set()
        for r in rd - state:
            reads.add((r, va))
        for op in d.operands:
            if op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE:
                writes.append(f"{va:#x}")
        new = set(state) | wr
        if d.mnemonic in ("call", "jmp") and "qword ptr" in d.op_str:
            calls.add(f"{rip_target(d):#x}")
            new |= VOLATILE
        for t in succ[va]:
            merged = frozenset(new) if t not in defined else defined[t] & frozenset(new)
            if defined.get(t) != merged or t not in seen_state:
                defined[t] = merged
                work.append(t)
    regs = sorted({r for r, _ in reads})
    first = {r: f"{min(v for q, v in reads if q == r):#x}" for r in regs}
    return {"entry_reads": regs, "first_read": first, "memory_writes": sorted(set(writes)),
            "slot_calls": sorted(calls), "release_table": [f"{t:#x}" for t in targets]}


def derive(img, rows):
    errors = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    record = {"fde": {}, "anchors": [], "rip_targets": {}, "slots": {}, "data": {}, "jump_tables": [],
              "locations": {}, "vtable": {}}
    decoded = {}
    for start in FUNCS:
        begin, end = fde_range(img, start)
        record["fde"][f"{start:#x}"] = f"{end:#x}"
        insns = list(md.disasm(img.read(begin, end - begin), begin))
        pos = insns[-1].address + insns[-1].size if insns else begin
        if pos != end:
            errors.append(f"{start:#x}: linear sweep stops at {pos:#x}, FDE ends at {end:#x}")
        decoded[start] = insns
    by_va = {fn: {i.address: i for i in v} for fn, v in decoded.items()}
    for va, fn, want, claim in ANCHORS:
        ins = by_va[fn].get(va)
        got = text(ins) if ins else None
        if got != want:
            errors.append(f"{va:#x}: expected '{want}', decoded '{got}'")
            continue
        record["anchors"].append({"va": f"{va:#x}", "bytes": ins.bytes.hex(), "text": want, "claim": claim})
        target = rip_target(ins)
        if target is not None:
            record["rip_targets"][f"{va:#x}"] = f"{target:#x}"
            if RIP_TARGETS.get(va) != target:
                errors.append(f"{va:#x}: RIP target {target:#x}")
    missing = set(RIP_TARGETS) - {int(k, 16) for k in record["rip_targets"]}
    for va in sorted(missing):
        errors.append(f"{va:#x}: RIP target not derived")

    record["listing_0x2c02dd0"] = [[f"{i.address:#x}", i.bytes.hex(), text(i)] for i in decoded[BODY]]
    a = [(i.address - BODY, normalized(i, BODY)) for i in decoded[BODY]]
    b = [(i.address - DUPLICATE, normalized(i, DUPLICATE)) for i in decoded[DUPLICATE]]
    diffs = [[f"{BODY + x[0]:#x}", x[1], f"{DUPLICATE + y[0]:#x}", y[1]] for x, y in zip(a, b) if x != y]
    if len(a) != len(b):
        diffs.append(["length", str(len(a)), "length", str(len(b))])
    record["duplicate_differences"] = diffs
    if diffs != [["0x2c03076", "call 0x2c97170", "0x54f2db6", "call 0x5631820"]]:
        errors.append("duplicate differs: " + "; ".join(f"{d[0]}/{d[2]}" for d in diffs))

    record["sink_analysis"] = sink_analysis(img, decoded[SINK], 0x7BF998, 0x18)
    s = record["sink_analysis"]
    if s["entry_reads"] != ENTRY_READS_WANT:
        errors.append("sink entry reads " + ", ".join(f"{r}@{s['first_read'][r]}" for r in s["entry_reads"]))
    if s["memory_writes"]:
        errors.append("sink memory writes at " + ", ".join(s["memory_writes"]))
    if s["slot_calls"] != ["0x64df4a0"]:
        errors.append(f"sink slot calls {s['slot_calls']}")

    for slot, want in SLOTS.items():
        hit = rows[rows["off"] == slot]
        kind = int(hit["info"][0]) & 0xFFFFFFFF if len(hit) == 1 else None
        got = (f"RELATIVE {int(hit['add'][0]):#x}" if kind == 8 else
               "GLOB_DAT " + symbol_name(img, int(hit["info"][0]) >> 32) if kind == 6 else None)
        record["slots"][f"{slot:#x}"] = got
        if got != want:
            errors.append(f"{slot:#x}: slot {got}")
    for va, want in DATA.items():
        got = img.read(va, len(want))
        record["data"][f"{va:#x}"] = got.hex() if va in (0x4599A0, 0x451210, 0x450170) else got.decode("latin-1")
        if got != want:
            errors.append(f"{va:#x}: data {got.hex()}")
    for table, index, want in JUMP_TABLES:
        got = table + struct.unpack("<i", img.read(table + 4 * index, 4))[0]
        record["jump_tables"].append({"table": f"{table:#x}", "index": f"{index:#x}", "target": f"{got:#x}"})
        if got != want:
            errors.append(f"{table:#x}[{index:#x}]: target {got:#x}")
    relative = rows[(rows["info"] & 0xFFFFFFFF) == 8]
    for loc, (suffix, line, col) in LOCATIONS.items():
        hit = relative[relative["off"] == loc]
        length, got_line, got_col = struct.unpack_from("<QII", img.read(loc, 24), 8)
        path = img.read(int(hit["add"][0]), length).decode() if len(hit) == 1 else ""
        record["locations"][f"{loc:#x}"] = {"path": path, "line": got_line, "col": got_col}
        if path != suffix or (got_line, got_col) != (line, col):
            errors.append(f"{loc:#x}: Location {path}:{got_line}:{got_col}")
    words = {}
    for k, name in enumerate(("drop", "size", "align", "fmt")):
        hit = relative[relative["off"] == VTABLE + 8 * k]
        words[name] = f"{int(hit['add'][0]):#x}" if len(hit) == 1 else f"{struct.unpack('<Q', img.read(VTABLE + 8 * k, 8))[0]:#x}"
    record["vtable"] = words
    if words != VTABLE_WANT:
        errors.append(f"{VTABLE:#x}: vtable {words}")
    return record, errors


def census(img, rows):
    t = img.secs[".text"]
    arr = np.frombuffer(img.data, dtype=np.uint8, count=t["size"], offset=t["offset"])
    base, n = t["addr"], t["size"]

    def rel32(pos, k):
        v = sum(arr[pos + k + i].astype(np.int64) << (8 * i) for i in range(4))
        return np.where(v >= 1 << 31, v - (1 << 32), v)

    e8 = np.flatnonzero(arr[:n - 4] == 0xE8)
    e8t = base + e8 + 5 + rel32(e8, 1)
    ff = np.flatnonzero(arr[:n - 6] == 0xFF)
    out, errors = {"e8": {}, "slot_calls": {}, "slot_jumps": {}}, []
    for target, want in CENSUS_E8.items():
        got = [f"{base + int(p):#x}" for p in e8[e8t == target]]
        out["e8"][f"{target:#x}"] = got
        if got != [f"{w:#x}" for w in want]:
            errors.append(f"{target:#x}: direct callers {got}")
    for op, key in ((0x15, "slot_calls"), (0x25, "slot_jumps")):
        s = ff[arr[ff + 1] == op]
        st = base + s + 6 + rel32(s, 2)
        for slot, count in CENSUS_SLOTS.items():
            sites = [f"{base + int(p):#x}" for p in s[st == slot]]
            out[key][f"{slot:#x}"] = sites
            if len(sites) != (count if key == "slot_calls" else 0):
                errors.append(f"{slot:#x}: {key} {len(sites)}")
    sink = out["slot_calls"]["0x64e6ad0"]
    out["0x64e6ad0_split"] = [sum(int(x, 16) < 0x3000000 for x in sink), sum(int(x, 16) >= 0x5000000 for x in sink)]
    return out, errors


def rust_constants(record, img):
    src = RUST.read_text()
    found = {}
    for name in ("AMOUNT_LIMIT", "WITHDRAW_DELTA_TAG"):
        m = re.search(rf"pub const {name}: u64 = (0x[0-9a-fA-F_]+);", src)
        found[name] = int(m.group(1).replace("_", ""), 16) if m else None
    for name in ("INVALID_INPUT_NUMBER", "INVALID_PERP_DEX"):
        m = re.search(rf"pub const {name}: u16 = (0x[0-9a-fA-F]+);", src)
        found[name] = int(m.group(1), 16) if m else None
    m = re.search(r"pub const DELTA_IMAGE_LEN: usize = (0x[0-9a-fA-F]+);", src)
    found["DELTA_IMAGE_LEN"] = int(m.group(1), 16) if m else None
    m = re.search(r"pub const USD_SCALE: f64 = ([0-9_.]+);", src)
    found["USD_SCALE"] = float(m.group(1).replace("_", "")) if m else None
    m = re.search(r'pub const MISSING_PERP_DEX_PANIC: &str =\s*"([^"]+)";', src)
    found["MISSING_PERP_DEX_PANIC"] = m.group(1) if m else None
    imm = {a["va"]: a["text"].split(", ")[-1] for a in record["anchors"]}
    want = {
        "AMOUNT_LIMIT": int(imm.get("0x2c02dea", "0x0"), 16),
        "WITHDRAW_DELTA_TAG": int(imm.get("0x2c02efb", "0x0"), 16),
        "INVALID_INPUT_NUMBER": int(imm.get("0x2c02f9e", "0x0"), 16),
        "INVALID_PERP_DEX": int(imm.get("0x2c02e9e", "0x0"), 16),
        "DELTA_IMAGE_LEN": int(imm.get("0x2c02f6e", "0x0"), 16),
        "USD_SCALE": struct.unpack("<d", img.read(0x4599A0, 8))[0],
        "MISSING_PERP_DEX_PANIC": (img.read(0x7D3212, 43) + b": " + img.read(0x4558A0, 16)).decode("latin-1"),
    }
    errors = [f"{k}: Rust {found[k]!r} != binary {want[k]!r}" for k in want if found[k] != want[k]]
    shown = {k: (f"{v:#x}" if isinstance(v, int) else v) for k, v in found.items()}
    return shown, errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=str(ROOT / TARGET))
    ap.add_argument("--write", action="store_true", help="rewrite records.json from the binary")
    args = ap.parse_args()
    data = Path(args.target).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != SIZE or digest != SHA256:
        sys.exit(f"target mismatch: {len(data)} bytes, sha256 {digest}")
    if hashlib.sha256(memoryview(data)[:-1]).hexdigest() == SHA256:
        sys.exit("control failed: truncated target accepted")
    shown = Path(args.target).resolve()
    shown = shown.relative_to(ROOT) if shown.is_relative_to(ROOT) else shown.name
    print(f"target {shown}: {SIZE} bytes, sha256 {digest}")
    print(f"capstone {capstone.__version__}, numpy {np.__version__}, python {sys.version.split()[0]}")

    img = Image(data)
    rows = relocations(img)
    record, errors = derive(img, rows)
    record["census"], census_errors = census(img, rows)
    errors += census_errors
    record["rust_constants"], rust_errors = rust_constants(record, img)
    errors += rust_errors
    record = {"target": {"path": TARGET, "sha256": SHA256, "size": SIZE}, **record}

    for name, va, byte, witness in CONTROLS:
        if Image(data).read(va, 1)[0] == byte:
            errors.append(f"control '{name}' does not change {va:#x}")
            continue
        try:
            _, bad = derive(Image(data, {va: byte}), rows)
        except (ValueError, StopIteration, UnicodeDecodeError) as e:
            bad = [f"{witness:#x}: {e}"]
        if not any(f"{witness:#x}" in e for e in bad):
            errors.append(f"control '{name}' ({va:#x} -> {byte:#04x}) was not rejected at {witness:#x}")
    stale = dict(record)
    stale["anchors"] = record["anchors"][:-1]

    path = HERE / "records.json"
    rendered = json.dumps(record, indent=1) + "\n"
    if args.write:
        path.write_text(rendered)
    elif not path.exists() or path.read_text() != rendered:
        errors.append("records.json differs from the re-derived record")
    if json.dumps(stale, indent=1) + "\n" == rendered:
        errors.append("control failed: a dropped anchor matched")

    s = record["sink_analysis"]
    print(f"FDE ranges: {len(record['fde'])}; anchors: {len(record['anchors'])}/{len(ANCHORS)}; "
          f"RIP targets: {len(record['rip_targets'])}; listing 0x2c02dd0: {len(record['listing_0x2c02dd0'])} instructions")
    print(f"  duplicate 0x54f2b10 differences: {record['duplicate_differences']}")
    print(f"  sink 0x3fbb2a0 entry reads: {s['entry_reads']}; memory writes: {s['memory_writes']}; "
          f"slot calls: {s['slot_calls']}")
    for loc, v in record["locations"].items():
        print(f"  Location {loc}: {v['path']}:{v['line']}:{v['col']}")
    print(f"  vtable {VTABLE:#x}: {record['vtable']}")
    for j in record["jump_tables"]:
        print(f"  table {j['table']}[{j['index']}] -> {j['target']}")
    for slot, v in record["slots"].items():
        print(f"  slot {slot}: {v}")
    c = record["census"]
    for k, v in c["e8"].items():
        print(f"  direct callers of {k}: {v}")
    print("  calls through slots: " + "; ".join(f"{k}={len(v)}" for k, v in c["slot_calls"].items())
          + f" (0x64e6ad0 below 0x3000000 / at or above 0x5000000: {c['0x64e6ad0_split']})")
    print(f"  Rust constants: {record['rust_constants']}")
    print(f"negative controls: {len(CONTROLS)} single-byte patches + truncated target + dropped anchor")
    if errors:
        print("FAIL")
        for e in errors:
            print("  " + e)
        sys.exit(1)
    print("PASS")


if __name__ == "__main__":
    main()
