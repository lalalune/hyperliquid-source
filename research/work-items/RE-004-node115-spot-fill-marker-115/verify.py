#!/usr/bin/env python3
"""RE-004 #3913: which byte does node #115's spot match loop 0x23f0a80 store at fill +0x284?

Static only. capstone decodes the pinned bytes; flow.py builds the CFG of the FDE, tracks frame
offsets, frame writes and pointer escapes, and traces the stored byte back to its origin. The
binary is never executed. Without --write, records.json and validation.txt must equal the
regenerated text. MIT licensed.
"""

import hashlib
import json
import pathlib
import re
import struct
import sys

import capstone
from capstone import x86 as X

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))

import x86_115 as x  # noqa: E402
import flow as fl  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MATCH, BUILDER, SPECIAL, SETTLE = 0x23F0A80, 0x22EFA60, 0x421A520, 0x3C0C8B0
EXTENTS = {MATCH: 0x23F5453, BUILDER: 0x22EFEC0, SPECIAL: 0x421A67B, SETTLE: 0x3C0DAEE}
COPY_SLOT = 0x64DF508          # GLOB_DAT memcpy
SLOTS = {0x64E5AE8: SPECIAL, 0x64E4EF8: 0x3C479C0, 0x64E5B00: SETTLE, 0x64DF9F0: 0x5C87D50}
SLOT_CALLS = {0x23F1861: 0x64E5AE8, 0x23F2029: 0x64E4EF8, 0x23F2089: 0x64E5B00, 0x23F25C2: COPY_SLOT,
              0x5907396: 0x64E5B00, 0x590F0F6: 0x64E5B00,   # the twins call the same settlement
              0x22EFE8B: 0x64DF9F0, 0x50BDC99: 0x64DF9F0, 0x50BE9A9: 0x64DF9F0}   # the builders' escape calls
# Body rsp offset after each prologue instruction: 6 pushes, the 0x1000 probe and 0x4f8 more.
PROLOGUE = {0x23F0A80: 0x1528, 0x23F0A81: 0x1520, 0x23F0A83: 0x1518, 0x23F0A85: 0x1510, 0x23F0A87: 0x1508,
            0x23F0A89: 0x1500, 0x23F0A8A: 0x14F8, 0x23F0A91: 0x4F8, 0x23F0A99: 0x4F8}
EPILOGUE = (0x23F1278, 0x23F127F, 0x23F1280, 0x23F1282, 0x23F1284, 0x23F1286, 0x23F1288, 0x23F1289)
FILL = 0x2B0                    # frame offset of the fill the loop builds
MARKER = FILL + 0x284
STORE, STAGE_READ, STAGE, SIDE_READ, SIDE_SLOT = 0x23F1F0D, 0x23F184A, 0x23F1497, 0x23F1492, 0x50
TABLES = {0x23F0F76: (0x5EC7AC, 5), 0x23F1FD6: (0x5EC7C0, 4), 0x23F25E8: (0x5EC7C0, 4)}
RECORDS = {0x23F1D9F: 0x128, 0x23F1DBC: 0x128}   # 0x22efa60 writes one 0x128-byte record at rdi
FIRST_READ = 0x23F1F0D                             # the marker store: the fill is assembled
# The fill's word 0 is a discriminant: every iteration stores 2 (no fill), and only the path that
# builds a fill overwrites it (then the marker). The copy-out to frame 0x940 merges both paths; the
# copy back, the marker read, settlement and the output copy run only when the copied word is not 2.
# Review finding 1 (2026-12-17): the guard was not part of the evidence.
COPY_OUT, COPY_BACK = 0x23F1F36, 0x23F1FF4
USES = (0x23F2006, 0x23F2089, 0x23F20A4)          # marker read, settlement call, output copy

# The two other spot insert functions (RE-010-node115-exchange-spot-book-entry). The second twin's
# code is the first's moved by 0x7d60 bytes, and it calls the first twin's side-record builder
# moved by 0xd10. Both build the fill at frame 0x240.
TWIN, TWIN2, TWIN_BUILDER, TWIN2_BUILDER = 0x5905CF0, 0x590DA50, 0x50BD800, 0x50BE510
TWIN_EXTENTS = {TWIN: 0x5909B21, TWIN2: 0x5911881, TWIN_BUILDER: 0x50BDCCF, TWIN2_BUILDER: 0x50BE9DF}
TWIN_FILL = 0x240
TWIN_RECORDS = (0x59070C1, 0x59070E6)
TWIN_STORE, TWIN_SIDE_READ, TWIN_STAGE = 0x5907234, 0x5906B74, 0x59067BE
TWIN_USES = (0x590730D, 0x5907396, 0x59073B4)
TWIN_COPY_OUT, TWIN_COPY_BACK = 0x590725C, 0x59072FB
TWIN_CHAIN = [
    "rax at 0x5907234 <- 0x590722c movzx eax, byte ptr [rsp + 0xe0]",
    "frame 0xe0/1 at 0x590722c <- 0x59070c6 mov byte ptr [rsp + 0xe0], r15b",
    "r15 at 0x59070c6 <- 0x5906b74 movzx r15d, byte ptr [rsp + 0x584]",
    "frame 0x584/1 at 0x5906b74 <- 0x59067be mov byte ptr [rsp + 0x584], cl",
    "rcx at 0x59067be <- 0x59067b9 movzx ecx, byte ptr [rsp + 0x20]",
    "frame 0x20/1 at 0x59067b9 <- 0x5906026 mov byte ptr [rsp + 0x20], dil",
    "rdi at 0x5906026 <- 0x5905f46 movzx edi, byte ptr [rcx + 0xb2] (load rcx+0xb2/1)",
    "rcx at 0x5905f46 <- 0x5905f3e mov rcx, qword ptr [rsp + 0x80]",
    "frame 0x80/8 at 0x5905f3e <- 0x5905d41 mov qword ptr [rsp + 0x80], rdx",
    "argument rdx",
]
TWIN_MARKER_WRITERS = ["0x5907234 mov byte ptr [rsp + 0x4c4], al", "0x59072fb memcpy"]
TWIN_USERS = {"+0x100": ["frame 0x1110/20 at 0x590710a <- 0x59070c1 call 0x50bd800 record +0x100"],
              "+0x228": ["frame 0xec0/20 at 0x590711d <- 0x59070e6 call 0x50bd800 record +0x100"]}
TWIN_PAIR = {"rcx at 0x5906f0d": ["0x5906ede"], "rcx at 0x5906f58": ["0x5906ede"], "r12 at 0x5906f22": ["0x5906b7d"],
             "r12 at 0x5906f3f": ["0x5906b7d"], "r15 at 0x5906f3a": ["0x5906b74"]}
TWIN_STAGED = {"0x570": ["0x59067cd"], "0x580": ["0x59067dc"], "0x584": ["0x59067be"]}
TWIN_FACTS = [
    (0x5905D41, "mov qword ptr [rsp + 0x80], rdx"),
    (0x5905F3E, "mov rcx, qword ptr [rsp + 0x80]"),
    (0x5905F46, "movzx edi, byte ptr [rcx + 0xb2]"),
    (0x5906026, "mov byte ptr [rsp + 0x20], dil"),
    (0x59067B9, "movzx ecx, byte ptr [rsp + 0x20]"),
    (0x59067BE, "mov byte ptr [rsp + 0x584], cl"),
    (0x59067CD, "movaps xmmword ptr [rsp + 0x570], xmm0"),
    (0x59067DC, "mov dword ptr [rsp + 0x580], ecx"),
    (0x5906B74, "movzx r15d, byte ptr [rsp + 0x584]"),
    (0x5906B7D, "lea r12, [rbp + 0xf8]"),
    (0x5906EDE, "lea rcx, [rsp + 0x570]"),
    (0x5906F0D, "mov eax, dword ptr [rcx + 0x10]"),
    (0x5906F10, "mov dword ptr [rsp + 0x730], eax"),
    (0x5906F17, "movups xmm0, xmmword ptr [rcx]"),
    (0x5906F1A, "movaps xmmword ptr [rsp + 0x720], xmm0"),
    (0x5906F22, "mov eax, dword ptr [r12 + 0x10]"),
    (0x5906F27, "lea rdx, [rsp + 0x734]"),
    (0x5906F2F, "mov dword ptr [rdx + 0x10], eax"),
    (0x5906F32, "movups xmm0, xmmword ptr [r12]"),
    (0x5906F37, "movups xmmword ptr [rdx], xmm0"),
    (0x5906F3A, "test r15b, r15b"),
    (0x5906F3D, "je 0x5906fac"),
    (0x5906F3F, "mov eax, dword ptr [r12 + 0x10]"),
    (0x5906F44, "mov dword ptr [rsp + 0x830], eax"),
    (0x5906F4B, "movups xmm0, xmmword ptr [r12]"),
    (0x5906F50, "movaps xmmword ptr [rsp + 0x820], xmm0"),
    (0x5906F58, "mov eax, dword ptr [rcx + 0x10]"),
    (0x5906F5B, "lea rdx, [rsp + 0x834]"),
    (0x5906F63, "mov dword ptr [rdx + 0x10], eax"),
    (0x5906F66, "movups xmm0, xmmword ptr [rcx]"),
    (0x5906F69, "movups xmmword ptr [rdx], xmm0"),
    (0x5906F6C, "mov rax, qword ptr [rsp + 0x840]"),
    (0x5906F74, "mov qword ptr [rsp + 0x5c0], rax"),
    (0x5906F7C, "movdqa xmm0, xmmword ptr [rsp + 0x820]"),
    (0x5906F85, "mov eax, dword ptr [rsp + 0x830]"),
    (0x5906F8C, "mov dword ptr [rsp + 0x5b0], eax"),
    (0x5906F93, "mov rax, qword ptr [rsp + 0x834]"),
    (0x5906F9B, "mov qword ptr [rsp + 0x5b4], rax"),
    (0x5906FA3, "mov eax, dword ptr [rsp + 0x83c]"),
    (0x5906FAA, "jmp 0x5906fea"),
    (0x5906FAC, "mov rax, qword ptr [rsp + 0x740]"),
    (0x5906FB4, "mov qword ptr [rsp + 0x5c0], rax"),
    (0x5906FBC, "movdqa xmm0, xmmword ptr [rsp + 0x720]"),
    (0x5906FC5, "mov eax, dword ptr [rsp + 0x730]"),
    (0x5906FCC, "mov dword ptr [rsp + 0x5b0], eax"),
    (0x5906FD3, "mov rax, qword ptr [rsp + 0x734]"),
    (0x5906FDB, "mov qword ptr [rsp + 0x5b4], rax"),
    (0x5906FE3, "mov eax, dword ptr [rsp + 0x73c]"),
    (0x5906FEA, "mov dword ptr [rsp + 0x5bc], eax"),
    (0x5906FF1, "movdqa xmmword ptr [rsp + 0x5a0], xmm0"),
    (0x5906FFA, "lea rax, [rsp + 0x5a0]"),
    (0x5907002, "mov qword ptr [rsp + 0x6c0], rax"),
    (0x59070AF, "lea rdi, [rsp + 0x1010]"),
    (0x59070B7, "lea rsi, [rsp + 0x6c0]"),
    (0x59070BF, "xor edx, edx"),
    (0x59070C1, "call 0x50bd800"),
    (0x59070C6, "mov byte ptr [rsp + 0xe0], r15b"),
    (0x59070CE, "lea rbx, [rsp + 0xdc0]"),
    (0x59070D6, "mov rdi, rbx"),
    (0x59070D9, "lea rsi, [rsp + 0x6c0]"),
    (0x59070E1, "mov edx, 1"),
    (0x59070E6, "call 0x50bd800"),
    (0x590722C, "movzx eax, byte ptr [rsp + 0xe0]"),
    (0x5907234, "mov byte ptr [rsp + 0x4c4], al"),
    (0x590730D, "movzx ecx, byte ptr [rsp + 0x4c4]"),
    # The discriminant guard: 2 = no fill, the store path, the copy-out, the reload and the copy back.
    (0x5906B12, "mov qword ptr [rsp + 0x240], 2"),
    (0x5907165, "mov rbx, qword ptr [rsp + 0xdc0]"),
    (0x5907196, "cmp rbx, 2"),
    (0x590719A, "je 0x5907a37"),
    (0x59071DE, "mov qword ptr [rsp + 0x240], rbx"),
    (0x5907240, "mov edx, 0x2b8"),
    (0x5907245, "lea rdi, [rsp + 0xb00]"),
    (0x590724D, "lea rsi, [rsp + 0x240]"),
    (0x590725C, "call rbx"),
    (0x5907280, "mov rax, qword ptr [rsp + 0xb00]"),
    (0x59072C5, "cmp rax, 2"),
    (0x59072CE, "jne 0x59072e6"),
    (0x59072E6, "mov edx, 0x288"),
    (0x59072EB, "lea rdi, [rsp + 0x240]"),
    (0x59072F3, "lea rsi, [rsp + 0xb00]"),
    (0x59072FB, "call rbx"),
] + [
    (0x50BD811, "mov ebp, edx"),
    (0x50BD816, "mov rbx, rdi"),
    (0x50BD819, "mov rax, qword ptr [rsi]"),
    (0x50BD81C, "xor ecx, ecx"),
    (0x50BD81E, "test edx, edx"),
    (0x50BD820, "mov edx, 0x14"),
    (0x50BD825, "cmove rdx, rcx"),
    (0x50BD829, "mov ecx, dword ptr [rax + rdx + 0x10]"),
    (0x50BD82D, "mov dword ptr [rsp + 0x80], ecx"),
    (0x50BD834, "movups xmm0, xmmword ptr [rax + rdx]"),
    (0x50BD838, "movaps xmmword ptr [rsp + 0x70], xmm0"),
    (0x50BDBB7, "mov eax, dword ptr [rsp + 0x80]"),
    (0x50BDBBE, "mov dword ptr [rbx + 0x110], eax"),
    (0x50BDBC4, "movaps xmm0, xmmword ptr [rsp + 0x70]"),
    (0x50BDBC9, "movups xmmword ptr [rbx + 0x100], xmm0"),
    (0x50BDBD0, "mov qword ptr [rbx], 1"),
    (0x50BDC60, "mov qword ptr [rsp + 0x68], rcx"),
    (0x50BDC65, "lea rcx, [rsp + 0x68]"),
    (0x50BDC6A, "mov qword ptr [rsp + 0xa0], rcx"),
    (0x50BDC87, "lea rdx, [rsp + 0xa0]"),
]
# Side-record builders: the frame copy of users[edx] that reaches the record stores.
BUILDER_LOADS = {BUILDER: ((0x22EFDC0, 0x60, 16), (0x22EFDCC, 0x70, 4)),
                 TWIN_BUILDER: ((0x50BDBC4, 0x70, 16), (0x50BDBB7, 0x80, 4))}
BUILDER_REACHING = {BUILDER: {"0x22efdc0 frame 0x60": ["0x22efa95"], "0x22efdcc frame 0x70": ["0x22efa8d"]},
                    TWIN_BUILDER: {"0x50bdbc4 frame 0x70": ["0x50bd838"], "0x50bdbb7 frame 0x80": ["0x50bd82d"]}}
BUILDER_ESCAPES = {BUILDER: ["0x22efe5d memory 0x58"], TWIN_BUILDER: ["0x50bdc6a memory 0x68"]}

# Instruction facts (capstone, Intel syntax) the reading in README depends on.
FACTS = [
    # The order argument and its byte +0xb2.
    (0x23F0AEE, "mov qword ptr [rsp + 0x20], rdx"),
    (0x23F0C13, "mov rcx, qword ptr [rsp + 0x20]"),
    (0x23F0C31, "movzx edi, byte ptr [rcx + 0xb2]"),
    (0x23F0D00, "mov byte ptr [rsp + 0x50], dil"),
    # The same byte s picks book half +0xa8 + 0x20 * (s ^ 1) of the book in r13 (rsi at entry).
    (0x23F0AAE, "mov r13, rsi"),
    (0x23F0B5B, "mov qword ptr [rsp + 0x28], r13"),
    (0x23F0DC4, "movzx r9d, byte ptr [rsp + 0x50]"),
    (0x23F0DCA, "mov eax, r9d"),
    (0x23F0DCD, "xor al, 1"),
    (0x23F0DD2, "shl eax, 5"),
    (0x23F0DD5, "mov rdx, qword ptr [rsp + 0x28]"),
    (0x23F0DDA, "lea r12, [rax + rdx]"),
    (0x23F0DDE, "add r12, 0xa8"),
    # Staging: the incoming user at frame 0x700..0x714 and s at 0x714.
    (0x23F1492, "movzx edx, byte ptr [rsp + 0x50]"),
    (0x23F1497, "mov byte ptr [rsp + 0x714], dl"),
    (0x23F149E, "movups xmm0, xmmword ptr [r13]"),
    (0x23F14A3, "movaps xmmword ptr [rsp + 0x700], xmm0"),
    (0x23F14AB, "mov edx, dword ptr [r13 + 0x10]"),
    (0x23F14AF, "mov dword ptr [rsp + 0x710], edx"),
    (0x23F184A, "movzx ebp, byte ptr [rsp + 0x714]"),
    (0x23F1852, "lea r14, [rbx + 0xf8]"),
    (0x23F1859, "lea rdi, [rsp + 0x700]"),
    (0x23F1861, "call qword ptr [rip + 0x40f4281]"),
    # The participant pair at frame 0xe0: [incoming, resting] for s == 0, else [resting, incoming].
    (0x23F1BBE, "lea rcx, [rsp + 0x700]"),
    (0x23F1BED, "mov eax, dword ptr [rcx + 0x10]"),
    (0x23F1BF0, "mov dword ptr [rsp + 0x260], eax"),
    (0x23F1BF7, "movups xmm0, xmmword ptr [rcx]"),
    (0x23F1BFA, "movaps xmmword ptr [rsp + 0x250], xmm0"),
    (0x23F1C02, "mov eax, dword ptr [r14 + 0x10]"),
    (0x23F1C06, "lea rdx, [rsp + 0x264]"),
    (0x23F1C0E, "mov dword ptr [rdx + 0x10], eax"),
    (0x23F1C11, "movups xmm0, xmmword ptr [r14]"),
    (0x23F1C15, "movups xmmword ptr [rdx], xmm0"),
    (0x23F1C18, "test bpl, bpl"),
    (0x23F1C1B, "je 0x23f1c88"),
    (0x23F1C1D, "mov eax, dword ptr [r14 + 0x10]"),
    (0x23F1C21, "mov dword ptr [rsp + 0xcc0], eax"),
    (0x23F1C28, "movups xmm0, xmmword ptr [r14]"),
    (0x23F1C2C, "movaps xmmword ptr [rsp + 0xcb0], xmm0"),
    (0x23F1C34, "mov eax, dword ptr [rcx + 0x10]"),
    (0x23F1C37, "lea rdx, [rsp + 0xcc4]"),
    (0x23F1C3F, "mov dword ptr [rdx + 0x10], eax"),
    (0x23F1C42, "movups xmm0, xmmword ptr [rcx]"),
    (0x23F1C45, "movups xmmword ptr [rdx], xmm0"),
    (0x23F1C48, "mov rax, qword ptr [rsp + 0xcd0]"),
    (0x23F1C50, "mov qword ptr [rsp + 0x100], rax"),
    (0x23F1C58, "movdqa xmm0, xmmword ptr [rsp + 0xcb0]"),
    (0x23F1C61, "mov eax, dword ptr [rsp + 0xcc0]"),
    (0x23F1C68, "mov dword ptr [rsp + 0xf0], eax"),
    (0x23F1C6F, "mov rax, qword ptr [rsp + 0xcc4]"),
    (0x23F1C77, "mov qword ptr [rsp + 0xf4], rax"),
    (0x23F1C7F, "mov eax, dword ptr [rsp + 0xccc]"),
    (0x23F1C86, "jmp 0x23f1cc6"),
    (0x23F1C88, "mov rax, qword ptr [rsp + 0x270]"),
    (0x23F1C90, "mov qword ptr [rsp + 0x100], rax"),
    (0x23F1C98, "movdqa xmm0, xmmword ptr [rsp + 0x250]"),
    (0x23F1CA1, "mov eax, dword ptr [rsp + 0x260]"),
    (0x23F1CA8, "mov dword ptr [rsp + 0xf0], eax"),
    (0x23F1CAF, "mov rax, qword ptr [rsp + 0x264]"),
    (0x23F1CB7, "mov qword ptr [rsp + 0xf4], rax"),
    (0x23F1CBF, "mov eax, dword ptr [rsp + 0x26c]"),
    (0x23F1CC6, "mov dword ptr [rsp + 0xfc], eax"),
    (0x23F1CCD, "movdqa xmmword ptr [rsp + 0xe0], xmm0"),
    (0x23F1CDB, "lea rax, [rsp + 0xe0]"),
    (0x23F1CE3, "mov qword ptr [rsp + 0x730], rax"),
    # The two side records: 0x22efa60(record, context 0x730, edx = 0 / 1).
    (0x23F1D8D, "lea rdi, [rsp + 0x7f0]"),
    (0x23F1D95, "lea rsi, [rsp + 0x730]"),
    (0x23F1D9D, "xor edx, edx"),
    (0x23F1D9F, "call 0x22efa60"),
    (0x23F1DA4, "lea r14, [rsp + 0xf20]"),
    (0x23F1DAF, "lea rsi, [rsp + 0x730]"),
    (0x23F1DB7, "mov edx, 1"),
    (0x23F1DBC, "call 0x22efa60"),
    # Inside 0x22efa60: users[edx] (offset edx ? 0x14 : 0 into the pair) to record +0x100.
    (0x22EFA71, "mov ebp, edx"),
    (0x22EFA76, "mov rbx, rdi"),
    (0x22EFA79, "mov rax, qword ptr [rsi]"),
    (0x22EFA7C, "xor ecx, ecx"),
    (0x22EFA7E, "test edx, edx"),
    (0x22EFA80, "mov edx, 0x14"),
    (0x22EFA85, "cmove rdx, rcx"),
    (0x22EFA89, "mov ecx, dword ptr [rax + rdx + 0x10]"),
    (0x22EFA8D, "mov dword ptr [rsp + 0x70], ecx"),
    (0x22EFA91, "movups xmm0, xmmword ptr [rax + rdx]"),
    (0x22EFA95, "movaps xmmword ptr [rsp + 0x60], xmm0"),
    (0x22EFB24, "mov rax, qword ptr [r14 + 0x18]"),
    (0x22EFB28, "cmp byte ptr [rax + 0xd2], bpl"),
    (0x22EFDC0, "movaps xmm0, xmmword ptr [rsp + 0x60]"),
    (0x22EFDC5, "movups xmmword ptr [rbx + 0x100], xmm0"),
    (0x22EFDCC, "mov eax, dword ptr [rsp + 0x70]"),
    (0x22EFDD0, "mov dword ptr [rbx + 0x110], eax"),
    (0x22EFDD6, "mov qword ptr [rbx], 1"),
    # The builder's only frame escape on a path to those loads: the 8-byte slot 0x58, below them.
    (0x22EFE53, "mov qword ptr [rsp + 0x58], rcx"),
    (0x22EFE58, "lea rcx, [rsp + 0x58]"),
    (0x22EFE5D, "mov qword ptr [rsp + 0x100], rcx"),
    (0x22EFE7A, "lea rdx, [rsp + 0x100]"),
    # The discriminant guard: every iteration stores 2 (no fill) at fill word 0; the store path runs
    # only when record 0's word 0 (r15) is not 2; the copy-out, its reload and the copy back.
    (0x23F17E6, "mov qword ptr [rsp + 0x2b0], 2"),
    (0x23F1E33, "mov r15, qword ptr [rsp + 0xf20]"),
    (0x23F1E69, "cmp r15, 2"),
    (0x23F1E6D, "je 0x23f2c14"),
    (0x23F1F1A, "mov edx, 0x2b8"),
    (0x23F1F1F, "lea rdi, [rsp + 0x940]"),
    (0x23F1F27, "lea rsi, [rsp + 0x2b0]"),
    (0x23F1F36, "call rbx"),
    (0x23F1F63, "mov rax, qword ptr [rsp + 0x940]"),
    (0x23F1FB8, "cmp rax, 2"),
    (0x23F1FC4, "jne 0x23f1fd8"),
    (0x23F1FDF, "mov edx, 0x288"),
    (0x23F1FE4, "lea rdi, [rsp + 0x2b0]"),
    (0x23F1FEC, "lea rsi, [rsp + 0x940]"),
    (0x23F1FF4, "call rbx"),
    # Records 0 and 1 become fill +0 and +0x128; the fill's word 0; the marker.
    (0x23F1E78, "lea rdi, [rsp + 0x2ba]"),
    (0x23F1E80, "lea rsi, [rsp + 0xcb0]"),
    (0x23F1E88, "call r13"),
    (0x23F1EAE, "mov qword ptr [rsp + 0x2b0], r15"),
    (0x23F1F0D, "mov byte ptr [rsp + 0x534], bpl"),
    # Users of the marker: (marker ^ 1) to 0x64e4ef8, the fill to settlement, copy and push.
    (0x23F2006, "movzx ecx, byte ptr [rsp + 0x534]"),
    (0x23F2016, "xor ecx, 1"),
    (0x23F2029, "call qword ptr [rip + 0x40f2ec9]"),
    (0x23F2079, "lea rdx, [rsp + 0x2b0]"),
    (0x23F2089, "call qword ptr [rip + 0x40f3a71]"),
    (0x3C0C8E2, "movzx eax, byte ptr [rdx + 0x284]"),
    (0x23F208F, "mov edx, 0x288"),
    (0x23F2094, "lea rdi, [rsp + 0x1270]"),
    (0x23F209C, "lea rsi, [rsp + 0x2b0]"),
    (0x23F25A6, "imul rdi, rbx, 0x288"),
    (0x23F25AD, "add rdi, qword ptr [rsp + 0x160]"),
    (0x23F25B5, "mov edx, 0x288"),
    (0x23F25BA, "lea rsi, [rsp + 0x1270]"),
    (0x23F25C2, "call qword ptr [rip + 0x40ecf40]"),
    (0x23F25CB, "mov qword ptr [rsp + 0x168], rbx"),
    # The second writer of frame 0x50 (after the loop, from a 0xb8-byte copy at 0xf20).
    (0x23F2F9E, "movzx ecx, byte ptr [rsp + 0xfc0]"),
    (0x23F2FA6, "mov byte ptr [rsp + 0x50], cl"),
]

# The chain from the marker store back to the order argument.
CHAIN = [
    "rbp at 0x23f1f0d <- 0x23f184a movzx ebp, byte ptr [rsp + 0x714]",
    "frame 0x714/1 at 0x23f184a <- 0x23f1497 mov byte ptr [rsp + 0x714], dl",
    "rdx at 0x23f1497 <- 0x23f1492 movzx edx, byte ptr [rsp + 0x50]",
    "frame 0x50/1 at 0x23f1492 <- 0x23f0d00 mov byte ptr [rsp + 0x50], dil",
    "rdi at 0x23f0d00 <- 0x23f0c31 movzx edi, byte ptr [rcx + 0xb2] (load rcx+0xb2/1)",
    "rcx at 0x23f0c31 <- 0x23f0b35,0x23f0c13 mov rcx, qword ptr [rsp + 0x20]",
    "frame 0x20/8 at 0x23f0b35,0x23f0c13 <- 0x23f0aee mov qword ptr [rsp + 0x20], rdx",
    "argument rdx",
]

USERS = ["frame 0x8f0/20 at 0x23f1de0 <- 0x23f1d9f call 0x22efa60 record +0x100",
         "frame 0x1020/20 at 0x23f1df3 <- 0x23f1dbc call 0x22efa60 record +0x100"]

# One- and two-byte patches; each must make at least one check fail.
CONTROLS = [
    ({0x23F0C34: 0xB3}, 0x23F0C31, "movzx edi, byte ptr [rcx + 0xb3]", "0x23f0c31 reads order +0xb3"),
    ({0x23F0D04: 0x58}, 0x23F0D00, "mov byte ptr [rsp + 0x58], dil", "0x23f0d00 stores s to frame 0x58"),
    ({0x23F149A: 0x15}, 0x23F1497, "mov byte ptr [rsp + 0x715], dl", "0x23f1497 stages s at frame 0x715"),
    ({0x23F184E: 0x15}, 0x23F184A, "movzx ebp, byte ptr [rsp + 0x715]", "0x23f184a loads ebp from frame 0x715"),
    ({0x23F1F11: 0x35}, 0x23F1F0D, "mov byte ptr [rsp + 0x535], bpl", "0x23f1f0d stores the marker at fill +0x285"),
    ({0x23F1C1B: 0x75}, 0x23F1C1B, "jne 0x23f1c88", "0x23f1c1b je -> jne (pair order inverted)"),
    ({0x23F0DCE: 0x00}, 0x23F0DCD, "xor al, 0", "0x23f0dcd xor al, 0 (book half s instead of s ^ 1)"),
    ({0x22EFA87: 0x45}, 0x22EFA85, "cmovne rdx, rcx", "0x22efa85 cmove -> cmovne (record i takes users[1 - i])"),
    ({0x23F0B68: 0x99, 0x23F0B69: 0x01}, 0x23F0B67, "jmp 0x23f0d05",
     "0x23f0b67 jumps to 0x23f0d05, past the frame 0x50 store"),
    ({0x23F1E84: 0xB8}, 0x23F1E80, "lea rsi, [rsp + 0xcb8]", "0x23f1e80 copies the fill body from frame 0xcb8"),
    ({0x23F1DB8: 0x00}, 0x23F1DB7, "mov edx, 0", "0x23f1db7 builds the second record with edx = 0"),
    ({0x5905F49: 0xB3}, 0x5905F46, "movzx edi, byte ptr [rcx + 0xb3]", "twin 0x5905f46 reads order +0xb3"),
    ({0x5906F3D: 0x75}, 0x5906F3D, "jne 0x5906fac", "twin 0x5906f3d je -> jne (pair order inverted)"),
    ({0x5907237: 0xC5}, 0x5907234, "mov byte ptr [rsp + 0x4c5], al", "twin 0x5907234 stores the marker at fill +0x285"),
    ({0x50BD827: 0x45}, 0x50BD825, "cmovne rdx, rcx", "twin builder 0x50bd825 cmove -> cmovne"),
    ({0x590DCA9: 0xB3}, 0x590DCA6, "movzx edi, byte ptr [rcx + 0xb3]", "twin 0x590dca6 reads order +0xb3"),
    ({0x590EE42: 0x00}, 0x590EE41, "mov edx, 0", "twin 0x590ee41 builds the second record with edx = 0"),
    ({0x50BE537: 0x45}, 0x50BE535, "cmovne rdx, rcx", "twin builder 0x50be535 cmove -> cmovne"),
    # Review finding 1: the discriminant guard. Each must fail the named semantic check.
    ({0x23F17EE: 0x03}, 0x23F17E6, "mov qword ptr [rsp + 0x2b0], 3",
     "0x23f17e6 no-fill discriminant 3 (no-fill objects reach the copy back)"),
    ({0x23F1FBB: 0x03}, 0x23F1FB8, "cmp rax, 3", "0x23f1fb8 cmp rax, 3 (copy back on discriminant 2)"),
    ({0x23F1FC4: 0x74}, 0x23F1FC4, "je 0x23f1fd8", "0x23f1fc4 jne -> je (only no-fill objects reach settlement)"),
    ({0x23F1E6C: 0x01}, 0x23F1E69, "cmp r15, 1", "0x23f1e69 cmp r15, 1 (built records, word 0 = 1, skip the store)"),
    ({0x23F1FE0: 0x80}, 0x23F1FDF, "mov edx, 0x280", "0x23f1fdf copies back 0x280 bytes (marker not copied back)"),
    ({0x5906B1A: 0x03}, 0x5906B12, "mov qword ptr [rsp + 0x240], 3", "twin 0x5906b12 no-fill discriminant 3"),
    ({0x59072CE: 0x74}, 0x59072CE, "je 0x59072e6", "twin 0x59072ce jne -> je"),
]
# The semantic check each guard control must fail (beyond the instruction facts).
MUST = {
    "0x23f17e6 no-fill discriminant 3 (no-fill objects reach the copy back)": "guard: copy back only for a stored fill",
    "0x23f1fb8 cmp rax, 3 (copy back on discriminant 2)": "guard: copy back only for a stored fill",
    "0x23f1fc4 jne -> je (only no-fill objects reach settlement)": "guard: copy back only for a stored fill",
    "0x23f1e69 cmp r15, 1 (built records, word 0 = 1, skip the store)": "guard: built records take the store path",
    "0x23f1fdf copies back 0x280 bytes (marker not copied back)": "guard: copies",
    "twin 0x5906b12 no-fill discriminant 3": "twin 0x5905cf0 guard: copy back only for a stored fill",
    "twin 0x59072ce jne -> je": "twin 0x5905cf0 guard: copy back only for a stored fill",
}


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(condition, label):
    if not condition:
        raise ValueError(label)


def disasm(md, blob, image, va):
    off = image.offset(va)
    return next(md.disasm(bytes(blob[off:off + 16]), va))


def text(insn):
    return (insn.mnemonic + " " + insn.op_str).strip()


def render(step, by_va):
    kind = step[0]
    if kind == "argument":
        return "argument " + step[1]
    if kind != "def":
        return " ".join(str(v) for v in step)
    loc, defs, src = step[1], step[2], step[3]
    name = ("frame %#x/%d" % (loc[1], loc[2])) if loc[0] == "frame" else loc[1]
    first = by_va[defs[0]]
    what = text(first)
    if src[0] == "frame" and first.mnemonic == "call":
        what = "memcpy from frame %#x" % src[1]
    elif src[0] == "output":
        what = "%s record +%#x" % (text(first), src[2])
    line = "%s at %s <- %s %s" % (name, ",".join("%#x" % d for d in step[4]), ",".join("%#x" % d for d in defs), what)
    if src[0] == "load":
        line += " (load %s+%#x/%d)" % (src[1], src[2], src[3])
    return line


def twin_text(text_, d):
    """A first-twin address or text moved to the twin d bytes later: its code moves by d, the
    builder it calls by the builders' distance."""
    def move(m):
        v = int(m.group(0), 16)
        if TWIN <= v < TWIN_EXTENTS[TWIN]:
            return "%#x" % (v + d)
        if d and TWIN_BUILDER <= v < TWIN_EXTENTS[TWIN_BUILDER]:
            return "%#x" % (v + TWIN2_BUILDER - TWIN_BUILDER)
        return m.group(0)
    return re.sub(r"0x[0-9a-fA-F]+", move, text_)


def prologue_of(rows):
    """rsp offset above the body before each prologue instruction: pushes, subs, the stack probe."""
    seq = []
    for r in rows:
        if r.mnemonic == "push":
            seq.append((r.address, 8))
        elif r.mnemonic == "sub" and r.op_str.startswith("rsp, "):
            seq.append((r.address, int(r.op_str.split(", ")[1], 0)))
        elif r.mnemonic in ("mov", "or") and r.op_str.startswith("qword ptr [rsp]"):
            seq.append((r.address, 0))
        else:
            break
    out, cur = {}, sum(n for _, n in seq)
    for va, n in seq:
        out[va] = cur
        cur -= n
    return out


def tables_of(blob, image, rows):
    """Jump tables: a rip-relative lea up to 8 instructions before a register jump gives the base;
    entries are taken while they land on instruction starts."""
    starts, out = {r.address for r in rows}, {}
    for i, r in enumerate(rows):
        if r.mnemonic == "jmp" and r.operands[0].type == X.X86_OP_REG:
            for p in reversed(rows[max(0, i - 8):i]):
                if p.mnemonic == "lea" and p.operands[1].mem.base == X.X86_REG_RIP:
                    base = p.address + p.size + p.operands[1].mem.disp
                    targets = []
                    for k in range(32):
                        t = base + struct.unpack_from("<i", blob, image.offset(base) + 4 * k)[0]
                        if t not in starts:
                            break
                        targets.append(t)
                    out[r.address] = targets
                    break
    return out


def frame_of(image, blob, lo, records=None):
    hi = image.fde(lo)[1]
    md, rows = fl.decode(bytes(blob[image.offset(lo):image.offset(lo) + hi - lo]), lo)
    f = fl.Flow(md, rows, tables_of(blob, image, rows))
    return rows, f, fl.Frame(f, prologue_of(rows), COPY_SLOT, records)


def walk(f, fr, va, loc):
    """fr.trace rendered, each step with the use it explains."""
    out, at = [], (va,)
    for s in fr.trace(va, loc):
        if s[0] == "def":
            out.append(render(s + (at,), f.by_va))
            at = s[2]
        else:
            out.append(render(s, f.by_va))
    return out


def reaching_text(f, fr, use, writers):
    hits, bare = fr.reaching(use, writers)
    return ["%#x" % v for v in hits] + (["entry"] if bare else [])


def flags_setter(f, jcc):
    """The closest earlier instruction in jcc's block that writes the flags."""
    vas = f.blocks[f.block_of[jcc]]
    for va in reversed(vas[:vas.index(jcc)]):
        if X.X86_REG_EFLAGS in f.by_va[va].regs_access()[1]:
            return va
    return None


def branch_guard(f, block):
    """The compare that decides entry into block: its only predecessor ends in je/jne whose flags
    come from `cmp reg, imm`. runs_when is '!=' when block runs only if reg != imm."""
    preds = f.pred[block]
    out = {"preds": ["%#x" % f.blocks[p][-1] for p in preds]}
    if len(preds) != 1:
        return out
    j = f.blocks[preds[0]][-1]
    jr = f.by_va[j]
    s = flags_setter(f, j)
    if f.kind(jr) != "jcc" or s is None:
        return out
    c = f.by_va[s]
    out["compare"], out["branch"] = "%#x %s" % (s, text(c)), "%#x %s" % (j, text(jr))
    if c.id != X.X86_INS_CMP or len(c.operands) != 2 or c.operands[0].type != X.X86_OP_REG \
            or c.operands[1].type != X.X86_OP_IMM:
        return out
    out["register"], out["constant"] = fl.family(f.md, c.operands[0].reg), c.operands[1].imm
    edge = (jr.mnemonic, f.target(jr) == block, jr.address + jr.size == block)
    out["runs_when"] = {("jne", True, False): "!=", ("je", False, True): "!=",
                        ("je", True, False): "==", ("jne", False, True): "=="}.get(edge)
    return out


def straight(f, src, dst, limit=400):
    """The instructions strictly between src and dst when every step from src has one successor."""
    out, va = [], src
    for _ in range(limit):
        vas = f.blocks[f.block_of[va]]
        i = vas.index(va)
        if i + 1 < len(vas):
            va = vas[i + 1]
        elif len(f.succ[f.block_of[va]]) == 1:
            va = f.succ[f.block_of[va]][0]
        else:
            return None
        if va == dst:
            return out
        out.append(va)
    return None


def guard(f, fr, fill, store, copy_out, copy_back, uses):
    """Which definition of the fill's marker can reach the copy back, settlement and the marker read.

    Path-insensitive reaching definitions of the marker byte at the copy-out include the previous
    pass's copy back and a def-free path from entry, because the copy-out merges the no-fill exits.
    The discriminant (fill word 0) separates them: it is stored on every path into the copy-out, and
    the copy back runs only when the copied word differs from the no-fill value."""
    g = {}
    per_byte = [fr.reaching(copy_out, fr.defs_of_byte(b)) for b in range(fill, fill + 8)]
    sets = {tuple(sorted(h)) for h, _ in per_byte}
    defs = sorted(sets.pop()) if len(sets) == 1 else []
    g["discriminant_def_free_path"] = any(b for _, b in per_byte)
    g["discriminant_defs"], const, regdef = [], [], []
    for d in defs:
        r, what = f.by_va[d], "other"
        ops = r.operands
        if r.id == X.X86_INS_MOV and len(ops) == 2 and ops[0].type == X.X86_OP_MEM and ops[0].size == 8 \
                and fr.frame_offset(d, ops[0].mem) == fill:
            if ops[1].type == X.X86_OP_IMM:
                const.append((d, ops[1].imm))
                what = "imm %d" % ops[1].imm
            elif ops[1].type == X.X86_OP_REG:
                regdef.append((d, fl.family(f.md, ops[1].reg)))
                what = "reg " + regdef[-1][1]
        g["discriminant_defs"].append("%#x %s" % (d, what))
    g["copy_out"] = ["%#x" % v for v in fr.copies[copy_out]] if copy_out in fr.copies else None
    g["copy_back"] = ["%#x" % v for v in fr.copies[copy_back]] if copy_back in fr.copies else None
    if len(regdef) == 1:
        a, reg = regdef[0]
        sg = branch_guard(f, f.block_of[a])
        sg["store_register"] = reg
        if "register" in sg:
            s = int(sg["compare"].split()[0], 16)
            pv, bv = f.blocks[f.block_of[s]], f.blocks[f.block_of[a]]
            between = pv[pv.index(s) + 1:] + bv[:bv.index(a)]
            redefs = set(fr.reg_defs(reg))
            sg["register_written_before_store"] = ["%#x" % v for v in between if v in redefs]
            sg["origin"] = walk(f, fr, s, ("reg", sg["register"]))[-1:]
        g["store_guard"] = sg
        seg = straight(f, a, copy_out)
        markers = set(fr.defs_of_byte(fill + 0x284))
        g["store_to_copy_out"] = None if seg is None else {
            "marker_store": store in seg,
            "calls": ["%#x" % v for v in seg if f.kind(f.by_va[v]) == "call"],
            "marker_writers": ["%#x" % v for v in seg if v in markers]}
    if len(const) == 1 and g["copy_out"]:
        c = const[0][0]
        lo, hi = fill, fill + fr.copies[copy_out][2]
        avoid = {c} | {a for a, _ in regdef}
        g["fill_pointers_on_no_fill_paths"] = sorted("%#x %s %#x" % e for e in fr.escapes if lo <= e[2] < hi
                                                     and f.reachable(c, e[0], ()) and f.reachable(e[0], copy_out, avoid))
        g["fill_pointer_stores"] = sorted("%#x %#x" % (e[0], e[2]) for e in fr.escapes
                                          if e[1] == "memory" and lo <= e[2] < hi)
    bg = branch_guard(f, f.block_of[copy_back])
    if "register" in bg:
        s = int(bg["compare"].split()[0], 16)
        hits, bare = fr.reaching(s, fr.reg_defs(bg["register"]))
        bg["register_defs"] = ["%#x" % h for h in hits] + (["entry"] if bare else [])
        if len(hits) == 1 and not bare:
            src = fr.source(hits[0], ("reg", bg["register"]))
            if src and src[0] == "frame":
                per = [fr.reaching(hits[0], fr.defs_of_byte(b)) for b in range(src[1], src[1] + src[2])]
                bg["reload"] = "frame %#x/%d" % (src[1], src[2])
                bg["reload_defs"] = sorted({"%#x" % h for hs, _ in per for h in hs}) + \
                    (["entry"] if any(b for _, b in per) else [])
    g["copy_back_guard"] = bg
    if g["copy_out"]:
        g["copied_marker_defs"] = reaching_text(f, fr, copy_back, fr.defs_of_byte(fr.copies[copy_out][0] + 0x284))
    g["marker_read_defs"] = reaching_text(f, fr, uses[0], fr.defs_of_byte(fill + 0x284))
    g["uses_after_copy_back"] = {"%#x" % u: not f.reachable(f.start, u, {copy_back}) for u in uses}
    return g


def guard_problems(g, fill, store, copy_out, copy_back, word0, records, name=""):
    """The semantic guard checks; each returns its label when it fails."""
    bad = []
    kinds = [d.split()[1] for d in g["discriminant_defs"]]
    consts = [int(d.split()[2]) for d in g["discriminant_defs"] if d.split()[1] == "imm"]
    if g["discriminant_def_free_path"] or sorted(kinds) != ["imm", "reg"]:
        bad.append(name + "guard: discriminant definitions")
    n = consts[0] if len(consts) == 1 else None
    sg = g.get("store_guard", {})
    if not (sg.get("runs_when") == "!=" and sg.get("register") == sg.get("store_register")
            and sg.get("constant") == n and sg.get("register_written_before_store") == []):
        bad.append(name + "guard: store path excludes the no-fill value")
    origin = (sg.get("origin") or [""])[0].split(" <- ")
    source = origin[1].split()[0] if len(origin) == 2 else ""
    if not (word0 and sg.get("constant") not in word0 and n not in word0
            and origin[-1].endswith(" record +0x0") and source in ["%#x" % v for v in records]):
        bad.append(name + "guard: built records take the store path")
    sc = g.get("store_to_copy_out") or {}
    if not (sc.get("marker_store") and sc.get("calls") == [] and sc.get("marker_writers") == ["%#x" % store]):
        bad.append(name + "guard: marker store on the store path")
    if g.get("fill_pointers_on_no_fill_paths") != [] or g.get("fill_pointer_stores") != []:
        bad.append(name + "guard: no fill pointer on no-fill paths")
    out, back = g["copy_out"], g["copy_back"]
    if not (out and back and out[1] == back[0] == "%#x" % fill and out[0] == back[1]
            and int(out[2], 16) >= 0x288 and int(back[2], 16) >= 0x285):
        bad.append(name + "guard: copies")
    bg = g["copy_back_guard"]
    if not (n is not None and bg.get("runs_when") == "!=" and bg.get("constant") == n and out
            and bg.get("reload") == "frame %s/8" % out[0] and bg.get("reload_defs") == ["%#x" % copy_out]):
        bad.append(name + "guard: copy back only for a stored fill")
    if not (g.get("copied_marker_defs") == ["%#x" % copy_out] and g["marker_read_defs"] == ["%#x" % copy_back]
            and all(g["uses_after_copy_back"].values())):
        bad.append(name + "guard: uses read the copied-back marker")
    return bad


def guard_lines(g):
    """validation.txt lines for one function's discriminant guard."""
    sg, bg = g.get("store_guard", {}), g["copy_back_guard"]
    return ["discriminant at the copy-out: %s; copy-out %s; copy back %s" % (
                ", ".join(g["discriminant_defs"]), "/".join(g["copy_out"] or []), "/".join(g["copy_back"] or [])),
            "  store path: %s / %s runs when %s; origin %s" % (
                sg.get("compare"), sg.get("branch"), sg.get("runs_when"), " ".join(sg.get("origin") or [])),
            "  copy back: %s / %s runs when %s; reload %s <- %s" % (
                bg.get("compare"), bg.get("branch"), bg.get("runs_when"), bg.get("reload"),
                ", ".join(bg.get("reload_defs") or [])),
            "  copied marker <- %s; marker read <- %s; uses after the copy back %s" % (
                ", ".join(g.get("copied_marker_defs") or []), ", ".join(g["marker_read_defs"]),
                all(g["uses_after_copy_back"].values()))]


def record_word0(f, fr):
    """The builder's stores to record word 0 ([rbx], rbx = rdi at entry): text, the values stored and
    whether every return executes one."""
    stores = []
    for r in f.rows:
        for i, op in enumerate(r.operands):
            if fl.writes_operand(r, i, op) and op.mem.base == X.X86_REG_RBX and op.mem.index == 0 \
                    and op.mem.disp == 0:
                hits, bare = fr.reaching(r.address, fr.reg_defs("rbx"))
                stores.append((r, ["%#x %s" % (h, text(f.by_va[h])) for h in hits] + (["entry"] if bare else [])))
    rets = [r.address for r in f.rows if X.X86_GRP_RET in r.groups]
    vas = {r.address for r, _ in stores}
    immediate = [r for r, _ in stores if len(r.operands) == 2 and r.operands[1].type == X.X86_OP_IMM]
    return {"stores": ["%#x %s; rbx <- %s" % (r.address, text(r), ", ".join(h)) for r, h in stores],
            "values": sorted({r.operands[1].imm for r in immediate}),
            "all_immediate": len(immediate) == len(stores) > 0,
            "every_return_after_a_store": bool(rets) and all(not f.reachable(f.start, ret, vas) for ret in rets)}


def word0_values(builder):
    """Record word 0 values when every store is an immediate and every return follows one."""
    w = builder["word0"]
    return w["values"] if w["all_immediate"] and w["every_return_after_a_store"] else []


def analyse_twin(image, blob, F, md_text):
    d = F - TWIN
    t = lambda va: int(twin_text("%#x" % va, d), 16)
    rows, f, fr = frame_of(image, blob, F, {t(va): 0x128 for va in TWIN_RECORDS})
    pro = prologue_of(rows)
    store, uses = t(TWIN_STORE), [t(u) for u in TWIN_USES]
    rec = {"fde": ["%#x" % F, "%#x" % image.fde(F)[1]], "instructions": len(rows), "blocks": len(f.blocks)}
    rec["tables"] = [len(v) for _, v in sorted(tables_of(blob, image, rows).items())]
    shape = [f.by_va[v].mnemonic for v in fr.rsp_writers]
    rec["rsp_writers"] = ["%#x %s" % (v, m) for v, m in zip(fr.rsp_writers, shape)]
    rec["rsp_prologue_epilogue_only"] = (fr.rsp_writers[:8] == [va for va in pro if f.by_va[va].mnemonic in ("push", "sub")]
                                         and shape[8:] == ["add"] + ["pop"] * 6 + ["ret"])
    rec["wild_frame_writes"] = ["%#x" % v for v in fr.wild]
    rec["marker_writers"] = ["%#x %s" % (va, "memcpy" if va in fr.copies else text(f.by_va[va]))
                             for va in fr.defs_of_byte(TWIN_FILL + 0x284)]
    op = f.by_va[store].operands[1]
    rec["chain"] = walk(f, fr, store, ("reg", fl.family(f.md, op.reg))) if op.type == X.X86_OP_REG else ["not a register store"]
    rec["fill_users"] = {"+%#x" % k: walk(f, fr, store, ("frame", TWIN_FILL + k, 20))[-1:] for k in (0x100, 0x228)}
    rec["record_edx"] = {"%#x" % t(va): (fr.state_in[t(va)].get("rdx") or (None, None))[1] for va in TWIN_RECORDS}
    rec["pair_inputs"] = {}
    for use, reg in ((0x5906F0D, "rcx"), (0x5906F58, "rcx"), (0x5906F22, "r12"), (0x5906F3F, "r12"), (0x5906F3A, "r15")):
        rec["pair_inputs"]["%s at %#x" % (reg, t(use))] = reaching_text(f, fr, t(use), fr.reg_defs(reg))
    rec["staged"] = {"%#x" % k: reaching_text(f, fr, t(0x5906F0D), fr.defs_of_byte(k)) for k in (0x570, 0x580, 0x584)}
    rec["order"] = {"side read dominates the store": not f.reachable(f.start, store, {t(TWIN_SIDE_READ)}),
                    "staging dominates the side read": not f.reachable(f.start, t(TWIN_SIDE_READ), {t(TWIN_STAGE)}),
                    "side read reaches staging": f.reachable(t(TWIN_SIDE_READ), t(TWIN_STAGE), ())}
    rec["fill_escapes_between_store_and_uses"] = sorted({"%#x %s %#x" % (a, w, k) for a, w, k in fr.escapes
                                                         if TWIN_FILL <= k < TWIN_FILL + 0x288
                                                         and f.reachable(store, a, ())
                                                         and any(f.reachable(a, u, ()) for u in uses)})
    rec["facts"] = ["%#x %s" % (t(va), text(disasm(md_text, blob, image, t(va)))) for va, _ in TWIN_FACTS]
    rec["flag_gaps"] = fl.flag_gaps(rows)
    rec["guard"] = guard(f, fr, TWIN_FILL, store, t(TWIN_COPY_OUT), t(TWIN_COPY_BACK), uses)
    return rec


def builder_reaching(image, blob, B, loads):
    rows, f, fr = frame_of(image, blob, B)
    out = {}
    for use, k, size in loads:
        writers = [va for va, kk, n in fr.writes if kk < k + size and k < kk + n]
        out["%#x frame %#x" % (use, k)] = reaching_text(f, fr, use, writers)
    # Frame pointers at or below the copies that escape on a path to the loads.
    out["escapes"] = sorted({"%#x %s %#x" % e for e in fr.escapes if e[2] <= max(k for _, k, _ in loads)
                             and any(f.reachable(e[0], use, ()) for use, _, _ in loads)})
    out["word0"] = record_word0(f, fr)
    out["flag_gaps"] = fl.flag_gaps(rows)
    return out


def analyse(image, patches=None):
    blob = bytearray(image.blob)
    for va, value in (patches or {}).items():
        blob[image.offset(va)] = value
    lo, hi = image.fde(MATCH)
    md, rows = fl.decode(bytes(blob[image.offset(lo):image.offset(lo) + hi - lo]), lo)
    starts = {r.address for r in rows}
    tables = {}
    for jump, (base, count) in TABLES.items():
        targets = []
        for k in range(count + 1):
            t = base + struct.unpack_from("<i", blob, image.offset(base) + 4 * k)[0]
            if t not in starts:
                break
            targets.append(t)
        tables[jump] = targets
    f = fl.Flow(md, rows, tables)
    fr = fl.Frame(f, PROLOGUE, COPY_SLOT, RECORDS)
    md_text = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    rec_walk = lambda va, loc: walk(f, fr, va, loc)

    rec = {}
    rec["fde"] = ["%#x" % lo, "%#x" % hi]
    rec["instructions"] = len(rows)
    rec["blocks"] = len(f.blocks)
    rec["tables"] = {"%#x" % j: ["%#x" % t for t in ts] for j, ts in sorted(tables.items())}
    rec["indirect_jumps"] = ["%#x" % v for v in f.indirect]
    rec["rsp_writers"] = ["%#x" % v for v in fr.rsp_writers]
    rec["wild_frame_writes"] = ["%#x" % v for v in fr.wild]
    rec["memcpy_calls"] = {"%#x" % va: ["%#x" % d, "%#x" % s, "%#x" % n] for va, (d, s, n) in sorted(fr.copies.items())}
    rec["chain"] = rec_walk(STORE, ("reg", "rbp"))
    rec["fill_users"] = {"+0x100": rec_walk(FIRST_READ, ("frame", FILL + 0x100, 20)),
                         "+0x228": rec_walk(FIRST_READ, ("frame", FILL + 0x228, 20))}
    rec["record_edx"] = {"%#x" % va: fr.state_in[va].get("rdx") and fr.state_in[va]["rdx"][1] for va in RECORDS}
    rec["marker_writers"] = ["%#x %s" % (va, "memcpy" if va in fr.copies else text(f.by_va[va]))
                             for va in fr.defs_of_byte(MARKER)]
    writers50 = fr.defs_of_byte(SIDE_SLOT)
    hits50, _ = fr.reaching(SIDE_READ, writers50)
    rec["frame_0x50"] = {"writers": ["%#x" % v for v in writers50], "reaching_0x23f1492": ["%#x" % v for v in hits50]}
    rec["escapes_at_or_below_0x50"] = sorted({"%#x" % k for _, _, k in fr.escapes if k <= SIDE_SLOT})
    rec["pointers_into_0x700_0x714"] = sorted({"%#x %s %#x" % (a, w, k) for a, w, k in fr.escapes
                                               if 0x700 <= k <= 0x714})
    below = max(k for _, _, k in fr.escapes if k < 0x700)
    rec["nearest_escape_below_0x700"] = sorted({"%#x %s %#x" % (a, w, k) for a, w, k in fr.escapes if k == below})
    rec["pair_inputs"] = {}
    for use, reg in ((0x23F1BED, "rcx"), (0x23F1C34, "rcx"), (0x23F1C02, "r14"), (0x23F1C1D, "r14"),
                     (0x23F1C18, "rbp")):
        hits, bare = fr.reaching(use, fr.reg_defs(reg))
        rec["pair_inputs"]["%s at %#x" % (reg, use)] = ["%#x" % v for v in hits] + (["entry"] if bare else [])
    rbp_hits, rbp_bare = fr.reaching(STORE, fr.reg_defs("rbp"))
    rec["rbp_reaching_0x23f1f0d"] = ["%#x" % v for v in rbp_hits] + (["entry"] if rbp_bare else [])
    orphans = [b for b in f.blocks if not f.pred[b] and b != f.start]
    rec["orphan_blocks"] = len(orphans)
    rec["orphans_reaching_uses"] = ["%#x" % b for b in orphans
                                    if any(u in f.blocks[b] or f.reachable(f.blocks[b][-1], u, ())
                                           for u in (SIDE_READ, STAGE_READ, STORE))]
    rec["dominates"] = {"%#x>%#x" % (d, u): not f.reachable(f.start, u, {d})
                        for d, u in ((0x23F0D00, SIDE_READ), (STAGE, STAGE_READ), (STAGE_READ, STORE))}
    rec["loop"] = {"0x23f184a_reaches_0x23f1497": f.reachable(STAGE_READ, STAGE, ()),
                   "0x23f2fa6_reaches_0x23f1492": f.reachable(0x23F2FA6, SIDE_READ, ())}
    # 0x421a520 receives the only pointer into the staged user/side object: does it write memory?
    slo, shi = image.fde(SPECIAL)
    smd, srows = fl.decode(bytes(blob[image.offset(slo):image.offset(slo) + shi - slo]), slo)
    rec["special_check"] = {"fde": ["%#x" % slo, "%#x" % shi], "instructions": len(srows),
                            "memory_writes": sum(1 for r in srows for i, op in enumerate(r.operands)
                                                 if fl.writes_operand(r, i, op)),
                            "calls": sum(1 for r in srows if X.X86_GRP_CALL in r.groups)}
    rec["facts"] = ["%#x %s" % (va, text(disasm(md_text, blob, image, va))) for va, _ in FACTS]
    rec["generic_prologue_and_tables_equal_pinned"] = prologue_of(rows) == PROLOGUE and tables_of(blob, image, rows) == tables
    rec["fill_escapes_between_store_and_uses"] = sorted({"%#x %s %#x" % (a, w, k) for a, w, k in fr.escapes
                                                         if FILL <= k < FILL + 0x288 and f.reachable(STORE, a, ())
                                                         and any(f.reachable(a, u, ()) for u in (0x23F2006, 0x23F2089, 0x23F20A4))})
    rec["flag_gaps"] = fl.flag_gaps(rows)
    rec["guard"] = guard(f, fr, FILL, STORE, COPY_OUT, COPY_BACK, USES)
    rec["twins"] = {"%#x" % F: analyse_twin(image, blob, F, md_text) for F in (TWIN, TWIN2)}
    rec["builders"] = {}
    for B in (BUILDER, TWIN_BUILDER, TWIN2_BUILDER):
        loads = BUILDER_LOADS.get(B) or tuple((u + B - TWIN_BUILDER, k, n) for u, k, n in BUILDER_LOADS[TWIN_BUILDER])
        rec["builders"]["%#x" % B] = builder_reaching(image, blob, B, loads)
    return rec


def check(rec):
    """Every claim of the README; returns the failed ones."""
    bad = []

    def want(label, cond):
        if not cond:
            bad.append(label)

    want("fde", rec["fde"] == ["0x23f0a80", "0x23f5453"])
    want("tables", [len(v) for v in rec["tables"].values()] == [5, 4, 4])
    want("rsp only in prologue/epilogue", rec["rsp_writers"] == ["%#x" % v for v in list(PROLOGUE)[:7] + [0x23F0A99]]
         + ["%#x" % v for v in EPILOGUE])
    want("no wild frame writes", rec["wild_frame_writes"] == [])
    want("chain", rec["chain"] == CHAIN)
    want("fill +0x100 is record 0 +0x100", rec["fill_users"]["+0x100"][-1:] == [USERS[0]])
    want("fill +0x228 is record 1 +0x100", rec["fill_users"]["+0x228"][-1:] == [USERS[1]])
    want("record edx", rec["record_edx"] == {"0x23f1d9f": 0, "0x23f1dbc": 1})
    want("marker writers", [w.split()[0] for w in rec["marker_writers"]] == ["0x23f1f0d", "0x23f1ff4"])
    want("frame 0x50 reaching", rec["frame_0x50"]["reaching_0x23f1492"] == ["0x23f0d00"])
    want("no escape at or below 0x50", rec["escapes_at_or_below_0x50"] == [])
    want("0x700 object only to 0x421a520", rec["pointers_into_0x700_0x714"] == ["0x23f1861 rdi 0x700"])
    want("rbp", rec["rbp_reaching_0x23f1f0d"] == ["0x23f184a"])
    want("pair inputs", rec["pair_inputs"] == {"rcx at 0x23f1bed": ["0x23f1bbe"], "rcx at 0x23f1c34": ["0x23f1bbe"],
                                               "r14 at 0x23f1c02": ["0x23f1852"], "r14 at 0x23f1c1d": ["0x23f1852"],
                                               "rbp at 0x23f1c18": ["0x23f184a"]})
    want("orphans", rec["orphans_reaching_uses"] == [])
    want("dominance", all(rec["dominates"].values()))
    want("staging before the loop, 0x23f2fa6 after it", not any(rec["loop"].values()))
    want("special check writes nothing", (rec["special_check"]["memory_writes"], rec["special_check"]["calls"]) == (0, 0))
    want("facts", rec["facts"] == ["%#x %s" % f for f in FACTS])
    want("generic prologue and tables", rec["generic_prologue_and_tables_equal_pinned"])
    want("fill escapes", rec["fill_escapes_between_store_and_uses"] == [
        "0x23f174b r9 0x2b0", "0x23f2089 rdx 0x2b0", "0x23f27aa rdi 0x2b0", "0x23f27b7 rdi 0x2b0"])
    for F in (TWIN, TWIN2):
        tw, d, name = rec["twins"]["%#x" % F], F - TWIN, "twin %#x " % F
        sh = lambda v: twin_text(v, d)
        want(name + "fde", tw["fde"] == ["%#x" % F, "%#x" % TWIN_EXTENTS[F]])
        want(name + "tables", tw["tables"] == [5, 4, 4])
        want(name + "rsp", tw["rsp_prologue_epilogue_only"] and len(tw["rsp_writers"]) == 16)
        want(name + "no wild frame writes", tw["wild_frame_writes"] == [])
        want(name + "marker writers", tw["marker_writers"] == [sh(w) for w in TWIN_MARKER_WRITERS])
        want(name + "chain", tw["chain"] == [sh(c) for c in TWIN_CHAIN])
        want(name + "fill users", tw["fill_users"] == {k: [sh(x_) for x_ in v] for k, v in TWIN_USERS.items()})
        want(name + "record edx", tw["record_edx"] == {sh("%#x" % va): i for i, va in enumerate(TWIN_RECORDS)})
        want(name + "pair inputs", tw["pair_inputs"] == {sh(k): [sh(x_) for x_ in v] for k, v in TWIN_PAIR.items()})
        want(name + "staged", tw["staged"] == {k: [sh(x_) for x_ in v] for k, v in TWIN_STAGED.items()})
        want(name + "order", tw["order"] == {"side read dominates the store": True, "staging dominates the side read": True,
                                             "side read reaches staging": False})
        want(name + "fill escapes", len(tw["fill_escapes_between_store_and_uses"]) == 4
             and sh("0x5907396 rdx 0x240") in tw["fill_escapes_between_store_and_uses"])
        want(name + "facts", tw["facts"] == [sh("%#x %s" % fact) for fact in TWIN_FACTS])
    expect, escapes = dict(BUILDER_REACHING), dict(BUILDER_ESCAPES)
    expect[TWIN2_BUILDER] = {twin_text(k, TWIN2 - TWIN): [twin_text(v, TWIN2 - TWIN) for v in vs]
                             for k, vs in BUILDER_REACHING[TWIN_BUILDER].items()}
    escapes[TWIN2_BUILDER] = [twin_text(e, TWIN2 - TWIN) for e in BUILDER_ESCAPES[TWIN_BUILDER]]
    for B, want_reaching in expect.items():
        got = dict(rec["builders"]["%#x" % B])
        want("builder %#x escapes" % B, got.pop("escapes") == escapes[B])
        word0 = got.pop("word0")
        got.pop("flag_gaps")
        want("builder %#x reaching" % B, got == want_reaching)
        want("builder %#x record word 0" % B, word0["values"] == [1] and word0["all_immediate"]
             and word0["every_return_after_a_store"] and len(word0["stores"]) == 1)
    # Review finding 1: only the store path's marker reaches the copy back, settlement and the read.
    bad += guard_problems(rec["guard"], FILL, STORE, COPY_OUT, COPY_BACK,
                          word0_values(rec["builders"]["%#x" % BUILDER]), RECORDS)
    for F, B in ((TWIN, TWIN_BUILDER), (TWIN2, TWIN2_BUILDER)):
        d = F - TWIN
        t = lambda va: int(twin_text("%#x" % va, d), 16)
        bad += guard_problems(rec["twins"]["%#x" % F]["guard"], TWIN_FILL, t(TWIN_STORE), t(TWIN_COPY_OUT),
                              t(TWIN_COPY_BACK), word0_values(rec["builders"]["%#x" % B]),
                              [t(va) for va in TWIN_RECORDS], "twin %#x " % F)
    want("capstone write-flag gaps", rec["flag_gaps"] == {"movq": 1, "movups": 34}
         and all(rec["twins"]["%#x" % F]["flag_gaps"] == {"movups": 31} for F in (TWIN, TWIN2)))
    return bad


def main():
    image = x.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    for va, end in EXTENTS.items():
        require(image.fde(va) == (va, end), "FDE %#x" % va)
    relative = image.relative()
    for slot, target in SLOTS.items():
        require(relative.get(slot) == target, "slot %#x" % slot)
    for site, slot in SLOT_CALLS.items():
        off = image.offset(site)
        require(image.blob[off:off + 2] == b"\xff\x15", "call site %#x" % site)
        require(site + 6 + struct.unpack_from("<i", image.blob, off + 2)[0] == slot, "call slot %#x" % site)
    require(COPY_SLOT not in relative, "memcpy slot is not RELATIVE")
    for va, end in TWIN_EXTENTS.items():
        require(image.fde(va) == (va, end), "FDE %#x" % va)
    rec = analyse(image)
    # capstone and the shared interpreter agree on every instruction boundary of the three FDEs.
    for F, end in ((MATCH, EXTENTS[MATCH]), (TWIN, TWIN_EXTENTS[TWIN]), (TWIN2, TWIN_EXTENTS[TWIN2])):
        xs = x.decode_range(image, F, end)
        lo = image.offset(F)
        _, rows = fl.decode(image.blob[lo:lo + end - F], F)
        require([r.va for r in xs] == [r.address for r in rows], "decoder boundaries %#x" % F)
    rec["x86_115_boundaries_equal"] = True
    failed = check(rec)
    require(not failed, "claims: %r" % failed)
    controls = []
    md_text = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for patch, at, patched, label in CONTROLS:
        blob = bytearray(image.blob)
        for va in patch:
            require(image.blob[image.offset(va)] != patch[va], "control byte %#x" % va)
            blob[image.offset(va)] = patch[va]
        require(text(disasm(md_text, blob, image, at)) == patched, "control decodes: " + label)
        try:
            bad = check(analyse(image, patch))
        except (ValueError, KeyError, StopIteration) as error:
            bad = ["error: %s" % str(error)[:80]]
        require(bad, "control not detected: " + label)
        require(label not in MUST or MUST[label] in bad, "control misses its semantic check: " + label)
        controls.append({"patch": {"%#x" % k: "%02x->%02x" % (image.blob[image.offset(k)], v) for k, v in patch.items()},
                         "decodes": "%#x %s" % (at, patched), "label": label, "failed": bad})
    rec["controls"] = controls
    record = {"target_sha256": SHA, "capstone": capstone.__version__,
              "x86_115_sha256": hashlib.sha256((ROOT / "tools/x86_115.py").read_bytes()).hexdigest(),
              "flow_sha256": hashlib.sha256((HERE / "flow.py").read_bytes()).hexdigest(), "analysis": rec}
    out = json.dumps(record, indent=1, sort_keys=True) + "\n"
    lines = ["RE-004 #115 %s" % SHA,
             "0x23f0a80..0x23f5453: %d instructions, %d blocks, jump tables %s" % (
                 rec["instructions"], rec["blocks"], [len(v) for v in rec["tables"].values()]),
             "fill +0x284 writers: %s" % ", ".join(rec["marker_writers"])]
    lines += ["  " + c for c in rec["chain"]]
    lines += ["frame 0x50 writers %s; reaching 0x23f1492: %s" % (
        " ".join(rec["frame_0x50"]["writers"]), " ".join(rec["frame_0x50"]["reaching_0x23f1492"])),
        "escapes at or below 0x50: %d; pointers into 0x700..0x714: %s; nearest lower escape: %s" % (
            len(rec["escapes_at_or_below_0x50"]), rec["pointers_into_0x700_0x714"],
            rec["nearest_escape_below_0x700"]),
        "0x421a520: %d instructions, %d memory writes, %d calls" % (
            rec["special_check"]["instructions"], rec["special_check"]["memory_writes"], rec["special_check"]["calls"]),
        "fill escapes between the marker store and its uses: %s" % ", ".join(rec["fill_escapes_between_store_and_uses"])]
    lines += guard_lines(rec["guard"])
    for F, tw in rec["twins"].items():
        lines += ["twin %s..%s: %d instructions, %d blocks, jump tables %s; fill +0x284 writers: %s" % (
            F, tw["fde"][1], tw["instructions"], tw["blocks"], tw["tables"], ", ".join(tw["marker_writers"]))]
        lines += ["  " + c for c in tw["chain"]]
        lines += ["  fill +0x100 <- %s; fill +0x228 <- %s; builder edx %s" % (
            tw["fill_users"]["+0x100"][0].split(" <- ")[1], tw["fill_users"]["+0x228"][0].split(" <- ")[1],
            list(tw["record_edx"].values()))]
        lines += ["  " + g for g in guard_lines(tw["guard"])]
    lines += ["builders: " + "; ".join("%s %s" % (B, {k: v for k, v in r.items() if k != "escapes"})
                                        for B, r in rec["builders"].items()),
              "%d + %d + %d instruction facts; controls %d/%d detected" % (
                  len(rec["facts"]), len(rec["twins"]["%#x" % TWIN]["facts"]), len(rec["twins"]["%#x" % TWIN2]["facts"]),
                  len(controls), len(CONTROLS))]
    summary = "\n".join(lines) + "\n"
    if sys.argv[1:] == ["--write"]:
        (HERE / "records.json").write_text(out)
        (HERE / "validation.txt").write_text(summary)
    # The shared interpreter gains instructions almost daily. The digest records the version that wrote this file;
    # the whole analysis is recomputed above and has to be equal, whichever version runs now.
    written = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
    require(re.fullmatch("[0-9a-f]{64}", written["x86_115_sha256"]) is not None, "x86_115 digest malformed")
    record["x86_115_sha256"] = written["x86_115_sha256"]
    out = json.dumps(record, indent=1, sort_keys=True) + "\n"
    require((HERE / "records.json").read_text() == out, "records.json drift")
    require((HERE / "validation.txt").read_text() == summary, "validation.txt drift")
    print(summary, end="")


if __name__ == "__main__":
    main()
