#!/usr/bin/env python3
"""Re-derive the RE-012 consensus connection builder packet from node #115.

Static reads only: the pinned ELF is parsed as data and decoded with Capstone.
No captured code is executed or emulated. A whole-section rel32/disp32 scan
(NumPy) finds every direct or RIP-relative reference candidate to the chain
targets; each candidate is qualified by decoding its containing FDE from the
start. Corruption controls overlay bytes, relocations or FDE extents in memory
after the digest check and must be rejected by the semantic checks alone. The
checks are grouped into FAMILIES; every family must be the only rejector of at
least one control, and the ACCEPTED controls (off every checked path) must pass.

    python3 verify.py                      # check and compare with records.json / disassembly.txt
    python3 verify.py --controls           # also run the corruption controls
    python3 verify.py --controls --write   # regenerate records.json and disassembly.txt
"""
import argparse
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
GLOB_DAT, RELATIVE = 6, 8
MEMCPY = 0x64DF508
BRANCH = {"jmp", "je", "jne", "jb", "jae", "jbe", "ja", "jl", "jle", "jg", "jge", "js", "jns", "jo", "jno"}

# name: (FDE start, FDE end, exported to disassembly.txt)
FUNCTIONS = {
    "harness_poll_a": (0x2B242D0, 0x2B2483B, False),
    "harness_poll_b": (0x2B2C500, 0x2B2CA3F, False),
    "task_cell_a": (0x2CD2340, 0x2CD24CB, True),
    "task_cell_b": (0x2CD1D00, 0x2CD1E8B, True),
    "bind_a": (0x2B3F030, 0x2B3F113, True),
    "bind_b": (0x2B3FB20, 0x2B3FC2D, True),
    "spawn": (0x2B13A30, 0x2B13C33, True),
    "builder": (0x29F7280, 0x29F7780, True),
    "external_builder": (0x29F7780, 0x29F7C0E, False),
    "server": (0x2AFA140, 0x2AFAE1E, True),
    "select": (0x2CDE180, 0x2CDE425, True),
    "acceptor": (0x2CC02D0, 0x2CC111B, False),
    "stream_new": (0x4784D00, 0x4784E17, True),
    "connection_poll": (0x2AF8BE0, 0x2AF9C09, False),
}

F = [  # (function, address, exact Capstone text)
    # task harness polls call the connection poll; cells store the two vtables
    ("harness_poll_a", 0x2B24469, "call 0x2af8be0"),
    ("harness_poll_b", 0x2B2C699, "call 0x2af8be0"),
    ("task_cell_a", 0x2CD23B4, "lea rax, [rip + 0x3777425]"),
    ("task_cell_b", 0x2CD1D74, "lea rax, [rip + 0x37785a5]"),
    ("bind_a", 0x2B3F058, "call 0x2cd2340"),
    ("bind_b", 0x2B3FB4F, "call 0x2cd1d00"),
    # spawn: copy the 0x3a8-byte future, drop it through 0x2aa96b0 on failure
    ("spawn", 0x2B13A3E, "mov rbx, rsi"),
    ("spawn", 0x2B13A41, "mov rsi, rdi"),
    ("spawn", 0x2B13A78, "lea r15, [rsp + 0x28]"),
    ("spawn", 0x2B13A7D, "mov edx, 0x3a8"),
    ("spawn", 0x2B13A82, "mov rdi, r15"),
    ("spawn", 0x2B13A85, "call qword ptr [rip + 0x39cba7d]"),
    ("spawn", 0x2B13AB2, "call 0x2aa96b0"),
    ("spawn", 0x2B13B72, "lea rsi, [rsp + 0x28]"),
    ("spawn", 0x2B13B77, "lea rdi, [rsp + 0xb40]"),
    ("spawn", 0x2B13B7F, "mov edx, 0x3a8"),
    ("spawn", 0x2B13B84, "call qword ptr [rip + 0x39cb97e]"),
    ("spawn", 0x2B13B91, "cmp r15d, 1"),
    ("spawn", 0x2B13B95, "jne 0x2b13ba9"),
    ("spawn", 0x2B13B97, "lea rsi, [rsp + 0xb40]"),
    ("spawn", 0x2B13BA2, "call 0x2b3f030"),
    ("spawn", 0x2B13BA9, "lea rsi, [rsp + 0xb40]"),
    ("spawn", 0x2B13BB4, "call 0x2b3fb20"),
    ("spawn", 0x2B13BE4, "call 0x2aa96b0"),
    ("spawn", 0x2B13BFB, "call 0x2aa96b0"),
    ("spawn", 0x2B13C20, "call 0x2aa96b0"),
    # builder: input pointer, stream copy, address projection, flag, port word
    ("builder", 0x29F7291, "mov r14, rdi"),
    ("builder", 0x29F7294, "lea rdi, [rsp + 0xd8]"),
    ("builder", 0x29F729C, "mov edx, 0x98"),
    ("builder", 0x29F72A1, "mov rsi, r14"),
    ("builder", 0x29F72A4, "call qword ptr [rip + 0x3ae825e]"),
    ("builder", 0x29F72F1, "movups xmm3, xmmword ptr [r14 + 0xc8]"),
    ("builder", 0x29F72F9, "movaps xmmword ptr [rsp + 0xa0], xmm3"),
    ("builder", 0x29F7322, "mov rbx, qword ptr [r14 + 0x128]"),
    ("builder", 0x29F7329, "mov qword ptr [rsp + 0x18], rbx"),
    ("builder", 0x29F732E, "mov rax, qword ptr [r14 + 0x130]"),
    ("builder", 0x29F7335, "mov qword ptr [rsp + 0x68], rax"),
    ("builder", 0x29F733A, "mov rax, qword ptr [r14 + 0x138]"),
    ("builder", 0x29F7341, "mov qword ptr [rsp + 0x60], rax"),
    ("builder", 0x29F7346, "movzx ebp, word ptr [r14 + 0xd8]"),
    ("builder", 0x29F734E, "mov edx, dword ptr [r14 + 0xda]"),
    ("builder", 0x29F7355, "movzx ecx, word ptr [r14 + 0xde]"),
    ("builder", 0x29F738B, "test bpl, 1"),
    ("builder", 0x29F738F, "mov dword ptr [rsp + 0x2c], edx"),
    ("builder", 0x29F7393, "mov word ptr [rsp + 0xe], cx"),
    ("builder", 0x29F7398, "je 0x29f73be"),
    ("builder", 0x29F73B4, "shld r13d, edx, 0x10"),
    ("builder", 0x29F73B9, "mov r15b, 1"),
    ("builder", 0x29F73BE, "xor r15d, r15d"),
    ("builder", 0x29F73C1, "mov r13d, edx"),
    ("builder", 0x29F73C4, "movzx eax, byte ptr [r14 + 0x140]"),
    ("builder", 0x29F73CC, "mov byte ptr [rsp + 0xd], al"),
    ("builder", 0x29F73D0, "movzx r12d, word ptr [rsp + 0x168]"),
    ("builder", 0x29F73D9, "lea r14, [rbx + 0x10]"),
    ("builder", 0x29F73E1, "lock cmpxchg byte ptr [rbx + 0x10], cl"),
    ("builder", 0x29F73EC, "add rbx, 0x18"),
    ("builder", 0x29F73F4, "mov dword ptr [rsp + 0x59], eax"),
    ("builder", 0x29F73FD, "mov qword ptr [rsp + 0x51], rax"),
    ("builder", 0x29F7402, "mov byte ptr [rsp + 0x4c], r15b"),
    ("builder", 0x29F7407, "mov dword ptr [rsp + 0x4d], r13d"),
    ("builder", 0x29F740C, "mov word ptr [rsp + 0x5e], r12w"),
    ("builder", 0x29F741A, "lea rdx, [rsp + 0x4c]"),
    ("builder", 0x29F741F, "mov rsi, rbx"),
    ("builder", 0x29F7422, "call 0x2db50f0"),
    ("builder", 0x29F742F, "call 0x2423f70"),
    ("builder", 0x29F7434, "cmp r13d, 0x100007f"),
    ("builder", 0x29F7444, "cmp rcx, 2"),
    ("builder", 0x29F7453, "jne 0x29f74f3"),
    ("builder", 0x29F74E9, "call 0x29eeed0"),
    ("builder", 0x29F74F3, "inc rcx"),
    ("builder", 0x29F74FD, "cmovne rdx, rcx"),
    ("builder", 0x29F7501, "mov qword ptr [rax], rdx"),
    ("builder", 0x29F7508, "lock cmpxchg byte ptr [r14], cl"),
    ("builder", 0x29F7513, "lea rbx, [rsp + 0x170]"),
    ("builder", 0x29F751B, "lea rsi, [rsp + 0xd8]"),
    ("builder", 0x29F7523, "mov edx, 0x98"),
    ("builder", 0x29F7528, "mov rdi, rbx"),
    ("builder", 0x29F752B, "call qword ptr [rip + 0x3ae7fd7]"),
    ("builder", 0x29F7531, "movzx eax, byte ptr [rsp + 0xd]"),
    ("builder", 0x29F7536, "mov byte ptr [rsp + 0x502], al"),
    ("builder", 0x29F753D, "mov byte ptr [rsp + 0x503], r15b"),
    ("builder", 0x29F7545, "mov dword ptr [rsp + 0x504], r13d"),
    ("builder", 0x29F754D, "mov rax, qword ptr [rsp + 0x20]"),
    ("builder", 0x29F7552, "mov qword ptr [rsp + 0x508], rax"),
    ("builder", 0x29F755A, "mov eax, dword ptr [rsp + 0x28]"),
    ("builder", 0x29F755E, "mov dword ptr [rsp + 0x510], eax"),
    ("builder", 0x29F7565, "mov word ptr [rsp + 0x500], r12w"),
    ("builder", 0x29F7583, "movaps xmm3, xmmword ptr [rsp + 0xa0]"),
    ("builder", 0x29F75A3, "movups xmmword ptr [rsp + 0x238], xmm3"),
    ("builder", 0x29F7602, "mov word ptr [rsp + 0x248], bp"),
    ("builder", 0x29F760A, "mov eax, dword ptr [rsp + 0x2c]"),
    ("builder", 0x29F760E, "mov dword ptr [rsp + 0x24a], eax"),
    ("builder", 0x29F7615, "movzx eax, word ptr [rsp + 0xe]"),
    ("builder", 0x29F761A, "mov word ptr [rsp + 0x24e], ax"),
    ("builder", 0x29F75E8, "mov rax, qword ptr [rsp + 0x68]"),
    ("builder", 0x29F75F5, "mov rax, qword ptr [rsp + 0x60]"),
    ("builder", 0x29F7652, "mov rax, qword ptr [rsp + 0x18]"),
    ("builder", 0x29F7657, "mov qword ptr [rsp + 0x2a8], rax"),
    ("builder", 0x29F765F, "mov byte ptr [rsp + 0x514], 0"),
    ("builder", 0x29F7667, "lea rsi, [rip + 0x3a4c982]"),
    ("builder", 0x29F766E, "mov rdi, rbx"),
    ("builder", 0x29F7671, "call 0x2b13a30"),
    # external tx builder shares the count registry and the port word source
    ("external_builder", 0x29F7791, "mov r14, rdi"),
    ("external_builder", 0x29F7794, "lea rdi, [rsp + 0xd8]"),
    ("external_builder", 0x29F779C, "mov edx, 0x98"),
    ("external_builder", 0x29F77A4, "call qword ptr [rip + 0x3ae7d5e]"),
    ("external_builder", 0x29F7812, "mov rbx, qword ptr [r14 + 0x118]"),
    ("external_builder", 0x29F78C0, "movzx r12d, word ptr [rsp + 0x168]"),
    ("external_builder", 0x29F78D1, "lock cmpxchg byte ptr [rbx + 0x10], cl"),
    ("external_builder", 0x29F78FC, "mov word ptr [rsp + 0x5e], r12w"),
    ("external_builder", 0x29F7912, "call 0x2db50f0"),
    ("external_builder", 0x29F791F, "call 0x2423f70"),
    ("external_builder", 0x29F7924, "cmp r13d, 0x100007f"),
    ("external_builder", 0x29F7934, "cmp rcx, 2"),
    ("external_builder", 0x29F7B17, "call 0x2b13c40"),
    # server loop: registry allocation, select arms, accepted stream hops
    ("server", 0x2AFA1A0, "mov byte ptr [rsp + 0xb8], 0"),
    ("server", 0x2AFA1B4, "mov qword ptr [rsp + 0xc8], 8"),
    ("server", 0x2AFA1C0, "mov edi, 0x38"),
    ("server", 0x2AFA1FF, "mov qword ptr [rbx + 0x108], rax"),
    ("server", 0x2AFA350, "lea rsi, [rsp + 0xb0]"),
    ("server", 0x2AFA358, "lea rdi, [rsp + 0x3e0]"),
    ("server", 0x2AFA360, "mov edx, 0x98"),
    ("server", 0x2AFA365, "call qword ptr [rip + 0x39e519d]"),
    ("server", 0x2AFA36B, "movzx r13d, word ptr [rsp + 0x148]"),
    ("server", 0x2AFA374, "mov r15d, dword ptr [rsp + 0x14a]"),
    ("server", 0x2AFA3BA, "lea rax, [rip - 0x24f603d]"),
    ("server", 0x2AFA3C1, "movsxd rcx, dword ptr [rax + r14*4]"),
    ("server", 0x2AFA3C8, "jmp rcx"),
    ("server", 0x2AFA4AC, "mov r14, qword ptr [rbx + 0x108]"),
    ("server", 0x2AFA54D, "mov qword ptr [rsp + 0x1c0], r14"),
    ("server", 0x2AFA555, "lea rax, [rip - 0x24f43ae]"),
    ("server", 0x2AFA564, "mov qword ptr [rsp + 0x1d0], 0xb"),
    ("server", 0x2AFA5A2, "mov byte ptr [rsp + 0x1d8], 0"),
    ("server", 0x2AFA5AA, "lea rdi, [rsp + 0xa8]"),
    ("server", 0x2AFA5B2, "call 0x29f7780"),
    ("server", 0x2AFA632, "lea rdi, [rsp + 0x290]"),
    ("server", 0x2AFA63A, "lea rsi, [rsp + 0x3e0]"),
    ("server", 0x2AFA642, "mov edx, 0x98"),
    ("server", 0x2AFA647, "call qword ptr [rip + 0x39e4ebb]"),
    ("server", 0x2AFA64D, "test r13b, 1"),
    ("server", 0x2AFA651, "je 0x2afa754"),
    ("server", 0x2AFA657, "lea rdi, [rsp + 0x290]"),
    ("server", 0x2AFA65F, "call 0x2ab9750"),
    ("server", 0x2AFA664, "jmp 0x2afab2c"),
    ("server", 0x2AFA754, "mov rdi, qword ptr [rbx + 0xc0]"),
    ("server", 0x2AFA760, "cmp r15d, 0x100007f"),
    ("server", 0x2AFA767, "je 0x2afa7de"),
    ("server", 0x2AFA76D, "lea rcx, [rip - 0x21bf1b3]"),
    ("server", 0x2AFA77C, "mov qword ptr [rsp + 0x338], 0x11"),
    ("server", 0x2AFA7D1, "call 0x4f0e050"),
    ("server", 0x2AFA7D6, "test al, al"),
    ("server", 0x2AFA7D8, "je 0x2afa657"),
    ("server", 0x2AFA7EC, "lea rdi, [rsp + 0x328]"),
    ("server", 0x2AFA7F4, "lea rsi, [rsp + 0x290]"),
    ("server", 0x2AFA7FC, "mov edx, 0x98"),
    ("server", 0x2AFA801, "call qword ptr [rip + 0x39e4d01]"),
    ("server", 0x2AFA8B0, "mov dword ptr [rsp + 0x18], r15d"),
    ("server", 0x2AFA916, "mov ecx, dword ptr [rsp + 0x18]"),
    ("server", 0x2AFA948, "mov dword ptr [rsp + 0x14], ecx"),
    ("server", 0x2AFA94C, "mov rbp, qword ptr [rbx + 0x108]"),
    ("server", 0x2AFA953, "lock inc qword ptr [rbp]"),
    ("server", 0x2AFA95E, "lea rdi, [rsp + 0x478]"),
    ("server", 0x2AFA966, "lea rsi, [rsp + 0x328]"),
    ("server", 0x2AFA96E, "mov r12, qword ptr [rip + 0x39e4b93]"),
    ("server", 0x2AFA975, "mov edx, 0x98"),
    ("server", 0x2AFA97A, "call r12"),
    ("server", 0x2AFA97D, "mov rcx, r12"),
    ("server", 0x2AFAA04, "lea r12, [rsp + 0xa8]"),
    ("server", 0x2AFAA0C, "mov edx, 0xb0"),
    ("server", 0x2AFAA11, "mov rdi, r12"),
    ("server", 0x2AFAA14, "lea rsi, [rsp + 0x478]"),
    ("server", 0x2AFAA1C, "call rcx"),
    ("server", 0x2AFAA26, "mov eax, dword ptr [rsp + 0x14]"),
    ("server", 0x2AFAA2A, "mov dword ptr [rsp + 0x178], eax"),
    ("server", 0x2AFAA31, "mov word ptr [rsp + 0x180], 0"),
    ("server", 0x2AFAA3B, "mov dword ptr [rsp + 0x182], r15d"),
    ("server", 0x2AFAA4B, "mov qword ptr [rsp + 0x1d0], rbp"),
    ("server", 0x2AFAA53, "lea rax, [rip - 0x24f48a1]"),
    ("server", 0x2AFAA5A, "mov qword ptr [rsp + 0x1d8], rax"),
    ("server", 0x2AFAA62, "mov qword ptr [rsp + 0x1e0], 9"),
    ("server", 0x2AFAA6E, "mov byte ptr [rsp + 0x1e8], 1"),
    ("server", 0x2AFAA76, "mov rdi, r12"),
    ("server", 0x2AFAA79, "call 0x29f7280"),
    ("server", 0x2AFAB3A, "lea rcx, [rbx + 0x28]"),
    ("server", 0x2AFAB42, "lea rsi, [rbx + 0x430]"),
    ("server", 0x2AFAB49, "mov qword ptr [rbx + 0x430], rbx"),
    ("server", 0x2AFAB50, "lea rdi, [rip - 0x24f496b]"),
    ("server", 0x2AFAB5E, "mov qword ptr [rbx + 0x440], 0x15"),
    ("server", 0x2AFAB70, "mov qword ptr [rbx + 0x5f0], rcx"),
    ("server", 0x2AFAB77, "lea rcx, [rip - 0x24f497d]"),
    ("server", 0x2AFAB85, "mov qword ptr [rbx + 0x600], 0x11"),
    ("server", 0x2AFAB97, "mov qword ptr [rbx + 0x7b0], rdx"),
    ("server", 0x2AFAB9E, "lea rcx, [rip - 0x24f4993]"),
    ("server", 0x2AFABAC, "mov qword ptr [rbx + 0x7c0], 0xd"),
    ("server", 0x2AFABC5, "mov qword ptr [rbx + 0x978], rsi"),
    ("server", 0x2AFABCC, "lea rsi, [rbx + 0x970]"),
    ("server", 0x2AFABD3, "lea rdi, [rsp + 0xa8]"),
    ("server", 0x2AFABDE, "call 0x2cde180"),
    ("server", 0x2AFABE3, "mov r14, qword ptr [rsp + 0xa8]"),
    ("server", 0x2AFABEB, "cmp r14, 4"),
    ("server", 0x2AFABEF, "jne 0x2afa350"),
    # select: second arm polls state+0x1c0 and reports index 1
    ("select", 0x2CDE194, "mov rbx, rdi"),
    ("select", 0x2CDE197, "mov r12, qword ptr [rsi]"),
    ("select", 0x2CDE19A, "mov r15, qword ptr [rsi + 8]"),
    ("select", 0x2CDE218, "lea r13, [r15 + 0x1c0]"),
    ("select", 0x2CDE248, "mov rsi, r13"),
    ("select", 0x2CDE24E, "call 0x2cc02d0"),
    ("select", 0x2CDE259, "jmp 0x2cde36c"),
    ("select", 0x2CDE2CA, "mov rsi, r13"),
    ("select", 0x2CDE2D0, "call 0x2cc02d0"),
    ("select", 0x2CDE2DB, "jmp 0x2cde36c"),
    ("select", 0x2CDE357, "mov rsi, r13"),
    ("select", 0x2CDE35D, "call 0x2cc02d0"),
    ("select", 0x2CDE366, "je 0x2cde3fb"),
    ("select", 0x2CDE36C, "lea rdi, [rbx + 8]"),
    ("select", 0x2CDE370, "mov rsi, rsp"),
    ("select", 0x2CDE373, "mov edx, 0xb8"),
    ("select", 0x2CDE378, "call qword ptr [rip + 0x380118a]"),
    ("select", 0x2CDE37E, "or byte ptr [r12], 2"),
    ("select", 0x2CDE383, "mov ecx, 1"),
    ("select", 0x2CDE388, "jmp 0x2cde400"),
    ("select", 0x2CDE3BA, "xor ecx, ecx"),
    ("select", 0x2CDE3EB, "mov ecx, 2"),
    ("select", 0x2CDE400, "mov qword ptr [rbx], rcx"),
    # acceptor: listener pointer, constructor arguments, output copies
    ("acceptor", 0x2CC02E9, "mov rbx, rsi"),
    ("acceptor", 0x2CC02EC, "mov qword ptr [rsp + 0x90], rdi"),
    ("acceptor", 0x2CC030B, "mov rdx, qword ptr [rbx]"),
    ("acceptor", 0x2CC0312, "movups xmm0, xmmword ptr [rbx]"),
    ("acceptor", 0x2CC0315, "movups xmmword ptr [rbx + 0x18], xmm0"),
    ("acceptor", 0x2CC031D, "jmp 0x2cc0616"),
    ("acceptor", 0x2CC0335, "lea rdx, [rbx + 0xf0]"),
    ("acceptor", 0x2CC0354, "mov rdx, qword ptr [rdx]"),
    ("acceptor", 0x2CC0357, "jmp 0x2cc063f"),
    ("acceptor", 0x2CC057A, "mov qword ptr [rbx + 0xf0], r13"),
    ("acceptor", 0x2CC058B, "mov qword ptr [rbx + 0xf8], rax"),
    ("acceptor", 0x2CC0612, "mov rdx, qword ptr [rbx + 0x18]"),
    ("acceptor", 0x2CC0625, "mov qword ptr [rbx + 0xf0], rdx"),
    ("acceptor", 0x2CC063F, "mov qword ptr [rbx + 0xf8], rdx"),
    ("acceptor", 0x2CC0C6D, "mov rbp, r15"),
    ("acceptor", 0x2CC0C70, "shr rbp, 0x10"),
    ("acceptor", 0x2CC0CA2, "mov rax, qword ptr [rbx + 0xf8]"),
    ("acceptor", 0x2CC0CA9, "mov ecx, dword ptr [rax + 0x20]"),
    ("acceptor", 0x2CC0CAC, "lea rdi, [rsp + 0x110]"),
    ("acceptor", 0x2CC0CB9, "mov edx, ebp"),
    ("acceptor", 0x2CC0CBB, "call qword ptr [rip + 0x382687f]"),
    ("acceptor", 0x2CC0CC1, "shr r15, 0x30"),
    ("acceptor", 0x2CC0CD5, "lea rsi, [rsp + 0x120]"),
    ("acceptor", 0x2CC0CDD, "lea rdi, [rsp + 0x230]"),
    ("acceptor", 0x2CC0CE5, "mov r14, qword ptr [rip + 0x381e81c]"),
    ("acceptor", 0x2CC0CEC, "mov edx, 0x88"),
    ("acceptor", 0x2CC0CF1, "call r14"),
    ("acceptor", 0x2CC0CF4, "lea rdi, [rsp + 0x1a8]"),
    ("acceptor", 0x2CC0CFC, "mov edx, 0x88"),
    ("acceptor", 0x2CC0D01, "lea rsi, [rsp + 0x230]"),
    ("acceptor", 0x2CC0D09, "call r14"),
    ("acceptor", 0x2CC0D34, "cmp r12, 3"),
    ("acceptor", 0x2CC0D38, "jne 0x2cc0be0"),
    ("acceptor", 0x2CC0BE0, "mov qword ptr [rbx + 0x30], r12"),
    ("acceptor", 0x2CC0BE8, "lea rdi, [rbx + 0x40]"),
    ("acceptor", 0x2CC0BEC, "lea rsi, [rsp + 0x1a8]"),
    ("acceptor", 0x2CC0BF4, "mov edx, 0x88"),
    ("acceptor", 0x2CC0BF9, "call qword ptr [rip + 0x381e909]"),
    ("acceptor", 0x2CC0BFF, "mov word ptr [rbx + 0xc8], 0"),
    ("acceptor", 0x2CC0C08, "mov dword ptr [rbx + 0xca], ebp"),
    ("acceptor", 0x2CC0C0E, "mov word ptr [rbx + 0xce], r15w"),
    ("acceptor", 0x2CC0C34, "cmp r12, 2"),
    ("acceptor", 0x2CC0C3E, "lea rsi, [rbx + 0x30]"),
    ("acceptor", 0x2CC0C42, "mov edx, 0xb8"),
    ("acceptor", 0x2CC0C47, "mov rdi, qword ptr [rsp + 0x90]"),
    ("acceptor", 0x2CC0C4F, "call qword ptr [rip + 0x381e8b3]"),
    ("stream_new", 0x4784D0A, "mov ebp, ecx"),
    ("stream_new", 0x4784D0C, "mov r15d, edx"),
    ("stream_new", 0x4784D12, "mov r14, rdi"),
    ("stream_new", 0x4784DA7, "mov word ptr [r14 + 0x90], bp"),
    # connection poll: the readers that the teardown and frame checks use
    ("connection_poll", 0x2AF8BFC, "movzx eax, byte ptr [rdi + 0x3a4]"),
    ("connection_poll", 0x2AF8E0A, "mov r12d, dword ptr [rbx + 0xd0]"),
    ("connection_poll", 0x2AF8E11, "cmp r12d, 0x100007f"),
    ("connection_poll", 0x2AF93BB, "movzx ebp, byte ptr [rbx + 0x392]"),
    ("connection_poll", 0x2AF93C2, "lea rax, [rbx + 0x393]"),
    ("connection_poll", 0x2AF93C9, "lea rcx, [rbx + 0x390]"),
    ("connection_poll", 0x2AF96D8, "mov r15, qword ptr [rbx + 0x138]"),
    ("connection_poll", 0x2AF96E7, "lock cmpxchg byte ptr [r15 + 0x10], cl"),
    ("connection_poll", 0x2AF96F3, "movzx eax, byte ptr [rbx + 0x3a3]"),
    ("connection_poll", 0x2AF96FA, "mov byte ptr [rsp + 0x460], al"),
    ("connection_poll", 0x2AF9701, "movdqu xmm0, xmmword ptr [rbx + 0x393]"),
    ("connection_poll", 0x2AF9709, "movdqa xmmword ptr [rsp + 0x450], xmm0"),
    ("connection_poll", 0x2AF9712, "movzx eax, word ptr [rbx + 0x390]"),
    ("connection_poll", 0x2AF9719, "mov word ptr [rsp + 0x462], ax"),
    ("connection_poll", 0x2AF9721, "mov r14, qword ptr [r15 + 0x18]"),
]

# RIP-relative operands: (address, target, kind, expected) where kind is
# import (GLOB_DAT symbol), relative (RELATIVE addend), or bytes (literal).
RIP = [
    (0x2CD23B4, 0x64497E0, "vtable", None),
    (0x2CD1D74, 0x644A320, "vtable", None),
    (0x29F7667, 0x6443FF0, "relative", 0x432BAE),
    (0x2AFA3BA, 0x604384, "table", None),
    (0x2AFA555, 0x6061AE, "bytes", b"external_tx"),
    (0x2AFA76D, 0x93B5C1, "bytes", b"server_is_node_ip"),
    (0x2AFAA53, 0x6061B9, "bytes", b"consensus"),
    (0x2AFAB50, 0x6061EC, "bytes", b"consensus external tx"),
    (0x2AFAB77, 0x606201, "bytes", b"consensus network"),
    (0x2AFAB9E, 0x606212, "bytes", b"consensus rpc"),
    (0x2CC0CBB, 0x64E7540, "relative", 0x4784D00),
    (0x432BAE, None, "location", b"node/src/consensus/server.rs"),
] + [(a, MEMCPY, "import", "memcpy") for a in (
    0x2B13A85, 0x2B13B84, 0x29F72A4, 0x29F752B, 0x29F77A4, 0x2AFA365, 0x2AFA647, 0x2AFA801,
    0x2AFA96E, 0x2CDE378, 0x2CC0CE5, 0x2CC0BF9, 0x2CC0C4F)]

TABLE = (0x604384, [0x2AFA3CA, 0x2AFA632, 0x2AFA5BC, 0x2AFAD17])
VTABLES = {
    0x64497E0: [0x2B242D0, 0x2B2D660, 0x2B2D4E0, 0x2B160C0, 0x2B194F0, 0x2B17B30, 0x2B2FE90, 0x3E0, 0x20, 0x28],
    0x644A320: [0x2B2C500, 0x2B2D640, 0x2B2CF90, 0x2B160C0, 0x2B196D0, 0x2B180B0, 0x2B2F790, 0x3E0, 0x20, 0x28],
}
# Every direct (E8/E9) or RIP-relative reference to these targets, all executable sections.
CENSUS = {
    0x2AF8BE0: [[0x2B24469, "call"], [0x2B2C699, "call"]],
    0x64497E0: [[0x2CD23B4, "rip"]],
    0x644A320: [[0x2CD1D74, "rip"]],
    0x2CD2340: [[0x2B3F058, "call"]],
    0x2CD1D00: [[0x2B3FB4F, "call"]],
    0x2B3F030: [[0x2B13BA2, "call"]],
    0x2B3FB20: [[0x2B13BB4, "call"]],
    0x2B13A30: [[0x29F7671, "call"]],
    0x29F7280: [[0x2AFAA79, "call"]],
}
# No RELATIVE relocation may name a census target except these vtable slots.
RELATIVE_ALLOWED = {0x2B242D0: [0x64497E0], 0x2B2C500: [0x644A320]}

# Straight-line regions: exactly these calls, branches only to the listed exits
# (0x2afa303: reference-count overflow abort; 0x2cc057a: accept error tag 2;
# 0x2cc0be0: the accepted-stream join), and no direct branch from anywhere in the
# FDE lands strictly inside the region.
STRAIGHT = [
    ("builder", 0x29F73EC, 0x29F7434, [0x29F7422, 0x29F742F], []),
    ("builder", 0x29F7513, 0x29F7676, [0x29F752B, 0x29F7671], []),
    ("server", 0x2AFA7EC, 0x2AFAA7E, [0x2AFA801, 0x2AFA8F0, 0x2AFA97A, 0x2AFAA1C, 0x2AFAA79], [0x2AFA303]),
    ("acceptor", 0x2CC0BE0, 0x2CC0C3E, [0x2CC0BF9], [0x2CC057A]),
    ("acceptor", 0x2CC0C6D, 0x2CC0D3E, [0x2CC0CBB, 0x2CC0CF1, 0x2CC0D09], [0x2CC0BE0]),
]
# Direct branches (whole FDE) to these targets must come from exactly these sources.
BRANCH_SOURCES = [
    ("select", 0x2CDE36C, [0x2CDE259, 0x2CDE2DB]),
    ("server", 0x2AFA754, [0x2AFA651]),
    ("server", 0x2AFA7EC, [0x2AFACEF]),
    ("server", 0x2AFA350, [0x2AFABEF]),
    ("acceptor", 0x2CC0BE0, [0x2CC0D38]),
    ("acceptor", 0x2CC063F, [0x2CC0357]),
]
# Complete rsp-relative store censuses: (function, start, end, rsp window, expected {address: [offset, size]}).
STORES = [
    ("builder", 0x29F73EC, 0x29F7422, (0x4C, 0x60),
     {0x29F73F4: [0x59, 4], 0x29F73FD: [0x51, 8], 0x29F7402: [0x4C, 1], 0x29F7407: [0x4D, 4], 0x29F740C: [0x5E, 2]}),
    ("builder", 0x29F7513, 0x29F7676, (0x170, 0x518),
     {0x29F7536: [0x502, 1], 0x29F753D: [0x503, 1], 0x29F7545: [0x504, 4], 0x29F7552: [0x508, 8],
      0x29F755E: [0x510, 4], 0x29F7565: [0x500, 2], 0x29F758B: [0x208, 16], 0x29F7593: [0x218, 16],
      0x29F759B: [0x228, 16], 0x29F75A3: [0x238, 16], 0x29F75BB: [0x268, 16], 0x29F75C3: [0x278, 16],
      0x29F75D3: [0x288, 8], 0x29F75E0: [0x290, 8], 0x29F75ED: [0x298, 8], 0x29F75FA: [0x2A0, 8],
      0x29F7602: [0x248, 2], 0x29F760E: [0x24A, 4], 0x29F761A: [0x24E, 2], 0x29F7627: [0x250, 8],
      0x29F7633: [0x258, 4], 0x29F763F: [0x25C, 8], 0x29F764B: [0x264, 4], 0x29F7657: [0x2A8, 8],
      0x29F765F: [0x514, 1]}),
    # builder input fields input+0xd0..+0x148 (input base = rsp+0xa8)
    ("server", 0x2AFAA1E, 0x2AFAA79, (0x178, 0x1F0),
     {0x2AFAA2A: [0x178, 4], 0x2AFAA31: [0x180, 2], 0x2AFAA3B: [0x182, 4], 0x2AFAA43: [0x1C8, 8],
      0x2AFAA4B: [0x1D0, 8], 0x2AFAA5A: [0x1D8, 8], 0x2AFAA62: [0x1E0, 8], 0x2AFAA6E: [0x1E8, 1]}),
]
# Tracked stack words that no rsp-relative store may touch in the listed linear ranges.
UNTOUCHED = [
    ("builder", 0x29F72AA, 0x29F7513, [(0xD8, 0x170)], "stream copy before the future copy"),
    ("builder", 0x29F732E, 0x29F7652, [(0x18, 0x20)], "registry pointer spill"),
    ("builder", 0x29F73D0, 0x29F7531, [(0xD, 0xE)], "flag byte spill"),
    ("server", 0x2AFA36B, 0x2AFA3C8, [(0x470, 0x472)], "port word after hop 1"),
    ("server", 0x2AFA64D, 0x2AFA657, [(0x320, 0x322)], "port word after hop 2"),
    ("server", 0x2AFA754, 0x2AFA801, [(0x320, 0x322)], "port word after hop 2 (IPv4 path)"),
    ("server", 0x2AFACA8, 0x2AFACF4, [(0x320, 0x322)], "port word on the once-initialiser detour"),
    ("server", 0x2AFA807, 0x2AFA97A, [(0x3B8, 0x3BA)], "port word after hop 3"),
    ("server", 0x2AFA97D, 0x2AFAA1C, [(0x508, 0x50A)], "port word after hop 4"),
    ("server", 0x2AFAA1E, 0x2AFAA79, [(0x138, 0x13A)], "builder input port word"),
]
# Register liveness on the control-flow graph (review fix, 2026-12-17): no instruction
# on any path from `start` to a use, not passing `start` again, may write the register,
# and `start` must dominate every use (no use reachable from the FDE entry while
# `start` is blocked). Successors: fall-through, direct branch targets inside the FDE,
# JUMP_TABLES for indirect jumps (any other indirect jump on a path is an error).
# Calls fall through (conservative) and clobber the caller-saved registers.
# (function, start, uses, registers)
REGISTERS = [
    ("builder", 0x29F73D9, [0x29F740C, 0x29F7565], ["r12"]),
    ("builder", 0x29F73C4, [0x29F7402, 0x29F7407, 0x29F7434, 0x29F753D, 0x29F7545], ["r13", "r15"]),
    ("builder", 0x29F734E, [0x29F738B, 0x29F743E, 0x29F7602], ["rbp"]),
    ("external_builder", 0x29F7794, [0x29F77A1, 0x29F7812], ["r14"]),
    ("server", 0x2AFA953, [0x2AFAA4B], ["rbp"]),
    ("server", 0x2AFA37C, [0x2AFA760, 0x2AFA8B0, 0x2AFAA3B], ["r15"]),
    ("stream_new", 0x4784D0C, [0x4784DA7], ["rbp"]),
    ("stream_new", 0x4784D15, [0x4784DA7], ["r14"]),
]
JUMP_TABLES = {0x2AFA3C8: [0x2AFA3CA, 0x2AFA632, 0x2AFA5BC, 0x2AFAD17]}
# The acceptor is an async state machine with seven unresolved jump tables, so its
# register claims stay linear; STRAIGHT and BRANCH_SOURCES above close the direct
# entries into these ranges. (function, start, end, registers)
REGISTERS_LINEAR = [
    ("acceptor", 0x2CC0C74, 0x2CC0D3E, ["rbp"]),
    ("acceptor", 0x2CC0BE0, 0x2CC0C08, ["rbp"]),
    ("acceptor", 0x2CC0CC5, 0x2CC0D3E, ["r15"]),
    ("acceptor", 0x2CC0BE0, 0x2CC0C0E, ["r15"]),
    ("acceptor", 0x2CC0616, 0x2CC063F, ["rdx"]),
]
REG_NAMES = {r: {r, r + "d", r + "w", r + "b"} for r in ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]}
REG_NAMES.update({"rax": {"rax", "eax", "ax", "al", "ah"}, "rcx": {"rcx", "ecx", "cx", "cl", "ch"},
                  "rdx": {"rdx", "edx", "dx", "dl", "dh"}, "rsi": {"rsi", "esi", "si", "sil"},
                  "rdi": {"rdi", "edi", "di", "dil"}, "rbp": {"rbp", "ebp", "bp", "bpl"}})
CALLER_SAVED = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
# Every store through a base register to these member bytes, whole FDE: (function, base, lo, hi, writers).
# +0xf0 is reloaded on the resume path 0x2cc0354 -> 0x2cc063f; it holds the listener
# pointer (0x2cc0625) or, in the error-delay state, r13 (0x2cc057a).
MEMBERS = [
    ("acceptor", "rbx", 0xF8, 0x100, [0x2CC058B, 0x2CC063F]),
    ("acceptor", "rbx", 0xF0, 0xF8, [0x2CC057A, 0x2CC0625]),
]
# Spawn Location of the builder's tokio::spawn (#[track_caller]).
LOCATION = (0x6443FF0, "node/src/consensus/server.rs", 605, 5)
# Check families. Every family must be the only rejector of at least one control.
FAMILIES = (
    "fde", "facts", "rip.import", "rip.relative", "rip.bytes", "rip.location", "location", "table",
    "vtables.slots", "vtables.trailer", "straight.branch", "straight.calls", "straight.into",
    "branch_sources", "stores", "untouched", "members", "registers", "registers.linear",
    "census.call", "census.jmp", "census.rip", "relative_census",
)


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Image:
    def __init__(self, data, patches=None, relocations=None, fdes=None, base=None):
        self.data = data
        self.patches = dict(patches or {})
        self.sections = base.sections if base else sections(data)
        if relocations is None:
            relocations = base.relocations if base else self._relocations()
        self.relocations = relocations
        if fdes is None:
            fdes = base.fdes if base else eh_frame_records(data, self.sections)[1]
        self.fdes = sorted(fdes, key=lambda f: f["start"])
        self.starts = [f["start"] for f in self.fdes]
        self._decoded = {}

    def section(self, va, size):
        found = [s for s in self.sections if s["type"] != 8
                 and s["address"] <= va and va + size <= s["address"] + s["size"]]
        require(len(found) == 1, f"unbacked VA {va:#x}")
        return found[0]

    def get(self, va, size):
        s = self.section(va, size)
        offset = s["offset"] + va - s["address"]
        raw = bytearray(self.data[offset:offset + size])
        for address, value in self.patches.items():
            if va <= address < va + size:
                raw[address - va] = value
        return bytes(raw)

    def _relocations(self):
        rela, = [s for s in self.sections if s["name"] == ".rela.dyn"]
        result = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", self.data, off)
            require(slot not in result, "duplicate relocation slot")
            result[slot] = (info, addend)
        return result

    def symbol(self, info):
        dynsym, = [s for s in self.sections if s["name"] == ".dynsym"]
        dynstr, = [s for s in self.sections if s["name"] == ".dynstr"]
        name = struct.unpack_from("<I", self.data, dynsym["offset"] + (info >> 32) * 24)[0]
        start = dynstr["offset"] + name
        return self.data[start:self.data.index(b"\0", start)].decode("ascii")

    def fde_at(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        hits = [f for f in self.fdes[max(0, i - 64):i + 1] if f["start"] <= va < f["end"]]
        return hits[-1] if hits else None

    def decode(self, start, end):
        if (start, end) not in self._decoded:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            md.detail = True
            rows = list(md.disasm(self.get(start, end - start), start))
            require(rows and rows[-1].address + rows[-1].size == end, f"incomplete sweep {start:#x}")
            self._decoded[(start, end)] = {r.address: r for r in rows}
        return self._decoded[(start, end)]


def text(row):
    return f"{row.mnemonic} {row.op_str}".strip()


def rip_target(row):
    for op in row.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            return row.address + row.size + op.mem.disp
    return None


def direct_target(row):
    if (row.mnemonic in BRANCH or row.mnemonic == "call") and len(row.operands) == 1:
        op = row.operands[0]
        if op.type == capstone.x86.X86_OP_IMM:
            return op.imm
    return None


def rsp_store(row):
    """(offset, size) of an rsp-based destination operand, or None."""
    if not row.operands or row.mnemonic in {"cmp", "test", "push", "pop", "call", "lea"}:
        return None
    op = row.operands[0]
    if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RSP \
            and op.mem.index == 0:
        return op.mem.disp, op.size
    return None


def in_range(rows, start, end):
    require(start in rows and (end in rows or end == max(rows) + rows[max(rows)].size),
            f"range {start:#x}..{end:#x} not on instruction boundaries")
    return [rows[a] for a in sorted(rows) if start <= a < end]


_BASE_CANDIDATES = {}


def scan_candidates(image, targets):
    """Positions p whose 4 bytes, read as a rel32/disp32 ending an instruction of
    trailing immediate size z, point to a target: va(p) + 4 + z + d == target."""
    key = tuple(sorted(targets))
    tset = np.array(key, dtype=np.int64)
    if key not in _BASE_CANDIDATES:
        found = set()
        for s in image.sections:
            if s["type"] == 8 or not s["flags"] & 4 or not s["size"]:
                continue
            buf = np.frombuffer(image.data, dtype=np.uint8, count=s["size"], offset=s["offset"])
            chunk = 1 << 22
            for c in range(0, s["size"] - 3, chunk):
                stop = min(s["size"] - 3, c + chunk)
                for k in range(4):
                    count = (stop - c - k + 3) // 4
                    if count <= 0:
                        continue
                    d = buf[c + k:c + k + 4 * count].view("<i4").astype(np.int64)
                    pos = s["address"] + c + k + 4 * np.arange(count, dtype=np.int64)
                    base = pos + 4 + d
                    for z in (0, 1, 2, 4):
                        for i in np.nonzero(np.isin(base + z, tset))[0]:
                            found.add((int(pos[i]), z, int(base[i] + z)))
        _BASE_CANDIDATES[key] = found
    found = set(_BASE_CANDIDATES[key])
    if image.patches:  # rescan bytes near overlays with the patched view
        near = {a for p in image.patches for a in range(p - 8, p + 8)}
        found = {c for c in found if c[0] not in near}
        for p in near:
            try:
                d = struct.unpack("<i", image.get(p, 4))[0]
            except ValueError:
                continue
            for z in (0, 1, 2, 4):
                if p + 4 + z + d in targets:
                    found.add((p, z, p + 4 + z + d))
    return found


def census(image, targets):
    refs = {t: set() for t in targets}
    for p, z, t in sorted(scan_candidates(image, targets)):
        fde = image.fde_at(p)
        require(fde is not None, f"reference candidate {p:#x} -> {t:#x} outside every FDE")
        rows = image.decode(fde["start"], fde["end"])
        hit = [r for a, r in rows.items() if a < p and a + r.size == p + 4 + z]
        if not hit:
            continue  # bytes inside another instruction, not a reference
        r = hit[0]
        if direct_target(r) == t and r.bytes[0] in (0xE8, 0xE9):
            refs[t].add((r.address, "call" if r.bytes[0] == 0xE8 else "jmp"))
        elif rip_target(r) == t:
            refs[t].add((r.address, "rip"))
    return {t: sorted(v) for t, v in refs.items()}


def written(row):
    """Register names an instruction writes; calls also clobber the caller-saved set."""
    names = {row.reg_name(x) for x in row.regs_access()[1]}
    if row.mnemonic == "call":
        names |= set().union(*(REG_NAMES[r] for r in CALLER_SAVED))
    return names


def successors(rows, row):
    nxt = row.address + row.size
    if row.mnemonic in {"ret", "ud2", "hlt", "int3"}:
        return []
    target = direct_target(row)
    if row.mnemonic == "jmp":
        if target is None:
            require(row.address in JUMP_TABLES, f"unresolved indirect jump {row.address:#x} on a checked path")
            return list(JUMP_TABLES[row.address])
        return [target]
    if row.mnemonic in BRANCH:
        return [target, nxt]
    return [nxt]


def reach(rows, origin, blocked):
    seen, todo = set(), [origin]
    while todo:
        a = todo.pop()
        if a in seen or a not in rows:
            continue  # outside the FDE: a tail call leaves the function
        seen.add(a)
        todo.extend(s for s in successors(rows, rows[a]) if s not in blocked)
    return seen


def on_paths(rows, entry, start, uses):
    """Instructions on some path start -> use that does not pass start again."""
    require(not reach(rows, entry, {start}) & set(uses), f"{start:#x} does not dominate {[hex(u) for u in uses]}")
    forward = reach(rows, start, {start})
    missing = [hex(u) for u in uses if u not in forward]
    require(not missing, f"uses {missing} not reachable from {start:#x}")
    preds = {}
    for a in forward:
        for s in successors(rows, rows[a]):
            if s in forward and s != start:
                preds.setdefault(s, []).append(a)
    path, todo = set(), list(uses)
    while todo:
        a = todo.pop()
        if a not in path:
            path.add(a)
            todo.extend(preds.get(a, []))
    return path


def check(image, collect=None):
    """Run every check family. collect=None raises on the first failure; a list
    collects the first failure of each family as (family, message)."""
    def run(family, fn, *args):
        try:
            fn(*args)
        except ValueError as error:
            if collect is None:
                raise
            collect.append((family, str(error)))

    out = {"functions": {}, "facts": len(F)}
    rows_by = {}

    def fde_extents():
        for name, (start, end, _) in FUNCTIONS.items():
            require([(f["start"], f["end"]) for f in image.fdes if f["start"] == start] == [(start, end)],
                    f"FDE extent {name}")
    run("fde", fde_extents)
    for name, (start, end, _) in FUNCTIONS.items():
        rows_by[name] = image.decode(start, end)
        out["functions"][name] = [hex(start), hex(end), len(rows_by[name])]
    all_rows = {a: r for rows in rows_by.values() for a, r in rows.items()}

    def facts():
        for name, address, expected in F:
            rows = rows_by[name]
            require(address in rows, f"{name}: {address:#x} is not an instruction start")
            require(text(rows[address]) == expected, f"{name} {address:#x}: {text(rows[address])!r} != {expected!r}")
        for address, target, kind, _ in RIP:
            if kind != "location":
                require(rip_target(all_rows[address]) == target, f"RIP target {address:#x}")
    run("facts", facts)

    def rip_entry(address, target, kind, expected):
        if kind == "location":
            require(image.get(address, len(expected)) == expected, f"literal {address:#x}")
        elif kind == "import":
            info = image.relocations.get(target)
            require(info and info[0] & 0xFFFFFFFF == GLOB_DAT and image.symbol(info[0]) == expected,
                    f"import slot {target:#x}")
        elif kind == "relative":
            require(image.relocations.get(target, (0, None))[0] & 0xFFFFFFFF == RELATIVE
                    and image.relocations[target][1] == expected, f"relative slot {target:#x}")
        elif kind == "bytes":
            require(image.get(target, len(expected) + 1)[:len(expected)] == expected, f"string {target:#x}")
    for entry in RIP:
        if entry[2] in {"location", "import", "relative", "bytes"}:
            run("rip." + entry[2], rip_entry, *entry)

    def location():
        address, path, line, column = LOCATION
        got = struct.unpack("<QII", image.get(address + 8, 16))
        require(got == (len(path), line, column), f"builder spawn Location {got}")
    run("location", location)
    out["spawn_location"] = list(LOCATION[1:])

    def table():
        base, entries = TABLE
        got = [base + struct.unpack("<i", image.get(base + 4 * i, 4))[0] for i in range(len(entries))]
        require(got == entries, f"select dispatch table {[hex(x) for x in got]}")
    run("table", table)

    def vtable_slot(vt, i, value):
        info = image.relocations.get(vt + 8 * i)
        if i < 7:
            require(info and info[0] & 0xFFFFFFFF == RELATIVE and info[1] == value, f"vtable {vt:#x}[{i}]")
        else:
            require(info is None and struct.unpack("<Q", image.get(vt + 8 * i, 8))[0] == value,
                    f"vtable {vt:#x}[{i}] constant")
    for vt, slots in VTABLES.items():
        for i, value in enumerate(slots):
            run("vtables.slots" if i < 7 else "vtables.trailer", vtable_slot, vt, i, value)

    def straight(part, name, start, end, calls, exits):
        region = in_range(rows_by[name], start, end)
        if part == "branch":
            require(all(direct_target(r) in exits for r in region if r.mnemonic in BRANCH),
                    f"branch in {name} {start:#x}")
        elif part == "calls":
            require([r.address for r in region if r.mnemonic == "call"] == calls, f"calls in {name} {start:#x}")
        else:
            inside = [r.address for r in rows_by[name].values()
                      if r.mnemonic in BRANCH and direct_target(r) is not None and start < direct_target(r) < end]
            require(not inside, f"branch into {name} {start:#x}..{end:#x} from {[hex(a) for a in inside]}")
    for entry in STRAIGHT:
        for part in ("branch", "calls", "into"):
            run("straight." + part, straight, part, *entry)

    def branch_sources(name, target, sources):
        got = sorted(r.address for r in rows_by[name].values()
                     if r.mnemonic in BRANCH and direct_target(r) == target)
        require(got == sources, f"branches to {name} {target:#x} from {[hex(a) for a in got]}")
    for entry in BRANCH_SOURCES:
        run("branch_sources", branch_sources, *entry)

    out["stores"] = []

    def stores(name, start, end, window, expected):
        lo, hi = window
        got = {}
        for r in in_range(rows_by[name], start, end):
            st = rsp_store(r)
            if st and st[0] < hi and st[0] + st[1] > lo:
                got[r.address] = [st[0], st[1]]
        require(got == expected, f"store census {name} {start:#x}: {got}")
        out["stores"].append({hex(a): v for a, v in sorted(got.items())})
    for entry in STORES:
        run("stores", stores, *entry)
    # Future fields written by the builder block (future base = rsp+0x170).
    out["future_fields"] = {hex(a): [hex(o - 0x170), n] for a, (o, n) in sorted(STORES[1][4].items())}

    def untouched(name, start, end, ranges, label):
        for r in in_range(rows_by[name], start, end):
            st = rsp_store(r)
            require(not (st and any(st[0] < b and st[0] + st[1] > a for a, b in ranges)),
                    f"{label}: store at {r.address:#x}")
    for entry in UNTOUCHED:
        run("untouched", untouched, *entry)

    def members(name, base, lo, hi, writers):
        got = []
        for r in rows_by[name].values():
            if r.operands and r.mnemonic not in {"cmp", "test", "push", "pop", "call", "lea"}:
                op = r.operands[0]
                if op.type == capstone.x86.X86_OP_MEM and r.reg_name(op.mem.base) == base \
                        and op.mem.disp < hi and op.mem.disp + op.size > lo:
                    got.append(r.address)
        require(sorted(got) == writers, f"member stores {name} {base}+{lo:#x}: {[hex(a) for a in sorted(got)]}")
    for entry in MEMBERS:
        run("members", members, *entry)

    out["register_paths"] = []

    def registers(name, start, uses, regs):
        rows = rows_by[name]
        path = on_paths(rows, FUNCTIONS[name][0], start, uses)
        for a in sorted(path):
            hit = written(rows[a]) & set().union(*(REG_NAMES[reg] for reg in regs))
            require(not hit, f"{name}: {a:#x} writes {sorted(hit)} on a path {start:#x} -> {[hex(u) for u in uses]}")
        out["register_paths"].append([name, hex(start), regs, len(path), hex(min(path)), hex(max(path))])
    for entry in REGISTERS:
        run("registers", registers, *entry)

    def registers_linear(name, start, end, regs):
        for r in in_range(rows_by[name], start, end):
            hit = written(r) & set().union(*(REG_NAMES[reg] for reg in regs))
            require(not hit, f"{name}: {r.address:#x} writes {sorted(hit)}")
    for entry in REGISTERS_LINEAR:
        run("registers.linear", registers_linear, *entry)

    refs = census(image, set(CENSUS))

    def census_kind(target, expected, kind):
        want = [[a, k] for a, k in expected if k == kind]
        got = [[a, k] for a, k in refs[target] if k == kind]
        require(got == want, f"reference census {target:#x}: {[(hex(a), k) for a, k in refs[target]]}")
    for target, expected in CENSUS.items():
        for kind in ("call", "jmp", "rip"):
            run("census." + kind, census_kind, target, expected, kind)

    def relative_census():
        for slot, (info, addend) in image.relocations.items():
            if info & 0xFFFFFFFF == RELATIVE and (addend in CENSUS or addend in RELATIVE_ALLOWED):
                require(slot in RELATIVE_ALLOWED.get(addend, []), f"RELATIVE slot {slot:#x} names {addend:#x}")
    run("relative_census", relative_census)
    out["census"] = {hex(t): [[hex(a), k] for a, k in v] for t, v in refs.items()}
    return out, rows_by


def export(rows_by):
    lines = []
    for name, (start, end, keep) in FUNCTIONS.items():
        if not keep:
            continue
        lines.append(f"# {name} {start:#x}..{end:#x}")
        for a in sorted(rows_by[name]):
            r = rows_by[name][a]
            lines.append(f"{a:#x}\t{r.bytes.hex()}\t{text(r)}")
    return "\n".join(lines) + "\n"


def rel32(address, size, target):
    """Patch the rel32 that ends an instruction of `size` bytes at `address`."""
    return {address + size - 4 + i: b for i, b in enumerate(struct.pack("<i", target - address - size))}


def reloc(image, slot, info=None, addend=None):
    relocations = dict(image.relocations)
    old = relocations.get(slot, (None, None))
    relocations[slot] = (old[0] if info is None else info, old[1] if addend is None else addend)
    return relocations


def nothing(patches):
    return lambda image: (patches, None, None)


# Each control overlays bytes, relocations or FDE extents and must be rejected.
CONTROLS = [
    ("port word store moved to +0x392", nothing({0x29F7565 + 5: 0x02})),
    ("port word load from stream+0x92", nothing({0x29F73D0 + 5: 0x6A})),
    ("future copy length 0x90", nothing({0x29F7523 + 1: 0x90})),
    ("future state byte 1", nothing({0x29F765F + 7: 0x01})),
    ("key port moved to +0x5c", nothing({0x29F740C + 5: 0x5C})),
    ("registry read from input+0x120", nothing({0x29F7322 + 3: 0x20})),
    ("flag constant 0", nothing({0x2AFAA6E + 7: 0x00})),
    ("builder input registry from server+0x100", nothing({0x2AFA94C + 3: 0x00})),
    ("spawn copy length 0x3a0", nothing({0x2B13A7D + 1: 0xA0})),
    ("select arm index 2", nothing({0x2CDE383 + 1: 0x02})),
    ("acceptor port from listener+0x24", nothing({0x2CC0CA9 + 2: 0x24})),
    ("acceptor listener spill +0xf0", nothing({0x2CC063F + 3: 0xF0})),
    ("constructor stores +0x92", nothing({0x4784DA7 + 4: 0x92})),
    ("dispatch entry 1 aliases entry 0",
     nothing({0x604384 + 4 + i: b for i, b in enumerate(struct.pack("<i", 0x2AFA3CA - 0x604384))})),
    ("server call retargeted to external builder", nothing(rel32(0x2AFAA79, 5, 0x29F7780))),
    ("extra caller of the builder", nothing(rel32(0x2AFAD4C, 5, 0x29F7280))),
    ("vtable poll slot retargeted", lambda image: ({}, reloc(image, 0x64497E0, addend=0x2B2C500), None)),
    ("RELATIVE pointer to the builder",
     lambda image: ({}, reloc(image, 0x7FFFFFF0, info=image.relocations[0x64497E0][0], addend=0x29F7280), None)),
    ("teardown key reads +0x392", nothing({0x2AF9712 + 3: 0x92})),
    ("frame check reads +0xd4", nothing({0x2AF8E0A + 3: 0xD4})),
    ("select second arm polls the first state", nothing({0x2CDE248 + 2: 0xFE})),
    ("extra store over the future port word", nothing({0x29F75D3 + 4: 0x00, 0x29F75D3 + 5: 0x05})),
    ("store over the port word after hop 3", nothing({0x2AFA8A0 + 4: 0xB8, 0x2AFA8A0 + 5: 0x03})),
    # Review fix: the earlier rbp control patched 0x29f74a3 on the count>=2 rejection
    # path; it is kept below as a must-accept control. These two are on paths to the tag store.
    ("rbp clobbered on the admitted path (xor ebp, ebp at 0x29f7504)", nothing({0x29F7505: 0xED})),
    ("rbp clobbered on the unlock slow path that rejoins 0x29f7513", nothing({0x29F76C8: 0xF5})),
    ("prologue branch 0x2afa16a into the IPv4 admission path (start does not dominate)",
     nothing(rel32(0x2AFA16A, 6, 0x2AFA75B))),
    ("rbp loaded over the peer address in the acceptor (0x2cc0c79)", nothing({0x2CC0C7B: 0x6C})),
    ("call before the acceptor listener spill clobbers rdx (0x2cc0616)",
     nothing({0x2CC0616: 0xE8, **rel32(0x2CC0616, 5, 0x2C7F360), 0x2CC061B: 0x90, 0x2CC061C: 0x90})),
    ("extra store to the acceptor listener slot +0xf8", nothing({0x2CC064D + 3: 0xF8, 0x2CC064D + 4: 0x00})),
    # Review fix: one control per check family that no other family rejects.
    ("conditional exit inside the future block (jne at 0x29f757b)",
     nothing({**{0x29F757B: 0x0F, 0x29F757C: 0x85}, **rel32(0x29F757B, 6, 0x29F7691), 0x29F7581: 0x90, 0x29F7582: 0x90})),
    ("extra call inside the future block (0x29f756e)", nothing({0x29F756E: 0xE8, **rel32(0x29F756E, 5, 0x29F2BA0)})),
    ("unlock slow path rejoins inside the future block", nothing(rel32(0x29F76D1, 5, 0x29F7531))),
    ("select arm 0 result joins the arm 1 copy", nothing(rel32(0x2CDE276, 5, 0x2CDE36C))),
    ("tail jump to the builder from the select", nothing(rel32(0x2CDE276, 5, 0x29F7280))),
    ("listener label first byte 'C'", nothing({0x606201: ord("C")})),
    ("poll vtable trailer 0x3e0 -> 0x3e8", nothing({0x64497E0 + 0x38: 0xE8})),
    ("memcpy GLOB_DAT slot names __libc_start_main",
     lambda image: ({}, reloc(image, MEMCPY, info=(1 << 32) | GLOB_DAT), None)),
    ("poll vtable slot 1 retargeted", lambda image: ({}, reloc(image, 0x64497E8, addend=0x2B2D670), None)),
    ("stream constructor slot retargeted", lambda image: ({}, reloc(image, 0x64E7540, addend=0x4784D10), None)),
    ("spawn Location path literal 'N'", nothing({0x432BAE: ord("N")})),
    ("spawn Location line 606", nothing({0x6443FF0 + 16: 0x5E})),
    ("RIP reference to the poll vtable (0x2afad1e)", nothing(rel32(0x2AFAD1E, 7, 0x64497E0))),
    ("builder FDE end shortened to 0x29f7770",
     lambda image: ({}, None, [dict(f, end=0x29F7770) if f["start"] == 0x29F7280 else f for f in image.fdes])),
]
# Must be accepted: off every checked path, so a path-sensitive check must not reject it.
ACCEPTED = [
    ("rbp clobbered on the count>=2 rejection path (0x29f74a3, no later rbp use)", nothing({0x29F74A4: 0xED})),
]


def run_controls(data, image):
    results = []
    for label, make in CONTROLS + ACCEPTED:
        patches, relocations, fdes = make(image)
        failures = []
        try:
            check(Image(data, patches, relocations, fdes, base=image), failures)
        except ValueError as error:  # the decode itself failed, outside every family
            failures.append(("decode", str(error)))
        families = sorted({family for family, _ in failures})
        results.append([label, "rejected" if failures else "ACCEPTED", failures[0][1][:160] if failures else "",
                        families])
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = BINARY.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN, "target digest")
    image = Image(data)
    summary, rows_by = check(image)
    summary = {"task": "RE-012", "issue": 3911, "target_sha256": PIN,
               "capstone": capstone.__version__, "numpy": np.__version__, **summary}
    disassembly = export(rows_by)
    summary["disassembly_sha256"] = hashlib.sha256(disassembly.encode()).hexdigest()
    if args.controls:
        summary["controls"] = run_controls(data, image)
        must_reject = summary["controls"][:len(CONTROLS)]
        bad = [c for c in must_reject if c[1] != "rejected"]
        bad += [c for c in summary["controls"][len(CONTROLS):] if c[1] != "ACCEPTED"]
        require(not bad, f"controls misclassified: {bad}")
        sole = {family: [c[0] for c in must_reject if c[3] == [family]] for family in FAMILIES}
        require(all(sole.values()), f"families without a sole control: {[f for f, v in sole.items() if not v]}")
        summary["sole_controls"] = sole
    rendered = json.dumps(summary, indent=1) + "\n"
    if args.write:
        (HERE / "records.json").write_text(rendered)
        (HERE / "disassembly.txt").write_text(disassembly)
    else:
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
        for key in [k for k in summary if k != "controls" or "controls" in retained]:
            require(retained.get(key) == summary[key], f"records.json differs at {key}")
        require((HERE / "disassembly.txt").read_text() == disassembly, "disassembly.txt differs")
    print(json.dumps({k: summary[k] for k in ("facts", "census")}, indent=1))
    if args.controls:
        print(f"controls rejected: {sum(c[1] == 'rejected' for c in summary['controls'][:len(CONTROLS)])}/{len(CONTROLS)}; "
              f"must-accept controls accepted: {sum(c[1] == 'ACCEPTED' for c in summary['controls'][len(CONTROLS):])}"
              f"/{len(ACCEPTED)}")
        for c in summary["controls"]:
            print("  ", c[0], "->", c[1], c[3], c[2])
        print("families with a sole control:", len(summary["sole_controls"]), "/", len(FAMILIES))
    print("OK")


if __name__ == "__main__":
    main()
