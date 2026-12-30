#!/usr/bin/env python3
"""Re-derive which port each node #115 consensus server listener requests.

Static reads only: the pinned ELF is parsed as data and decoded with Capstone;
no captured code is executed or emulated. The checks are grouped into FAMILIES;
every family must be the only rejector of at least one corruption control.

    python3 verify.py                      # check and compare with records.json
    python3 verify.py --controls           # also run the corruption controls
    python3 verify.py --controls --write   # regenerate records.json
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

FUNCTIONS = {  # name: (FDE start, FDE end)
    "bind_a": (0x2A64130, 0x2A64BD7),
    "bind_b": (0x2B905A0, 0x2B91042),
    "bind_helper": (0x475B3F0, 0x475B521),
    "ctor_a": (0x2AF0660, 0x2AF45E1),
    "ctor_b": (0x2CBBBE0, 0x2CBFC3F),
    "spawn_box": (0x2A90FE0, 0x2A910C0),
    "server": (0x2AFA140, 0x2AFAE1E),
}

F = [  # (function, address, exact Capstone text)
    # bind poll A: state 0 builds 0.0.0.0:<u16 table[index byte +0x194]>
    ("bind_a", 0x2A6414C, "movzx eax, byte ptr [rsi + 0x195]"),
    ("bind_a", 0x2A64153, "lea rcx, [rip - 0x2461102]"),
    ("bind_a", 0x2A64161, "mov qword ptr [rsp + 0x70], rdi"),
    ("bind_a", 0x2A64166, "jmp rax"),
    ("bind_a", 0x2A64168, "movzx eax, byte ptr [rbx + 0x194]"),
    ("bind_a", 0x2A64179, "lea rcx, [rip - 0x245d168]"),
    ("bind_a", 0x2A64180, "movzx eax, word ptr [rcx + rax*2]"),
    ("bind_a", 0x2A64184, "mov dword ptr [rbx + 2], 0"),
    ("bind_a", 0x2A6418B, "mov word ptr [rbx + 6], ax"),
    ("bind_a", 0x2A6418F, "mov word ptr [rbx], 0"),
    # self pointer +0x20 -> +0x68, 32-byte copies +0xd0 -> +0xf0 (retained) and +0x110 -> +0x130 (bind input)
    ("bind_a", 0x2A641A2, "lea rcx, [rbx + 0x20]"),
    ("bind_a", 0x2A641A6, "mov qword ptr [rbx + 0x20], rbx"),
    ("bind_a", 0x2A641D3, "mov qword ptr [rbx + 0x48], rcx"),
    ("bind_a", 0x2A64205, "mov rcx, qword ptr [rbx + 0x48]"),
    ("bind_a", 0x2A64249, "mov qword ptr [rbx + 0x68], rcx"),
    ("bind_a", 0x2A64731, "mov rax, qword ptr [rbx + 0x68]"),
    ("bind_a", 0x2A64735, "mov rax, qword ptr [rax]"),
    ("bind_a", 0x2A64738, "lea r13, [rbx + 0xd0]"),
    ("bind_a", 0x2A6473F, "movups xmm0, xmmword ptr [rax]"),
    ("bind_a", 0x2A64742, "movups xmm1, xmmword ptr [rax + 0x10]"),
    ("bind_a", 0x2A64746, "movups xmmword ptr [rbx + 0xd0], xmm0"),
    ("bind_a", 0x2A6474D, "movups xmmword ptr [rbx + 0xe0], xmm1"),
    ("bind_a", 0x2A64762, "movups xmm0, xmmword ptr [r13]"),
    ("bind_a", 0x2A64767, "movups xmm1, xmmword ptr [r13 + 0x10]"),
    ("bind_a", 0x2A6476C, "movups xmmword ptr [rbx + 0x100], xmm1"),
    ("bind_a", 0x2A64773, "movups xmmword ptr [rbx + 0xf0], xmm0"),
    ("bind_a", 0x2A6477A, "movups xmm0, xmmword ptr [r13]"),
    ("bind_a", 0x2A64784, "movups xmmword ptr [rbx + 0x110], xmm0"),
    ("bind_a", 0x2A647A0, "movups xmm0, xmmword ptr [rbx + 0x110]"),
    ("bind_a", 0x2A647B5, "movups xmmword ptr [rbx + 0x130], xmm0"),
    ("bind_a", 0x2A647BC, "movzx eax, word ptr [rbx + 0x130]"),
    ("bind_a", 0x2A647E6, "mov word ptr [rsp + 0x20], ax"),
    ("bind_a", 0x2A647EB, "mov eax, dword ptr [rbx + 0x132]"),
    ("bind_a", 0x2A647F5, "movzx eax, word ptr [rbx + 0x136]"),
    ("bind_a", 0x2A647FC, "mov word ptr [rsp + 0x26], ax"),
    ("bind_a", 0x2A64815, "lea rsi, [rsp + 0x20]"),
    ("bind_a", 0x2A6481A, "call qword ptr [rip + 0x3a82888]"),
    # success: retained port (+0xf6 for tag 0, +0x10c otherwise) -> +0xb8 -> result +0x20
    ("bind_a", 0x2A649F1, "lea rcx, [rbx + 0xf6]"),
    ("bind_a", 0x2A649F8, "cmp byte ptr [rbx + 0xf0], 0"),
    ("bind_a", 0x2A649FF, "lea rdx, [rbx + 0x10c]"),
    ("bind_a", 0x2A64A06, "cmovne rcx, rdx"),
    ("bind_a", 0x2A64A0A, "movzx ecx, word ptr [rcx]"),
    ("bind_a", 0x2A64A0D, "jmp 0x2a64859"),
    ("bind_a", 0x2A6487F, "mov word ptr [rbx + 0xb8], cx"),
    ("bind_a", 0x2A6488A, "jne 0x2a64a35"),
    ("bind_a", 0x2A64A35, "lea rcx, [rbx + 0xa8]"),
    ("bind_a", 0x2A64A3C, "mov rdx, qword ptr [rcx + 0x10]"),
    ("bind_a", 0x2A64A40, "mov qword ptr [rsp + 0xd0], rdx"),
    ("bind_a", 0x2A64A9B, "mov rax, qword ptr [rsp + 0xd0]"),
    ("bind_a", 0x2A64AA3, "mov rcx, qword ptr [rsp + 0x70]"),
    ("bind_a", 0x2A64AA8, "mov qword ptr [rcx + 0x20], rax"),
    # bind poll B: the same steps with its own tables
    ("bind_b", 0x2B905BC, "movzx eax, byte ptr [rsi + 0x195]"),
    ("bind_b", 0x2B905C3, "lea rcx, [rip - 0x25892c2]"),
    ("bind_b", 0x2B905D1, "mov qword ptr [rsp + 0x70], rdi"),
    ("bind_b", 0x2B905D8, "movzx eax, byte ptr [rbx + 0x194]"),
    ("bind_b", 0x2B905E9, "lea rcx, [rip - 0x2580cfe]"),
    ("bind_b", 0x2B905F0, "movzx eax, word ptr [rcx + rax*2]"),
    ("bind_b", 0x2B905F4, "mov dword ptr [rbx + 2], 0"),
    ("bind_b", 0x2B905FB, "mov word ptr [rbx + 6], ax"),
    ("bind_b", 0x2B905FF, "mov word ptr [rbx], 0"),
    ("bind_b", 0x2B90BA8, "movups xmmword ptr [rbx + 0xd0], xmm0"),
    ("bind_b", 0x2B90BD5, "movups xmmword ptr [rbx + 0xf0], xmm0"),
    ("bind_b", 0x2B90C7C, "call qword ptr [rip + 0x3956426]"),
    ("bind_b", 0x2B90E53, "lea rcx, [rbx + 0xf6]"),
    ("bind_b", 0x2B90E5A, "cmp byte ptr [rbx + 0xf0], 0"),
    ("bind_b", 0x2B90E61, "lea rdx, [rbx + 0x10c]"),
    ("bind_b", 0x2B90E68, "cmovne rcx, rdx"),
    ("bind_b", 0x2B90E6C, "movzx ecx, word ptr [rcx]"),
    ("bind_b", 0x2B90E6F, "jmp 0x2b90cbb"),
    ("bind_b", 0x2B90CE1, "mov word ptr [rbx + 0xb8], cx"),
    ("bind_b", 0x2B90CEC, "jne 0x2b90e97"),
    ("bind_b", 0x2B90E97, "lea rcx, [rbx + 0xa8]"),
    ("bind_b", 0x2B90E9E, "mov rdx, qword ptr [rcx + 0x10]"),
    ("bind_b", 0x2B90EA2, "mov qword ptr [rsp + 0xd0], rdx"),
    ("bind_b", 0x2B90EFD, "mov rax, qword ptr [rsp + 0xd0]"),
    ("bind_b", 0x2B90F05, "mov rcx, qword ptr [rsp + 0x70]"),
    ("bind_b", 0x2B90F0A, "mov qword ptr [rcx + 0x20], rax"),
    # bind helper: socket(tag*8+2, SOCK_STREAM|NONBLOCK|CLOEXEC); sockaddr_in{2, htons(port), addr}; bind; listen(128)
    ("bind_helper", 0x475B3FA, "mov r14, rsi"),
    ("bind_helper", 0x475B400, "movzx r15d, word ptr [rsi]"),
    ("bind_helper", 0x475B404, "lea edi, [r15*8 + 2]"),
    ("bind_helper", 0x475B40C, "mov esi, 0x80801"),
    ("bind_helper", 0x475B491, "movzx eax, word ptr [r14 + 6]"),
    ("bind_helper", 0x475B496, "rol ax, 8"),
    ("bind_helper", 0x475B49A, "add r14, 2"),
    ("bind_helper", 0x475B4A1, "mov edx, 0x10"),
    ("bind_helper", 0x475B4A6, "mov si, 2"),
    ("bind_helper", 0x475B4AA, "mov edi, dword ptr [r14]"),
    ("bind_helper", 0x475B4AD, "mov word ptr [rsp + 0xc], si"),
    ("bind_helper", 0x475B4B2, "mov word ptr [rsp + 0xe], ax"),
    ("bind_helper", 0x475B4B7, "mov dword ptr [rsp + 0x10], edi"),
    ("bind_helper", 0x475B4C4, "lea rsi, [rsp + 0xc]"),
    ("bind_helper", 0x475B4CB, "call qword ptr [rip + 0x1d8d54f]"),
    ("bind_helper", 0x475B4D7, "mov esi, 0x80"),
    ("bind_helper", 0x475B4DC, "call qword ptr [rip + 0x1d8fb8e]"),
    # constructor A: indices 5, 2, 3 -> results +0x1088, +0x10b0, stack +0x2510 -> future +0x00, +0x28, +0x50
    ("ctor_a", 0x2AF22D5, "mov word ptr [rbx + 0x12bc], 5"),
    ("ctor_a", 0x2AF22E8, "lea rsi, [rbx + 0x1128]"),
    ("ctor_a", 0x2AF22EF, "lea rdi, [rsp + 0x90]"),
    ("ctor_a", 0x2AF22FA, "call 0x2a64130"),
    ("ctor_a", 0x2AF2301, "cmp dword ptr [rsp + 0x90], 2"),
    ("ctor_a", 0x2AF2309, "je 0x2af2413"),
    ("ctor_a", 0x2AF2316, "movdqu xmm0, xmmword ptr [rsp + 0x90]"),
    ("ctor_a", 0x2AF231F, "movups xmm1, xmmword ptr [rsp + 0xa0]"),
    ("ctor_a", 0x2AF2327, "movdqu xmmword ptr [rbx + 0x1088], xmm0"),
    ("ctor_a", 0x2AF232F, "movups xmmword ptr [rbx + 0x1098], xmm1"),
    ("ctor_a", 0x2AF2336, "mov rax, qword ptr [rsp + 0xb0]"),
    ("ctor_a", 0x2AF233E, "mov qword ptr [rbx + 0x10a8], rax"),
    ("ctor_a", 0x2AF2363, "mov word ptr [rbx + 0x12bc], 2"),
    ("ctor_a", 0x2AF236C, "lea rsi, [rbx + 0x1128]"),
    ("ctor_a", 0x2AF2373, "lea rdi, [rsp + 0x150]"),
    ("ctor_a", 0x2AF237E, "call 0x2a64130"),
    ("ctor_a", 0x2AF2385, "cmp dword ptr [rsp + 0x150], 2"),
    ("ctor_a", 0x2AF238D, "je 0x2af2413"),
    ("ctor_a", 0x2AF239A, "movdqu xmm0, xmmword ptr [rsp + 0x150]"),
    ("ctor_a", 0x2AF23A3, "movups xmm1, xmmword ptr [rsp + 0x160]"),
    ("ctor_a", 0x2AF23AB, "movdqu xmmword ptr [rbx + 0x10b0], xmm0"),
    ("ctor_a", 0x2AF23B3, "movups xmmword ptr [rbx + 0x10c0], xmm1"),
    ("ctor_a", 0x2AF23BA, "mov rax, qword ptr [rsp + 0x170]"),
    ("ctor_a", 0x2AF23C2, "mov qword ptr [rbx + 0x10d0], rax"),
    ("ctor_a", 0x2AF23E7, "mov word ptr [rbx + 0x12bc], 3"),
    ("ctor_a", 0x2AF23F0, "lea rsi, [rbx + 0x1128]"),
    ("ctor_a", 0x2AF23F7, "lea rdi, [rsp + 0x5f0]"),
    ("ctor_a", 0x2AF2402, "call 0x2a64130"),
    ("ctor_a", 0x2AF2407, "cmp dword ptr [rsp + 0x5f0], 2"),
    ("ctor_a", 0x2AF240F, "jne 0x2af244d"),
    ("ctor_a", 0x2AF244D, "mov rax, qword ptr [rsp + 0x610]"),
    ("ctor_a", 0x2AF2455, "mov qword ptr [rsp + 0x2530], rax"),
    ("ctor_a", 0x2AF245D, "movdqu xmm0, xmmword ptr [rsp + 0x5f0]"),
    ("ctor_a", 0x2AF2466, "movups xmm1, xmmword ptr [rsp + 0x600]"),
    ("ctor_a", 0x2AF246E, "movaps xmmword ptr [rsp + 0x2520], xmm1"),
    ("ctor_a", 0x2AF2476, "movdqa xmmword ptr [rsp + 0x2510], xmm0"),
    ("ctor_a", 0x2AF24EF, "mov rdx, qword ptr [rbx + 0x10a8]"),
    ("ctor_a", 0x2AF24F6, "mov qword ptr [rsp + 0x610], rdx"),
    ("ctor_a", 0x2AF24FE, "movups xmm0, xmmword ptr [rbx + 0x1088]"),
    ("ctor_a", 0x2AF2505, "movups xmm1, xmmword ptr [rbx + 0x1098]"),
    ("ctor_a", 0x2AF250C, "movaps xmmword ptr [rsp + 0x600], xmm1"),
    ("ctor_a", 0x2AF2514, "movaps xmmword ptr [rsp + 0x5f0], xmm0"),
    ("ctor_a", 0x2AF251C, "mov rdx, qword ptr [rbx + 0x10d0]"),
    ("ctor_a", 0x2AF2523, "mov qword ptr [rsp + 0x638], rdx"),
    ("ctor_a", 0x2AF252B, "movups xmm0, xmmword ptr [rbx + 0x10b0]"),
    ("ctor_a", 0x2AF2532, "movups xmm1, xmmword ptr [rbx + 0x10c0]"),
    ("ctor_a", 0x2AF2539, "movups xmmword ptr [rsp + 0x628], xmm1"),
    ("ctor_a", 0x2AF2541, "movups xmmword ptr [rsp + 0x618], xmm0"),
    ("ctor_a", 0x2AF2549, "mov rdx, qword ptr [rsp + 0x2530]"),
    ("ctor_a", 0x2AF2551, "mov qword ptr [rsp + 0x660], rdx"),
    ("ctor_a", 0x2AF2559, "movaps xmm0, xmmword ptr [rsp + 0x2510]"),
    ("ctor_a", 0x2AF2561, "movaps xmm1, xmmword ptr [rsp + 0x2520]"),
    ("ctor_a", 0x2AF2569, "movaps xmmword ptr [rsp + 0x650], xmm1"),
    ("ctor_a", 0x2AF2571, "movaps xmmword ptr [rsp + 0x640], xmm0"),
    ("ctor_a", 0x2AF2652, "mov edi, 0x9a0"),
    ("ctor_a", 0x2AF2657, "call qword ptr [rip + 0x39ece23]"),
    ("ctor_a", 0x2AF2666, "mov r13, rax"),
    ("ctor_a", 0x2AF2669, "lea rsi, [rsp + 0x5f0]"),
    ("ctor_a", 0x2AF2671, "mov edx, 0x9a0"),
    ("ctor_a", 0x2AF2676, "mov rdi, rax"),
    ("ctor_a", 0x2AF2679, "call qword ptr [rip + 0x39ece89]"),
    ("ctor_a", 0x2AF2687, "jne 0x2af376e"),
    ("ctor_a", 0x2AF268D, "lea r8, [rip + 0x3954b7c]"),
    ("ctor_a", 0x2AF269F, "mov rcx, r13"),
    ("ctor_a", 0x2AF26A2, "call 0x15d6730"),
    ("ctor_a", 0x2AF37A5, "jmp 0x2af268d"),
    # constructor B: same indices; future on the stack at +0x6a0, boxed by spawn_box
    ("ctor_b", 0x2CBD9A8, "mov word ptr [rbx + 0x12bc], 5"),
    ("ctor_b", 0x2CBD9BB, "lea rsi, [rbx + 0x1128]"),
    ("ctor_b", 0x2CBD9C2, "lea rdi, [rsp + 0xa0]"),
    ("ctor_b", 0x2CBD9CD, "call 0x2b905a0"),
    ("ctor_b", 0x2CBD9D4, "cmp dword ptr [rsp + 0xa0], 2"),
    ("ctor_b", 0x2CBD9E9, "movdqu xmm0, xmmword ptr [rsp + 0xa0]"),
    ("ctor_b", 0x2CBD9F2, "movups xmm1, xmmword ptr [rsp + 0xb0]"),
    ("ctor_b", 0x2CBD9FA, "movdqu xmmword ptr [rbx + 0x1088], xmm0"),
    ("ctor_b", 0x2CBDA02, "movups xmmword ptr [rbx + 0x1098], xmm1"),
    ("ctor_b", 0x2CBDA09, "mov rax, qword ptr [rsp + 0xc0]"),
    ("ctor_b", 0x2CBDA11, "mov qword ptr [rbx + 0x10a8], rax"),
    ("ctor_b", 0x2CBDA36, "mov word ptr [rbx + 0x12bc], 2"),
    ("ctor_b", 0x2CBDA3F, "lea rsi, [rbx + 0x1128]"),
    ("ctor_b", 0x2CBDA46, "lea rdi, [rsp + 0x140]"),
    ("ctor_b", 0x2CBDA51, "call 0x2b905a0"),
    ("ctor_b", 0x2CBDA58, "cmp dword ptr [rsp + 0x140], 2"),
    ("ctor_b", 0x2CBDA6D, "movdqu xmm0, xmmword ptr [rsp + 0x140]"),
    ("ctor_b", 0x2CBDA76, "movups xmm1, xmmword ptr [rsp + 0x150]"),
    ("ctor_b", 0x2CBDA7E, "movdqu xmmword ptr [rbx + 0x10b0], xmm0"),
    ("ctor_b", 0x2CBDA86, "movups xmmword ptr [rbx + 0x10c0], xmm1"),
    ("ctor_b", 0x2CBDA8D, "mov rax, qword ptr [rsp + 0x160]"),
    ("ctor_b", 0x2CBDA95, "mov qword ptr [rbx + 0x10d0], rax"),
    ("ctor_b", 0x2CBDABA, "mov word ptr [rbx + 0x12bc], 3"),
    ("ctor_b", 0x2CBDAC3, "lea rsi, [rbx + 0x1128]"),
    ("ctor_b", 0x2CBDACA, "lea rdi, [rsp + 0x6a0]"),
    ("ctor_b", 0x2CBDAD5, "call 0x2b905a0"),
    ("ctor_b", 0x2CBDADA, "cmp dword ptr [rsp + 0x6a0], 2"),
    ("ctor_b", 0x2CBDAE2, "jne 0x2cbdb25"),
    ("ctor_b", 0x2CBDB25, "mov rax, qword ptr [rsp + 0x6c0]"),
    ("ctor_b", 0x2CBDB2D, "mov qword ptr [rsp + 0x2190], rax"),
    ("ctor_b", 0x2CBDB35, "movdqu xmm0, xmmword ptr [rsp + 0x6a0]"),
    ("ctor_b", 0x2CBDB3E, "movups xmm1, xmmword ptr [rsp + 0x6b0]"),
    ("ctor_b", 0x2CBDB46, "movaps xmmword ptr [rsp + 0x2180], xmm1"),
    ("ctor_b", 0x2CBDB4E, "movdqa xmmword ptr [rsp + 0x2170], xmm0"),
    ("ctor_b", 0x2CBDBC7, "mov rdx, qword ptr [rbx + 0x10a8]"),
    ("ctor_b", 0x2CBDBCE, "mov qword ptr [rsp + 0x6c0], rdx"),
    ("ctor_b", 0x2CBDBD6, "movups xmm0, xmmword ptr [rbx + 0x1088]"),
    ("ctor_b", 0x2CBDBDD, "movups xmm1, xmmword ptr [rbx + 0x1098]"),
    ("ctor_b", 0x2CBDBE4, "movaps xmmword ptr [rsp + 0x6b0], xmm1"),
    ("ctor_b", 0x2CBDBEC, "movaps xmmword ptr [rsp + 0x6a0], xmm0"),
    ("ctor_b", 0x2CBDBF4, "movups xmm0, xmmword ptr [rbx + 0x10b0]"),
    ("ctor_b", 0x2CBDBFB, "movups xmm1, xmmword ptr [rbx + 0x10c0]"),
    ("ctor_b", 0x2CBDC02, "movups xmmword ptr [rsp + 0x6c8], xmm0"),
    ("ctor_b", 0x2CBDC0A, "movups xmmword ptr [rsp + 0x6d8], xmm1"),
    ("ctor_b", 0x2CBDC12, "mov rdx, qword ptr [rbx + 0x10d0]"),
    ("ctor_b", 0x2CBDC19, "mov qword ptr [rsp + 0x6e8], rdx"),
    ("ctor_b", 0x2CBDC21, "mov rdx, qword ptr [rsp + 0x2190]"),
    ("ctor_b", 0x2CBDC29, "mov qword ptr [rsp + 0x710], rdx"),
    ("ctor_b", 0x2CBDC31, "movaps xmm0, xmmword ptr [rsp + 0x2170]"),
    ("ctor_b", 0x2CBDC39, "movaps xmm1, xmmword ptr [rsp + 0x2180]"),
    ("ctor_b", 0x2CBDC41, "movaps xmmword ptr [rsp + 0x700], xmm1"),
    ("ctor_b", 0x2CBDC49, "movaps xmmword ptr [rsp + 0x6f0], xmm0"),
    ("ctor_b", 0x2CBDD2A, "lea rdx, [rsp + 0x6a0]"),
    ("ctor_b", 0x2CBDD32, "call 0x2a90fe0"),
    ("spawn_box", 0x2A90FEB, "mov r12, rdx"),
    ("spawn_box", 0x2A90FF4, "mov edi, 0x9a0"),
    ("spawn_box", 0x2A91004, "mov rbx, rax"),
    ("spawn_box", 0x2A91007, "mov edx, 0x9a0"),
    ("spawn_box", 0x2A9100C, "mov rdi, rax"),
    ("spawn_box", 0x2A9100F, "mov rsi, r12"),
    ("spawn_box", 0x2A91012, "call qword ptr [rip + 0x3a4e4f0]"),
    ("spawn_box", 0x2A91022, "lea r8, [rip + 0x39b61e7]"),
    ("spawn_box", 0x2A91034, "mov rcx, rbx"),
    ("spawn_box", 0x2A91037, "call 0x15d6730"),
    # server poll: future base rbx; arm states hold +0x00, +0x28, +0x50 with their labels
    ("server", 0x2AFA154, "mov rbx, rdi"),
    ("server", 0x2AFA157, "movzx eax, byte ptr [rdi + 0x998]"),
    ("server", 0x2AFAB3A, "lea rcx, [rbx + 0x28]"),
    ("server", 0x2AFAB3E, "lea rdx, [rbx + 0x50]"),
    ("server", 0x2AFAB49, "mov qword ptr [rbx + 0x430], rbx"),
    ("server", 0x2AFAB50, "lea rdi, [rip - 0x24f496b]"),
    ("server", 0x2AFAB70, "mov qword ptr [rbx + 0x5f0], rcx"),
    ("server", 0x2AFAB77, "lea rcx, [rip - 0x24f497d]"),
    ("server", 0x2AFAB97, "mov qword ptr [rbx + 0x7b0], rdx"),
    ("server", 0x2AFAB9E, "lea rcx, [rip - 0x24f4993]"),
]

PORT_TABLES = {0x607018: [4001, 4002, 4003, 4004, 4005, 3998, 3999],
               0x60F8F2: [4001, 4002, 4003, 4004, 4005, 3998, 3999]}
STATE_TABLES = {0x603058: 0x2A64168, 0x607308: 0x2B905D8}  # entry 0 (unresumed) -> address-building block
RIP = [  # (address, target, kind, expected)
    (0x2A64153, 0x603058, "table", None), (0x2B905C3, 0x607308, "table", None),
    (0x2A64179, 0x607018, "table", None), (0x2B905E9, 0x60F8F2, "table", None),
    (0x2A6481A, 0x64E70A8, "relative", 0x475B3F0), (0x2B90C7C, 0x64E70A8, "relative", 0x475B3F0),
    (0x475B4CB, 0x64E8A20, "import", "bind"), (0x475B4DC, 0x64EB070, "import", "listen"),
    (0x2AF2679, MEMCPY, "import", "memcpy"), (0x2A91012, MEMCPY, "import", "memcpy"),
    (0x2AF268D, 0x6447210, "vtable", None), (0x2A91022, 0x6447210, "vtable", None),
    (0x2AFAB50, 0x6061EC, "bytes", b"consensus external tx"),
    (0x2AFAB77, 0x606201, "bytes", b"consensus network"),
    (0x2AFAB9E, 0x606212, "bytes", b"consensus rpc"),
]
# Box<dyn Future> vtable of the 0x9a0-byte server future: drop, size, align, poll.
VTABLE = (0x6447210, [("relative", 0x2A998B0), ("constant", 0x9A0), ("constant", 8), ("relative", 0x2AFA140)])
CENSUS = {  # every direct (E8/E9) or RIP-relative reference, all executable sections
    0x6447210: [[0x2A91022, "rip"], [0x2A91090, "rip"], [0x2AF268D, "rip"], [0x2AF39A1, "rip"]],
    0x2A90FE0: [[0x2CBDD32, "call"]],
    0x2AFA140: [],
}
RELATIVE_ONLY = {0x2AFA140: [0x6447228]}  # every RELATIVE slot naming the server poll
# Every store through a base register to these member bytes, whole FDE.
MEMBERS = [
    ("ctor_a", "rbx", 0x1088, 0x10D8, [0x2AF2327, 0x2AF232F, 0x2AF233E, 0x2AF23AB, 0x2AF23B3, 0x2AF23C2]),
    ("ctor_b", "rbx", 0x1088, 0x10D8, [0x2CBD9FA, 0x2CBDA02, 0x2CBDA11, 0x2CBDA7E, 0x2CBDA86, 0x2CBDA95]),
    ("server", "rbx", 0x00, 0x78, []),
    ("bind_a", "rbx", 0xB8, 0xBA, [0x2A6487F]),
    ("bind_b", "rbx", 0xB8, 0xBA, [0x2B90CE1]),
]
# Complete rsp-relative store censuses in the future-assembly ranges.
STORES = [
    ("ctor_a", 0x2AF244D, 0x2AF2679, (0x5F0, 0x668),
     {0x2AF24F6: [0x610, 8], 0x2AF250C: [0x600, 16], 0x2AF2514: [0x5F0, 16], 0x2AF2523: [0x638, 8],
      0x2AF2539: [0x628, 16], 0x2AF2541: [0x618, 16], 0x2AF2551: [0x660, 8], 0x2AF2569: [0x650, 16],
      0x2AF2571: [0x640, 16]}),
    ("ctor_a", 0x2AF244D, 0x2AF2679, (0x2510, 0x2538), {0x2AF2455: [0x2530, 8], 0x2AF246E: [0x2520, 16],
                                                       0x2AF2476: [0x2510, 16]}),
    ("ctor_b", 0x2CBDB25, 0x2CBDD32, (0x6A0, 0x718),
     {0x2CBDBCE: [0x6C0, 8], 0x2CBDBE4: [0x6B0, 16], 0x2CBDBEC: [0x6A0, 16], 0x2CBDC02: [0x6C8, 16],
      0x2CBDC0A: [0x6D8, 16], 0x2CBDC19: [0x6E8, 8], 0x2CBDC29: [0x710, 8], 0x2CBDC41: [0x700, 16],
      0x2CBDC49: [0x6F0, 16]}),
    ("ctor_b", 0x2CBDB25, 0x2CBDD32, (0x2170, 0x2198), {0x2CBDB2D: [0x2190, 8], 0x2CBDB46: [0x2180, 16],
                                                       0x2CBDB4E: [0x2170, 16]}),
]
# No direct branch from outside these ranges lands strictly inside them.
CLOSED = [("ctor_a", 0x2AF244D, 0x2AF2679), ("ctor_b", 0x2CBDB25, 0x2CBDD32)]
# Registers not written in these linear ranges (r13 = the allocation; callee-saved across calls).
REGISTERS = [("ctor_a", 0x2AF2669, 0x2AF269F, "r13"), ("ctor_a", 0x2AF376E, 0x2AF37AA, "r13")]
REG_NAMES = {"r13": {"r13", "r13d", "r13w", "r13b"}}
# Listener slots of the server future, in constructor order.
SLOTS = [(0x00, 0x2AFAB49, 0x2AFAB50), (0x28, 0x2AFAB70, 0x2AFAB77), (0x50, 0x2AFAB97, 0x2AFAB9E)]
INDEX_FACTS = {"ctor_a": [0x2AF22D5, 0x2AF2363, 0x2AF23E7], "ctor_b": [0x2CBD9A8, 0x2CBDA36, 0x2CBDABA]}
FAMILIES = ("fde", "facts", "rip.import", "rip.relative", "rip.bytes", "port_tables", "state_tables",
            "vtable", "census.call", "census.rip", "relative_census", "members", "stores", "closed",
            "registers")


def _strict_object_pairs_218_2334(pairs):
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

    def get(self, va, size):
        found = [s for s in self.sections if s["type"] != 8
                 and s["address"] <= va and va + size <= s["address"] + s["size"]]
        require(len(found) == 1, f"unbacked VA {va:#x}")
        offset = found[0]["offset"] + va - found[0]["address"]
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


def in_range(rows, start, end):
    require(start in rows and end in rows, f"range {start:#x}..{end:#x} not on instruction boundaries")
    return [rows[a] for a in sorted(rows) if start <= a < end]


_BASE_SCAN = {}


def census(image, targets):
    """Every rel32/disp32 in executable sections that resolves to a target, qualified
    by decoding its containing FDE from the start. The unpatched scan is cached;
    bytes near overlays are rescanned with the patched view."""
    key = tuple(sorted(targets))
    if key not in _BASE_SCAN:
        tset = np.array(key, dtype=np.int64)
        found = set()
        for s in image.sections:
            if s["type"] == 8 or not s["flags"] & 4 or not s["size"]:
                continue
            buf = np.frombuffer(image.data, dtype=np.uint8, count=s["size"], offset=s["offset"])
            for k in range(4):
                count = (s["size"] - k - 3) // 4
                d = buf[k:k + 4 * count].view("<i4").astype(np.int64)
                pos = s["address"] + k + 4 * np.arange(count, dtype=np.int64)
                for z in (0, 1, 2, 4):
                    for i in np.nonzero(np.isin(pos + 4 + d + z, tset))[0]:
                        found.add((int(pos[i]), z))
        _BASE_SCAN[key] = found
    near = {a for p in image.patches for a in range(p - 8, p + 8)}
    found = {c for c in _BASE_SCAN[key] if c[0] not in near}
    for p in near:
        try:
            d = struct.unpack("<i", image.get(p, 4))[0]
        except ValueError:
            continue
        found |= {(p, z) for z in (0, 1, 2, 4) if p + 4 + z + d in targets}
    refs = {t: set() for t in targets}
    for p, z in found:
        fde = image.fde_at(p)
        if fde is None:
            continue
        rows = image.decode(fde["start"], fde["end"])
        hit = [r for a, r in rows.items() if a < p and a + r.size == p + 4 + z]
        if not hit:
            continue
        r = hit[0]
        t = direct_target(r) if r.bytes[0] in (0xE8, 0xE9) else rip_target(r)
        if t in refs:
            refs[t].add((r.address, "rip" if rip_target(r) == t else "call" if r.bytes[0] == 0xE8 else "jmp"))
    return {t: sorted(v) for t, v in refs.items()}


def check(image, collect=None):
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
        for name, (start, end) in FUNCTIONS.items():
            require([(f["start"], f["end"]) for f in image.fdes if f["start"] == start] == [(start, end)],
                    f"FDE extent {name}")
    run("fde", fde_extents)
    for name, (start, end) in FUNCTIONS.items():
        rows_by[name] = image.decode(start, end)
        out["functions"][name] = [hex(start), hex(end), len(rows_by[name])]
    all_rows = {a: r for rows in rows_by.values() for a, r in rows.items()}

    def facts():
        for name, address, expected in F:
            rows = rows_by[name]
            require(address in rows, f"{name}: {address:#x} is not an instruction start")
            require(text(rows[address]) == expected, f"{name} {address:#x}: {text(rows[address])!r} != {expected!r}")
        for address, target, _, _ in RIP:
            require(rip_target(all_rows[address]) == target, f"RIP target {address:#x}")
    run("facts", facts)

    def rip_entry(address, target, kind, expected):
        info = image.relocations.get(target)
        if kind == "import":
            require(info and info[0] & 0xFFFFFFFF == GLOB_DAT and image.symbol(info[0]) == expected,
                    f"import slot {target:#x}")
        elif kind == "relative":
            require(info and info[0] & 0xFFFFFFFF == RELATIVE and info[1] == expected, f"relative slot {target:#x}")
        else:
            require(image.get(target, len(expected) + 1)[:len(expected)] == expected, f"string {target:#x}")
    for entry in RIP:
        if entry[2] in {"import", "relative", "bytes"}:
            run("rip." + entry[2], rip_entry, *entry)

    def port_tables():
        for base, values in PORT_TABLES.items():
            got = [struct.unpack("<H", image.get(base + 2 * i, 2))[0] for i in range(len(values))]
            require(got == values, f"port table {base:#x}: {got}")
    run("port_tables", port_tables)

    def state_tables():
        for base, target in STATE_TABLES.items():
            got = base + struct.unpack("<i", image.get(base, 4))[0]
            require(got == target, f"state table {base:#x} entry 0 -> {got:#x}")
    run("state_tables", state_tables)

    def vtable():
        base, slots = VTABLE
        for i, (kind, value) in enumerate(slots):
            info = image.relocations.get(base + 8 * i)
            if kind == "relative":
                require(info and info[0] & 0xFFFFFFFF == RELATIVE and info[1] == value, f"vtable {base:#x}[{i}]")
            else:
                require(info is None and struct.unpack("<Q", image.get(base + 8 * i, 8))[0] == value,
                        f"vtable {base:#x}[{i}] constant")
    run("vtable", vtable)

    refs = census(image, set(CENSUS))

    def census_kind(target, expected, kind):
        want = [[a, k] for a, k in expected if k == kind]
        got = [[a, k] for a, k in refs[target] if k == kind]
        require(got == want, f"reference census {target:#x}: {[(hex(a), k) for a, k in refs[target]]}")
    for target, expected in CENSUS.items():
        run("census.call", census_kind, target, expected, "call")
        run("census.call", census_kind, target, expected, "jmp")
        run("census.rip", census_kind, target, expected, "rip")
    out["census"] = {hex(t): [[hex(a), k] for a, k in v] for t, v in refs.items()}

    def relative_census():
        for target, slots in RELATIVE_ONLY.items():
            got = sorted(s for s, (info, addend) in image.relocations.items()
                         if info & 0xFFFFFFFF == RELATIVE and addend == target)
            require(got == slots, f"RELATIVE slots naming {target:#x}: {[hex(s) for s in got]}")
    run("relative_census", relative_census)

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

    def stores(name, start, end, window, expected):
        lo, hi = window
        got = {}
        for r in in_range(rows_by[name], start, end):
            if r.operands and r.mnemonic not in {"cmp", "test", "push", "pop", "call", "lea"}:
                op = r.operands[0]
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RSP \
                        and op.mem.index == 0 and op.mem.disp < hi and op.mem.disp + op.size > lo:
                    got[r.address] = [op.mem.disp, op.size]
        require(got == expected, f"store census {name} {start:#x} {lo:#x}: {got}")
    for entry in STORES:
        run("stores", stores, *entry)

    def closed(name, start, end):
        inside = [r.address for r in rows_by[name].values()
                  if r.mnemonic in BRANCH and direct_target(r) is not None and start < direct_target(r) < end
                  and not start <= r.address < end]
        require(not inside, f"branch into {name} {start:#x}..{end:#x} from {[hex(a) for a in inside]}")
    for entry in CLOSED:
        run("closed", closed, *entry)

    def registers(name, start, end, reg):
        for r in in_range(rows_by[name], start, end):
            hit = {r.reg_name(x) for x in r.regs_access()[1]} & REG_NAMES[reg]
            require(not hit, f"{name}: {r.address:#x} writes {reg}")
    for entry in REGISTERS:
        run("registers", registers, *entry)

    # Derived listener map (from the pinned facts above; valid only when they pass).
    listeners = []
    for ctor, addresses in INDEX_FACTS.items():
        for (offset, store, label_lea), address in zip(SLOTS, addresses):
            index = all_rows[address].operands[1].imm
            target = rip_target(all_rows[label_lea])
            label = image.get(target, 32).split(b"\0")[0]
            listeners.append({"constructor": ctor, "future_offset": hex(offset), "index": index,
                              "port": PORT_TABLES[0x607018][index] if index < 7 else None,
                              "label_address": hex(target)})
    out["listeners"] = listeners
    return out


def rel32(address, size, target):
    return {address + size - 4 + i: b for i, b in enumerate(struct.pack("<i", target - address - size))}


def reloc(image, slot, info=None, addend=None):
    relocations = dict(image.relocations)
    old = relocations.get(slot, (None, None))
    relocations[slot] = (old[0] if info is None else info, old[1] if addend is None else addend)
    return relocations


def nothing(patches):
    return lambda image: (patches, None, None)


CONTROLS = [
    ("port table A entry 2: 4003 -> 4013", nothing({0x607018 + 4: 0xAD})),
    ("port table B entry 2: 4003 -> 4013", nothing({0x60F8F2 + 4: 0xAD})),
    ("constructor A network index 2 -> 4", nothing({0x2AF2363 + 7: 0x04})),
    ("bind A retains the port from +0xf8", nothing({0x2A649F1 + 3: 0xF8})),
    ("bind A result port at +0x28", nothing({0x2A64AA8 + 3: 0x28})),
    ("server future size 0x9a8", nothing({0x6447218: 0xA8})),
    ("server poll vtable slot retargeted", lambda image: ({}, reloc(image, 0x6447228, addend=0x2AFA150), None)),
    ("extra RELATIVE pointer to the server poll",
     lambda image: ({}, reloc(image, 0x7FFFFFF0, info=RELATIVE, addend=0x2AFA140), None)),
    ("state table A entry 0 -> 0x2a6416f", nothing({0x603058: 0x17})),
    ("extra store over listener 2 in constructor A (0x2af2234)", nothing({0x2AF2234 + 3: 0xB0, 0x2AF2234 + 4: 0x10})),
    ("extra stack store over future+0x28 (0x2af2579)", nothing({0x2AF2579 + 4: 0x18, 0x2AF2579 + 5: 0x06})),
    ("outside jump 0x2af3730 lands inside the future assembly", nothing(rel32(0x2AF3730, 5, 0x2AF2541))),
    ("extra caller of spawn_box (0x2af07a5)", nothing(rel32(0x2AF07A5, 5, 0x2A90FE0))),
    ("RIP reference to the server future vtable (0x2af2273)", nothing(rel32(0x2AF2273, 7, 0x6447210))),
    ("bind import slot renamed", lambda image: ({}, reloc(image, 0x64E8A20, info=(1 << 32) | GLOB_DAT), None)),
    ("bind helper slot retargeted", lambda image: ({}, reloc(image, 0x64E70A8, addend=0x475B400), None)),
    ("network label first byte 'C'", nothing({0x606201: ord("C")})),
    ("r13 overwritten on the once-init detour (0x2af376e)", nothing({0x2AF376E: 0x41, 0x2AF376F: 0xB5, 0x2AF3770: 0x01, 0x2AF3771: 0x90, 0x2AF3772: 0x90})),
    ("store to server+0x48 in the server poll (0x2afab5e)", nothing({0x2AFAB5E + 3: 0x48, 0x2AFAB5E + 4: 0x00})),
    ("constructor A FDE end shortened",
     lambda image: ({}, None, [dict(f, end=0x2AF4500) if f["start"] == 0x2AF0660 else f for f in image.fdes])),
]


def run_controls(data, image):
    results = []
    for label, make in CONTROLS:
        patches, relocations, fdes = make(image)
        failures = []
        try:
            check(Image(data, patches, relocations, fdes, base=image), failures)
        except ValueError as error:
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
    summary = {"task": "RE-012", "issue": 3911, "target_sha256": PIN,
               "capstone": capstone.__version__, "numpy": np.__version__, **check(image)}
    if args.controls:
        summary["controls"] = run_controls(data, image)
        bad = [c for c in summary["controls"] if c[1] != "rejected"]
        require(not bad, f"controls misclassified: {bad}")
        sole = {family: [c[0] for c in summary["controls"] if c[3] == [family]] for family in FAMILIES}
        require(all(sole.values()), f"families without a sole control: {[f for f, v in sole.items() if not v]}")
        summary["sole_controls"] = sole
    rendered = json.dumps(summary, indent=1) + "\n"
    if args.write:
        (HERE / "records.json").write_text(rendered)
    else:
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
        for key in [k for k in summary if k not in ("controls", "sole_controls") or "controls" in retained]:
            require(retained.get(key) == summary[key], f"records.json differs at {key}")
    print(json.dumps({k: summary[k] for k in ("facts", "listeners")}, indent=1))
    if args.controls:
        print(f"controls rejected: {sum(c[1] == 'rejected' for c in summary['controls'])}/{len(CONTROLS)}")
        for c in summary["controls"]:
            print("  ", c[0], "->", c[1], c[3], c[2])
        print("families with a sole control:", len(summary["sole_controls"]), "/", len(FAMILIES))
    print("OK")


if __name__ == "__main__":
    main()
