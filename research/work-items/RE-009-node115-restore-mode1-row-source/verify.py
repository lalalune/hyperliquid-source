"""RE-009: where the #115 mode-one restore row comes from, and which scan admits it.

Static only: checks the SHA-256, reads the ELF and never runs it. Reuses the ELF
reader and fact checker of RE-009-node115-restore-publication-staging, as the
mode-one admission packet does. A plain run must reproduce records.json byte for
byte; --write regenerates it.
"""
import argparse
import json
import struct
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-restore-publication-staging"))
import verify as base  # noqa: E402

require, TEXT, X86 = base.require, base.TEXT, base.X86

# Exact FDE extents.
FUNCTIONS = {
    "composer": (0x434B9F0, 0x434BD95),
    "materializer": (0x3C2E860, 0x3C2F45B),
    "builder": (0x3C13610, 0x3C136ED),
    "boundary": (0x3C13520, 0x3C13609),
    "loader": (0x3C12800, 0x3C12AF5),
    "loader_caller": (0x2B41B70, 0x2B43283),
    "route_b": (0x2ADCE40, 0x2AE00F8),
    "route_c": (0x2CC1120, 0x2CC971B),
    "route_d": (0x56467D0, 0x56471A8),
    "join_poll": (0x2AD7140, 0x2ADCE3A),
    "select_exact": (0x4468C20, 0x4468E26),
    "scan": (0x4468E30, 0x44699C0),
    "scan_select_b": (0x25D3F20, 0x25D4CAB),
    "scan_select_d": (0x59FFA30, 0x5A007BB),
    "mode_zero": (0x3915D30, 0x391601F),
    "typed_marker": (0x1696B90, 0x1696D23),
    "evm_hub_home": (0x16929B0, 0x1692AAE),
    "abci_state_path": (0x38DBD80, 0x38DBEE1),
    "hub_descriptor": (0x2BACAD0, 0x2BACC12),
    "home_display": (0x1692890, 0x16928A4),
    "path_display": (0x1696D50, 0x1696D67),
    "display_scan": (0x44DBED0, 0x44DBF0D),
    "display_b": (0x25EB3B0, 0x25EB3ED),
    "display_d": (0x5A2EDC0, 0x5A2EDFD),
    "static_config_new": (0x17785F0, 0x177876F),
    "resolve_cham_dir": (0x17780C0, 0x1778265),
}

COMPOSER, BUILDER, MATERIALIZER = 0x434B9F0, 0x3C13610, 0x3C2E860
SLOT_BUILDER, SLOT_MATERIALIZER = 0x64E73A0, 0x64E9630
IS_FILE = ("slot", 0x64E0950, 0x1500D20)
FORMAT = ("slot", 0x64DF6E8, 0x141E3A0)
GLOBAL_MARKER, TYPED_MARKER, CHECKPOINT = 0x44BB44, 0x442EAC, 0x434739
EVM_HOME_TEMPLATES = {0x44D722: b"\xc0\x11/hyperliquid_data\x00", 0x43DDE9: b"\xc0\x10/evm_db_hub_slow\x00"}
CHAM_TEMPLATES = {0x44AB69: b"\xc0\x05/cham\x00", 0x43DE29: b"\xc0\x03/hl\x00"}
STATIC_CONFIG = 0x64F06C0
MEMCPY_SLOT = 0x64DF508

FACTS = {
    # Composer: its rdx is the row handed to the mode-one restore.
    0x434BA40: (TEXT, "mov r13, rdx"),
    0x434BB47: (TEXT, "mov rsi, r13"),
    0x434BB4A: (TEXT, "mov ecx, 1"),
    0x434BB4F: ("call", 0x44681E0),
    0x434BCEC: (TEXT, "pop r13"),
    # Materializer: the caller's rdx is parked at [rsp] and is the composer's rdx.
    0x3C2E8A3: (TEXT, "mov qword ptr [rsp], rdx"),
    0x3C2E91D: ("memcpy", "r15", MEMCPY_SLOT),
    0x3C2EC0D: (TEXT, "mov rdx, qword ptr [rsp]"),
    0x3C2EC16: ("call", COMPOSER),
    # Builder: its rsi becomes the materializer's rdx.
    0x3C13656: (TEXT, "mov rcx, rdx"),
    0x3C13659: (TEXT, "mov rdx, rsi"),
    0x3C1365C: (TEXT, "mov rbx, rdi"),
    0x3C1365F: (TEXT, "mov rdi, rsp"),
    0x3C13662: (TEXT, "mov rsi, rbx"),
    0x3C13665: ("slot", SLOT_MATERIALIZER, MATERIALIZER),
    # Route a, boundary: the 32-byte row at rdx is copied to [rsp] and passed as rsi.
    0x3C1352C: (TEXT, "mov rbx, rdx"),
    0x3C13536: ("call", 0x422E410),
    0x3C1353B: (TEXT, "cmp rax, 1"),
    0x3C1353F: (TEXT, "jne 0x3c13587"),
    0x3C13587: (TEXT, "movups xmm0, xmmword ptr [rbx]"),
    0x3C1358A: (TEXT, "movups xmm1, xmmword ptr [rbx + 0x10]"),
    0x3C1358E: (TEXT, "movaps xmmword ptr [rsp + 0x10], xmm1"),
    0x3C13593: (TEXT, "movaps xmmword ptr [rsp], xmm0"),
    0x3C135B4: (TEXT, "mov rsi, rsp"),
    0x3C135C2: ("slot", SLOT_BUILDER, BUILDER),
    # Route a, loader: home and height from its argument, exact selection, unwrap.
    0x3C12811: (TEXT, "mov rbx, rdi"),
    0x3C12822: (TEXT, "mov r15, qword ptr [rbx + 0x18]"),
    0x3C1282B: (TEXT, "mov rax, qword ptr [rbx + 0x10]"),
    0x3C1282F: (TEXT, "mov qword ptr [rsp + 0x30], rax"),
    0x3C12834: (TEXT, "movups xmm0, xmmword ptr [rbx]"),
    0x3C12837: (TEXT, "movaps xmmword ptr [rsp + 0x20], xmm0"),
    0x3C1283C: (TEXT, "mov rdi, rsp"),
    0x3C1283F: (TEXT, "lea rsi, [rsp + 0x20]"),
    0x3C12844: (TEXT, "mov rdx, r15"),
    0x3C12847: ("call", 0x4468C20),
    0x3C1284C: (TEXT, "mov r12, qword ptr [rsp]"),
    0x3C12853: (TEXT, "neg rax"),
    0x3C12856: (TEXT, "jo 0x3c129de"),
    0x3C1285C: (TEXT, "mov rbp, qword ptr [rsp + 8]"),
    0x3C12861: (TEXT, "movups xmm0, xmmword ptr [rsp + 0x10]"),
    0x3C12866: (TEXT, "movaps xmmword ptr [rsp + 0x60], xmm0"),
    0x3C12877: ("call", 0x38DBD80),
    0x3C12886: (TEXT, "mov qword ptr [rsp], r12"),
    0x3C1288A: (TEXT, "mov qword ptr [rsp + 8], rbp"),
    0x3C1288F: (TEXT, "movaps xmm0, xmmword ptr [rsp + 0x60]"),
    0x3C12894: (TEXT, "movups xmmword ptr [rsp + 0x10], xmm0"),
    0x3C12899: (TEXT, "mov rdx, rsp"),
    0x3C128A2: ("slot", 0x64E9628, 0x3C13520),
    0x3C129D9: (TEXT, "jmp 0x3c12822"),
    0x3C129E5: ("slot", 0x64DF830, 0x1680C10),
    # Route a, loader caller: home = 0x16929b0(), height = [r15].
    0x2B41ECF: (TEXT, "mov r13, qword ptr [r15]"),
    0x2B41ED2: (TEXT, "lea rdi, [rsp + 0x70]"),
    0x2B41ED7: ("call", 0x16929B0),
    0x2B41EDC: (TEXT, "mov qword ptr [rsp + 0x448], r13"),
    0x2B41EE4: (TEXT, "movups xmm0, xmmword ptr [rsp + 0x70]"),
    0x2B41EE9: (TEXT, "movaps xmmword ptr [rsp + 0x430], xmm0"),
    0x2B41EF1: (TEXT, "mov rax, qword ptr [rsp + 0x80]"),
    0x2B41EF9: (TEXT, "mov qword ptr [rsp + 0x440], rax"),
    0x2B41F20: (TEXT, "lea rdi, [rsp + 0x430]"),
    0x2B41F2D: ("slot", 0x64E7728, 0x3C12800),
    # Route b: state read, height = state+0x28, scan-and-select copy, row restored.
    0x2ADCEB9: ("call", 0x2C7D5F0),
    0x2ADCED4: IS_FILE,
    0x2ADCEEF: ("call", 0x26A3610),
    0x2ADCEF4: (TEXT, "mov r14, rdx"),
    0x2ADCEF7: (TEXT, "test al, 1"),
    0x2ADCEF9: (TEXT, "je 0x2add0e5"),
    0x2ADD0E5: (TEXT, "mov r15, qword ptr [r14 + 0x28]"),
    0x2ADD0E9: (TEXT, "lea rdi, [rsp + 0x80]"),
    0x2ADD0F1: ("call", 0x16929B0),
    0x2ADD0F6: (TEXT, "lea rdi, [rsp + 0x20]"),
    0x2ADD0FB: (TEXT, "lea rsi, [rsp + 0x80]"),
    0x2ADD103: (TEXT, "mov rdx, r15"),
    0x2ADD106: ("call", 0x25D3F20),
    0x2ADD10B: (TEXT, "mov r15, qword ptr [rsp + 0x20]"),
    0x2ADD110: (TEXT, "movabs rax, 0x8000000000000000"),
    0x2ADD11A: (TEXT, "cmp r15, rax"),
    0x2ADD11D: (TEXT, "jne 0x2add8e6"),
    0x2ADD8E6: (TEXT, "mov r12, qword ptr [rsp + 0x28]"),
    0x2ADD8EB: (TEXT, "movups xmm0, xmmword ptr [rsp + 0x30]"),
    0x2ADD8F0: (TEXT, "movaps xmmword ptr [rsp + 0x170], xmm0"),
    0x2ADD91A: ("call", 0x16929B0),
    0x2ADD92C: ("call", 0x2BACAD0),
    0x2ADD931: (TEXT, "mov qword ptr [rsp + 0x20], r15"),
    0x2ADD936: (TEXT, "mov qword ptr [rsp + 0x28], r12"),
    0x2ADD93B: (TEXT, "movaps xmm0, xmmword ptr [rsp + 0x170]"),
    0x2ADD943: (TEXT, "movups xmmword ptr [rsp + 0x30], xmm0"),
    0x2ADD948: (TEXT, "lea r12, [rsp + 0x20]"),
    0x2ADD955: (TEXT, "mov rdi, r14"),
    0x2ADD958: (TEXT, "mov rsi, r12"),
    0x2ADD95B: ("slot", SLOT_BUILDER, BUILDER),
    # Route c: the same selection on state+0x28 in the second caller.
    0x2CC15BA: (TEXT, "mov r14, qword ptr [r15 + 0x28]"),
    0x2CC15BE: (TEXT, "lea rdi, [rsp + 0x7d0]"),
    0x2CC15C6: ("call", 0x16929B0),
    0x2CC15CB: (TEXT, "lea rdi, [rsp + 0x140]"),
    0x2CC15D3: (TEXT, "lea rsi, [rsp + 0x7d0]"),
    0x2CC15DB: (TEXT, "mov rdx, r14"),
    0x2CC15DE: ("call", 0x25D3F20),
    0x2CC15E3: (TEXT, "mov rbp, qword ptr [rsp + 0x140]"),
    0x2CC15EB: (TEXT, "movabs rax, 0x8000000000000000"),
    0x2CC15F5: (TEXT, "cmp rbp, rax"),
    0x2CC15F8: (TEXT, "jne 0x2cc195d"),
    0x2CC195D: (TEXT, "mov r14, qword ptr [rsp + 0x148]"),
    0x2CC1965: (TEXT, "movups xmm0, xmmword ptr [rsp + 0x150]"),
    0x2CC196D: (TEXT, "movaps xmmword ptr [rsp + 0x16b0], xmm0"),
    0x2CC199A: ("call", 0x16929B0),
    0x2CC19AF: ("call", 0x2BACAD0),
    0x2CC19B4: (TEXT, "mov qword ptr [rsp + 0x140], rbp"),
    0x2CC19BC: (TEXT, "mov qword ptr [rsp + 0x148], r14"),
    0x2CC19C4: (TEXT, "movaps xmm0, xmmword ptr [rsp + 0x16b0]"),
    0x2CC19CC: (TEXT, "movups xmmword ptr [rsp + 0x150], xmm0"),
    0x2CC19D4: (TEXT, "lea rbp, [rsp + 0x140]"),
    0x2CC19E4: (TEXT, "mov rdi, r15"),
    0x2CC19E7: (TEXT, "mov rsi, rbp"),
    0x2CC19EA: ("slot", SLOT_BUILDER, BUILDER),
    # Route d: the poll builds its hub descriptor from 0x16929b0() at future+0x548.
    0x2AD8EA8: (TEXT, "lea rdi, [rsp + 0x350]"),
    0x2AD8EB0: ("call", 0x16929B0),
    0x2AD8EB5: (TEXT, "lea r14, [rbx + 0x548]"),
    0x2AD8EBC: (TEXT, "lea rsi, [rsp + 0x350]"),
    0x2AD8EC4: (TEXT, "mov rdi, r14"),
    0x2AD8EC7: ("call", 0x2BACAD0),
    0x2AD9FCC: ("slot", 0x64E7388, 0x56467D0),
    # Route d: requested height checked against the state, selection, path clone.
    0x56467EC: (TEXT, "mov r12, rdx"),
    0x564687A: (TEXT, "mov r14, r12"),
    0x56469FE: (TEXT, "mov rbx, qword ptr [r12 + 0x28]"),
    0x5646A03: (TEXT, "mov rbp, r14"),
    0x5646A06: (TEXT, "cmp rbx, r14"),
    0x5646A09: (TEXT, "jne 0x5646b07"),
    0x5646A14: (TEXT, "lea rdi, [rsp + 0x80]"),
    0x5646A1C: (TEXT, "mov rsi, qword ptr [rsp + 0x250]"),
    0x5646A24: (TEXT, "mov rdx, rbp"),
    0x5646A27: ("call", 0x59FFA30),
    0x5646A2C: (TEXT, "mov rax, qword ptr [rsp + 0x80]"),
    0x5646A34: (TEXT, "movabs rcx, 0x8000000000000000"),
    0x5646A3E: (TEXT, "cmp rax, rcx"),
    0x5646A41: (TEXT, "je 0x5646f73"),
    0x5646A59: (TEXT, "mov rbx, qword ptr [rsp + 0x90]"),
    0x5646A61: (TEXT, "mov rax, qword ptr [rsp + 0x98]"),
    0x5646A69: (TEXT, "mov qword ptr [rsp + 0x50], rax"),
    0x5646A71: (TEXT, "je 0x5646b33"),
    0x5646A7A: ("slot", 0x64DF480, 0x6355830),
    0x5646A89: (TEXT, "mov rbp, rax"),
    0x5646A8F: (TEXT, "mov rsi, qword ptr [rsp + 0x28]"),
    0x5646A94: (TEXT, "mov rdx, rbx"),
    0x5646A97: ("memcpy", None, MEMCPY_SLOT),
    0x5646A9D: (TEXT, "jmp 0x5646b38"),
    0x5646B33: (TEXT, "mov ebp, 1"),
    0x5646B38: (TEXT, "mov qword ptr [rsp + 0x140], rbx"),
    0x5646B40: (TEXT, "mov qword ptr [rsp + 0x148], rbp"),
    0x5646B4D: (TEXT, "mov qword ptr [rsp + 0x150], rbx"),
    0x5646B55: (TEXT, "mov rax, qword ptr [rsp + 0x50]"),
    0x5646B5A: (TEXT, "mov qword ptr [rsp + 0x158], rax"),
    0x5646B62: (TEXT, "mov rax, qword ptr [rsp + 0x250]"),
    0x5646B8F: (TEXT, "lea rsi, [rsp + 0x140]"),
    0x5646B9F: (TEXT, "mov rdi, r12"),
    0x5646BA2: ("slot", SLOT_BUILDER, BUILDER),
    # Exact selector over the out-of-line scan: first row with row+0x18 == height.
    0x4468C2E: (TEXT, "mov r12, rdx"),
    0x4468C31: (TEXT, "mov r14, rdi"),
    0x4468C42: (TEXT, "movabs rbx, 0x8000000000000000"),
    0x4468C4C: (TEXT, "lea rdi, [rsp + 0x18]"),
    0x4468C51: ("call", 0x4468E30),
    0x4468C63: (TEXT, "neg rax"),
    0x4468C66: (TEXT, "jno 0x4468c83"),
    0x4468C76: (TEXT, "mov qword ptr [r14], rbx"),
    0x4468C8B: (TEXT, "shl r13, 5"),
    0x4468CB0: (TEXT, "cmp rsi, rbx"),
    0x4468CB3: (TEXT, "jne 0x4468d05"),
    0x4468CC6: (TEXT, "mov rsi, qword ptr [rbp - 0x20]"),
    0x4468CCA: (TEXT, "cmp qword ptr [rbp - 8], r12"),
    0x4468CCE: (TEXT, "je 0x4468cb0"),
    0x4468CE0: (TEXT, "mov rsi, rbx"),
    0x4468CEB: (TEXT, "mov qword ptr [r14], rsi"),
    0x4468D05: (TEXT, "mov rax, qword ptr [rbp - 8]"),
    0x4468D0E: (TEXT, "mov qword ptr [r14 + 0x18], rax"),
    0x4468D12: (TEXT, "movups xmm0, xmmword ptr [rbp - 0x18]"),
    0x4468D16: (TEXT, "movups xmmword ptr [r14 + 8], xmm0"),
    0x4468D1B: (TEXT, "mov qword ptr [r14], rsi"),
    # Inlined scan-and-select copies: height saved, reloaded, compared with row+0x18.
    0x25D3F31: (TEXT, "mov qword ptr [rsp + 0xe8], rdx"),
    0x25D4962: (TEXT, "mov rbp, qword ptr [rsp + 0xe8]"),
    0x25D49CB: (TEXT, "mov rsi, qword ptr [rax - 0x20]"),
    0x25D49CF: (TEXT, "cmp qword ptr [rax - 8], rbp"),
    0x59FFA41: (TEXT, "mov qword ptr [rsp + 0xe8], rdx"),
    0x5A00472: (TEXT, "mov rbp, qword ptr [rsp + 0xe8]"),
    0x5A004DB: (TEXT, "mov rsi, qword ptr [rax - 0x20]"),
    0x5A004DF: (TEXT, "cmp qword ptr [rax - 8], rbp"),
    # Mode zero scans with the same out-of-line function.
    0x3915D6D: ("call", 0x4468E30),
    # Each scan displays its home argument through the same path display.
    0x4468E44: (TEXT, "mov qword ptr [rsp], rsi"),
    0x4468E50: ("lea", "rax", 0x44DBED0),
    0x4468E5C: ("lea", "rsi", CHECKPOINT),
    0x4468E73: FORMAT,
    0x25D3F4A: (TEXT, "mov qword ptr [rsp], rsi"),
    0x25D3F56: ("lea", "rax", 0x25EB3B0),
    0x25D3F62: ("lea", "rsi", CHECKPOINT),
    0x25D3F79: FORMAT,
    0x59FFA5A: (TEXT, "mov qword ptr [rsp], rsi"),
    0x59FFA66: ("lea", "rax", 0x5A2EDC0),
    0x59FFA72: ("lea", "rsi", CHECKPOINT),
    0x59FFA89: FORMAT,
    0x44DBED4: (TEXT, "mov rax, qword ptr [rdi]"),
    0x44DBEE3: ("lea", "rax", 0x1696D50),
    0x25EB3B4: (TEXT, "mov rax, qword ptr [rdi]"),
    0x25EB3C3: ("lea", "rax", 0x1696D50),
    0x5A2EDC4: (TEXT, "mov rax, qword ptr [rdi]"),
    0x5A2EDD3: ("lea", "rax", 0x1696D50),
    0x1696D53: (TEXT, "mov rcx, qword ptr [rdi]"),
    0x1696D56: (TEXT, "mov rsi, qword ptr [rcx + 8]"),
    0x1696D5A: (TEXT, "mov rdx, qword ptr [rcx + 0x10]"),
    # Hub descriptor: moves the home triple to +0 and adds the EvmState entry at +0x18.
    0x2BACAD7: (TEXT, "mov rbx, rsi"),
    0x2BACADA: (TEXT, "mov r14, rdi"),
    0x2BACB07: ("lea", "rax", 0x1696D50),
    0x2BACB53: (TEXT, "mov edx, 2"),
    0x2BACB58: ("call", 0x23B0180),
    0x2BACB5D: (TEXT, "mov rax, qword ptr [rbx + 0x10]"),
    0x2BACB61: (TEXT, "mov qword ptr [r14 + 0x10], rax"),
    0x2BACB65: (TEXT, "movups xmm0, xmmword ptr [rbx]"),
    0x2BACB68: (TEXT, "movups xmmword ptr [r14], xmm0"),
    0x2BACB71: (TEXT, "mov qword ptr [r14 + 0x28], rax"),
    0x2BACB7A: (TEXT, "movups xmmword ptr [r14 + 0x18], xmm0"),
    # Output writes of the two path builders called inside the segments.
    0x16929BB: (TEXT, "mov rbx, rdi"),
    0x1692A3E: (TEXT, "mov qword ptr [rbx + 0x10], rax"),
    0x1692A47: (TEXT, "movups xmmword ptr [rbx], xmm0"),
    0x38DBD8B: (TEXT, "mov rbx, rdi"),
    0x38DBE56: ("load", "r12", 0x64DF6E8, 0x141E3A0),
    0x38DBE93: (TEXT, "mov rdi, rbx"),
    0x38DBE96: (TEXT, "call r12"),
    # Typed marker join: "{dir}/CHECKPOINT_COMPLETE_{KIND}", kind from tables.
    0x1696BE7: ("lea", "rcx", 0x6408C50),
    0x1696BF2: ("lea", "rcx", 0x47B450),
    0x1696C34: ("slot", 0x64DF678, 0x141D8F0),
    0x1696C61: ("lea", "rsi", TYPED_MARKER),
    0x1696C70: FORMAT,
    # EVM hub home: STATIC_CONFIG.cham_dir + /hyperliquid_data + /evm_db_hub_slow.
    0x16929BE: ("load", "r14", 0x64E0918, STATIC_CONFIG),
    0x16929C5: (TEXT, "mov eax, dword ptr [r14 + 0x50]"),
    0x16929D1: (TEXT, "add r14, 0x18"),
    0x16929DA: ("lea", "r15", 0x1692890),
    0x16929E6: ("lea", "rsi", 0x44D722),
    0x1692A0E: ("lea", "rsi", 0x43DDE9),
    0x1692893: (TEXT, "mov rsi, qword ptr [rdi + 8]"),
    0x1692897: (TEXT, "mov rdx, qword ptr [rdi + 0x10]"),
    # STATIC_CONFIG::new stores resolve_cham_dir(home_dir) at +0x18.
    0x1778600: (TEXT, "mov r14, rdi"),
    0x1778608: ("slot", 0x64E23E8, 0x17782E0),
    0x1778618: (TEXT, "mov r15, rsp"),
    0x1778621: ("slot", 0x64E23F0, 0x17780C0),
    0x17786B0: (TEXT, "movups xmm0, xmmword ptr [rsp]"),
    0x17786B4: (TEXT, "movups xmmword ptr [r14 + 0x18], xmm0"),
    0x17786BE: (TEXT, "mov qword ptr [r14 + 0x28], rcx"),
    0x17780F3: ("lea", "rsi", 0x44AB69),
    0x1778164: ("lea", "rsi", 0x43DE29),
    0x17781C5: (TEXT, "mov dword ptr [rsp + 0x28], 0x1ff"),
    0x17781CD: (TEXT, "mov byte ptr [rsp + 0x2c], 1"),
    0x17781DD: ("slot", 0x64E0940, 0x5C8F4C0),
}

# Marker admission in each scan: global marker, else typed EvmState marker (kind 2).
SCANS = {
    "scan": dict(lea=0x4469284, global_test=0x44692A6, global_skip=0x44692AE, kind=0x44692F1,
                 join=0x44692F6, typed_test=0x4469308, flag=0x4469326, reject=0x4469329,
                 accept=0x446932B, rejected=0x4469394),
    "scan_select_b": dict(lea=0x25D43A4, global_test=0x25D43C6, global_skip=0x25D43CE, kind=0x25D4411,
                          join=0x25D4416, typed_test=0x25D4428, flag=0x25D4446, reject=0x25D4453,
                          accept=0x25D4455, rejected=0x25D44BE),
    "scan_select_d": dict(lea=0x59FFEB4, global_test=0x59FFED6, global_skip=0x59FFEDE, kind=0x59FFF21,
                          join=0x59FFF26, typed_test=0x59FFF38, flag=0x59FFF56, reject=0x59FFF63,
                          accept=0x59FFF65, rejected=0x59FFFCE),
}
for _scan in SCANS.values():
    FACTS[_scan["lea"]] = ("lea", "rsi", GLOBAL_MARKER)
    FACTS[_scan["global_test"]] = IS_FILE
    FACTS[_scan["global_test"] + 6] = (TEXT, "test al, al")
    FACTS[_scan["global_skip"]] = (TEXT, f"je {_scan['kind'] - 0x2A:#x}")
    FACTS[_scan["kind"]] = (TEXT, "mov esi, 2")
    FACTS[_scan["join"]] = ("call", 0x1696B90)
    FACTS[_scan["typed_test"]] = IS_FILE
    FACTS[_scan["typed_test"] + 6] = (TEXT, "mov r12d, eax")
    FACTS[_scan["flag"]] = (TEXT, "test r12b, r12b")
    FACTS[_scan["reject"]] = (TEXT, f"je {_scan['rejected']:#x}")

# Bytes a callee writes through rdi when rdi points into the caller's frame;
# OUT_STORES checks the three path builders, "memcpy" takes its size from edx.
WRITERS = {0x16929B0: 0x18, 0x2BACAD0: 0x30, 0x38DBD80: 0x18, "memcpy": None}
# Every store through the register that holds rdi, over the whole FDE. 0x38dbd80
# hands that register to the String formatter (facts 0x38dbe93/0x38dbe96).
OUT_STORES = {0x16929B0: ("rbx", [0x1692A3E, 0x1692A47]),
              0x2BACAD0: ("r14", [0x2BACB61, 0x2BACB68, 0x2BACB71, 0x2BACB7A]),
              0x38DBD80: ("rbx", [])}

# Linear segments. "regs" and "stack" list every instruction in the segment that
# writes the register or the rsp-relative byte range; "entries" lists every
# direct branch of the function that lands inside the segment after its start;
# "preds" lists every direct branch to the start (None: not checked). A stack
# range is live after its first listed write, or throughout when listed in
# "protect". At each inner call, no argument register may point into a live
# range, a callee writing through rdi must stay out of them (callees not in
# WRITERS only write at or above rdi), and every register in "keep" (it carries
# a value across the calls) must be callee-saved.
SEGMENTS = [
    dict(name="composer_entry", keep=[], function="composer", start=0x434B9F0, end=0x434BA40, rsp=False,
         branches=[], regs={"rdx": [], "r13": [0x434BA40]}, stack={}, preds=[], entries={}),
    dict(name="materializer_entry", keep=[], function="materializer", start=0x3C2E860, end=0x3C2E8A3, rsp=False,
         branches=[], regs={"rdx": []}, stack={}, preds=[], entries={}),
    dict(name="materializer", keep=[], function="materializer", start=0x3C2E8A3, end=0x3C2EC16, rsp=True,
         branches=[], regs={}, stack={(0x0, 0x8): [0x3C2E8A3]}, preds=[], entries={}),
    dict(name="builder", keep=[], function="builder", start=0x3C13610, end=0x3C13665, rsp=False,
         branches=[], regs={"rsi": [0x3C13662], "rdx": [0x3C13659]}, stack={}, preds=[], entries={}),
    dict(name="boundary_entry", keep=["rbx"], function="boundary", start=0x3C13520, end=0x3C1353F, rsp=False,
         branches=[0x3C1353F], regs={"rdx": [0x3C1352F], "rbx": [0x3C1352C]}, stack={}, preds=[],
         entries={}),
    dict(name="boundary_ok", keep=[], function="boundary", start=0x3C13587, end=0x3C135C2, rsp=True,
         branches=[], regs={"rbx": [], "rsi": [0x3C135B4]},
         stack={(0x0, 0x20): [0x3C1358E, 0x3C13593]}, preds=[0x3C1353F], entries={}),
    dict(name="loader_select", keep=[], function="loader", start=0x3C12800, end=0x3C12847, rsp=False,
         branches=[0x3C1281C], regs={"rbx": [0x3C12811], "r15": [0x3C12822]}, stack={}, preds=[],
         entries={0x3C12822: [0x3C129D9]}),
    dict(name="loader_gate", keep=["rbx"], function="loader", start=0x3C129A1, end=0x3C129D9, rsp=True,
         branches=[0x3C129D9], regs={"rbx": []}, stack={}, preds=[0x3C1281C], entries={}),
    dict(name="loader_after_select", keep=["r12", "rbp"], function="loader", start=0x3C1284C, end=0x3C128A2, rsp=True,
         branches=[0x3C12856], regs={"r12": [0x3C1284C], "rbp": [0x3C1285C]},
         stack={(0x0, 0x20): [0x3C12886, 0x3C1288A, 0x3C12894], (0x60, 0x70): [0x3C12866]},
         preds=[], entries={}),
    dict(name="loader_caller", keep=["r13"], function="loader_caller", start=0x2B41ECF, end=0x2B41F2D, rsp=True,
         branches=[], regs={"r13": [0x2B41ECF]},
         stack={(0x430, 0x450): [0x2B41EDC, 0x2B41EE9, 0x2B41EF9]},
         preds=None, entries={}),
    dict(name="route_b_select", keep=["r14", "r15"], function="route_b", start=0x2ADD0E5, end=0x2ADD11D, rsp=True,
         branches=[0x2ADD11D], regs={"r14": [], "r15": [0x2ADD0E5, 0x2ADD10B]}, stack={},
         preds=[0x2ADCEF9], entries={}),
    dict(name="route_b_restore", keep=["r15", "r12", "r14"], function="route_b", start=0x2ADD8E6, end=0x2ADD95B, rsp=True,
         branches=[0x2ADD903], regs={"r15": [], "r12": [0x2ADD8E6, 0x2ADD948], "r14": []},
         stack={(0x20, 0x40): [0x2ADD931, 0x2ADD936, 0x2ADD943], (0x170, 0x180): [0x2ADD8F0]},
         preds=[0x2ADD11D], entries={0x2ADD915: [0x2ADD903]}),
    dict(name="route_c_select", keep=["r15", "r14"], function="route_c", start=0x2CC15BA, end=0x2CC15F8, rsp=True,
         branches=[0x2CC15F8], regs={"r15": [], "r14": [0x2CC15BA], "rbp": [0x2CC15E3]}, stack={},
         preds=[0x2CC1253], entries={}),
    dict(name="route_c_restore", keep=["rbp", "r14", "r15"], function="route_c", start=0x2CC195D, end=0x2CC19EA, rsp=True,
         branches=[0x2CC1980], regs={"rbp": [0x2CC19D4], "r14": [0x2CC195D], "r15": []},
         stack={(0x140, 0x160): [0x2CC19B4, 0x2CC19BC, 0x2CC19CC], (0x16B0, 0x16C0): [0x2CC196D]},
         preds=[0x2CC15F8], entries={0x2CC1992: [0x2CC1980]}),
    dict(name="route_d_select", keep=["r12", "rbx", "rbp"], function="route_d", start=0x5646A2C, end=0x5646A9D, rsp=True,
         branches=[0x5646A41, 0x5646A71, 0x5646A83, 0x5646A9D],
         regs={"r12": [], "rbx": [0x5646A59], "rbp": [0x5646A89]}, stack={(0x50, 0x58): [0x5646A69]},
         preds=[], entries={}),
    dict(name="route_d_row", keep=[], function="route_d", start=0x5646B33, end=0x5646BA2, rsp=True,
         branches=[], regs={"r12": [], "rbx": [], "rbp": [0x5646B33]},
         stack={(0x140, 0x160): [0x5646B38, 0x5646B40, 0x5646B4D, 0x5646B5A], (0x50, 0x58): []},
         preds=[0x5646A71], entries={0x5646B38: [0x5646A9D]}),
    # resolve_cham_dir leaves its PathBuf at rsp..rsp+0x18 (rdi = r15 = rsp, 0x1778618);
    # it is stored at output+0x18 after the code_dir and static_config steps.
    dict(name="static_config", keep=["r14"], function="static_config_new", start=0x1778627,
         end=0x17786BE, rsp=True, branches=[0x1778641, 0x1778655], regs={"r14": []},
         stack={(0x0, 0x18): []}, protect=[(0x0, 0x18)], preds=[], entries={}),
]
# Every instruction of the function that writes the register: the composer
# keeps its rdx in r13 from entry to the epilogue.
REG_CENSUS = {("composer", "r13"): [0x434BA40, 0x434BCEC]}
# Every operand [rbx + 0x548] of the poll (rbx is the future, RE-012 selection exits):
# the descriptor construction, the checkpoint-path formatter 0x25d3e50, a load and cleanup.
FIELD_CENSUS = {("join_poll", "rbx", 0x548): [0x2AD8EB5, 0x2AD9E7A, 0x2ADA162, 0x2ADCCD2]}
CALLER_SITES = {0x3C135C2: "boundary", 0x2ADD95B: "route_b", 0x2CC19EA: "route_c", 0x5646BA2: "route_d"}
SELECTORS = (0x4468E30, 0x4468C20, 0x25D3F20, 0x59FFA30)
ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
CALLEE_SAVED = {"rbx", "rbp", "r12", "r13", "r14", "r15"}
READ_ONLY = {"cmp", "test", "push", "call", "jmp", "ucomiss", "ucomisd", "comiss", "comisd", "bt"}
FULL = {}
for _r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
    FULL.update({f"r{_r}": f"r{_r}", f"e{_r}": f"r{_r}", _r: f"r{_r}"})
FULL.update({"al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx", "sil": "rsi", "dil": "rdi",
             "bpl": "rbp", "spl": "rsp", "ah": "rax", "bh": "rbx", "ch": "rcx", "dh": "rdx"})
for _n in range(8, 16):
    FULL.update({f"r{_n}{s}": f"r{_n}" for s in ("", "d", "w", "b")})


def owner(pc):
    names = [n for n, (s, e) in FUNCTIONS.items() if s <= pc < e]
    require(len(names) == 1, f"owner of {pc:#x}")
    return names[0]


def valid(img, pc, raw, fact):
    """A memcpy fact is a load (into a register) or a call through the memcpy GOT slot."""
    if fact[0] != "memcpy":
        return img.valid(pc, raw, fact)
    i = img.decode(pc, raw)
    if i is None or i.size != len(raw) or i.id == 0 or base.rip(i) != fact[2]:
        return False
    if img.imports.get(fact[2]) != "memcpy" or fact[2] in img.relative:
        return False
    if fact[1] is None:
        return i.mnemonic == "call" and len(i.operands) == 1
    return (i.mnemonic == "mov" and i.operands[0].type == X86.X86_OP_REG
            and i.reg_name(i.operands[0].reg) == fact[1] and i.operands[1].size == 8)


def check_facts(img):
    controls, equivalent, observed = 0, 0, {}
    for pc, fact in sorted(FACTS.items()):
        name = owner(pc)
        ins = {i.address: i for i in img.sweep(FUNCTIONS[name][0])}
        require(pc in ins, f"instruction boundary {pc:#x}")
        raw = bytes(ins[pc].bytes)
        require(valid(img, pc, raw, fact), f"fact {pc:#x} {fact}")
        for offset in range(len(raw)):
            mutant = bytearray(raw)
            mutant[offset] ^= 1
            if valid(img, pc, bytes(mutant), fact):
                require(offset == 0 and raw[0] & 0xF0 == 0x40 and base.rip(ins[pc]) is not None,
                        f"accepted mutation {pc:#x}+{offset}")
                equivalent += 1
            else:
                controls += 1
        observed[hex(pc)] = [name, raw.hex(), f"{ins[pc].mnemonic} {ins[pc].op_str}"]
    return controls, equivalent, observed


def text_hits(img, target, trailing=(0, 1, 2, 4)):
    """Every .text position whose 32-bit field addresses target RIP-relatively,
    allowing a trailing immediate of 0, 1, 2 or 4 bytes after the field."""
    sec = img.sec[".text"]
    raw = np.frombuffer(img.data, np.uint8, sec["size"], sec["offset"])
    n = len(raw) - 3
    disp = (raw[:n].astype(np.int64) | raw[1:n + 1].astype(np.int64) << 8 |
            raw[2:n + 2].astype(np.int64) << 16 | raw[3:n + 3].astype(np.int64) << 24)
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    va = sec["address"] + np.arange(n)
    hits = set()
    for extra in trailing:
        hits |= {int(sec["address"] + p) for p in np.nonzero(va + 4 + extra + disp == target)[0]}
    return sorted(hits)


def direct(img, target):
    return [f - 1 for f in text_hits(img, target, (0,)) if img.read(f - 1, 1) in (b"\xe8", b"\xe9")]


def references(img):
    """Who reaches the builder, the materializer and the composer."""
    out = {}
    for func, slot, sites in [(BUILDER, SLOT_BUILDER, sorted(CALLER_SITES)),
                              (MATERIALIZER, SLOT_MATERIALIZER, [0x3C13665])]:
        slots = sorted(a for a, v in img.relative.items() if v == func)
        require(slots == [slot], f"RELATIVE slots naming {func:#x}: {[hex(s) for s in slots]}")
        fields = text_hits(img, slot)
        require(fields == [s + 2 for s in sites], f"references to slot {slot:#x}: {[hex(f) for f in fields]}")
        require(not direct(img, func), f"direct transfers to {func:#x}")
        out[hex(func)] = dict(relative_slots=[hex(s) for s in slots], call_sites=[hex(s) for s in sites],
                              direct_transfers=[])
    require(direct(img, COMPOSER) == [0x3C2EC16], "composer callers")
    require(not [a for a, v in img.relative.items() if v == COMPOSER], "composer address taken")
    out[hex(COMPOSER)] = dict(relative_slots=[], call_sites=["0x3c2ec16"], direct_transfers=["0x3c2ec16"])
    selectors = {}
    for func in SELECTORS:
        slots = sorted(a for a, v in img.relative.items() if v == func)
        selectors[hex(func)] = dict(direct=[hex(d) for d in direct(img, func)],
                                    relative_slots=[hex(s) for s in slots])
    return out, selectors


def stores(i):
    """Memory ranges (base register, displacement, size) written by one
    instruction. Capstone 5.0.7 marks some SSE store destinations read-only, so
    memory operand 0 of any instruction outside READ_ONLY also counts (conservative)."""
    out = []
    for n, op in enumerate(i.operands):
        if op.type != X86.X86_OP_MEM or op.mem.index != 0:
            continue
        if op.access & 2 or (n == 0 and i.mnemonic not in READ_ONLY and not i.mnemonic.startswith("j")):
            out.append((i.reg_name(op.mem.base) if op.mem.base else None, op.mem.disp, op.size))
    return out


def written_regs(i):
    if i.mnemonic == "call":
        return set()
    _, wr = i.regs_access()
    return {FULL.get(i.reg_name(r), i.reg_name(r)) for r in wr}


def branch_map(img, function):
    """Direct jumps of a function: target -> sites."""
    body = img.sweep(FUNCTIONS[function][0])
    targets = {}
    for i in body:
        if i.mnemonic.startswith("j") and i.operands[0].type == X86.X86_OP_IMM:
            targets.setdefault(i.operands[0].imm, []).append(i.address)
    return body, targets


def callee_of(img, i, loads):
    op = i.operands[0]
    if op.type == X86.X86_OP_REG:
        slot = loads.get(FULL.get(i.reg_name(op.reg)))
        return "memcpy" if slot is not None and img.imports.get(slot) == "memcpy" else f"reg:{i.op_str}"
    name = img.describe(i)
    return "memcpy" if name == "import:memcpy" else name


def check_segments(img):
    out = []
    for seg in SEGMENTS:
        body, targets = branch_map(img, seg["function"])
        index = {i.address: n for n, i in enumerate(body)}
        require(seg["start"] in index and seg["end"] in index, f"segment bounds {seg['name']}")
        part = body[index[seg["start"]]:index[seg["end"]] + 1]
        # Control: listed branches only, listed entries only, listed predecessors.
        branches = [i.address for i in part if i.mnemonic.startswith("j") or i.mnemonic in ("ret", "ud2")]
        require(branches == seg["branches"], f"{seg['name']} branches {[hex(b) for b in branches]}")
        entries = {t: s for t, s in targets.items() if seg["start"] < t <= seg["end"]}
        require(entries == seg["entries"], f"{seg['name']} entries {entries}")
        preds = targets.get(seg["start"], [])
        if seg["preds"] is not None:
            require(preds == seg["preds"], f"{seg['name']} predecessors {[hex(p) for p in preds]}")
        prev = body[index[seg["start"]] - 1] if index[seg["start"]] else None
        falls = prev is not None and prev.mnemonic not in ("jmp", "ret", "ud2")
        require(not (seg["preds"] and falls), f"{seg['name']} fallthrough into a branch-only start")
        # Data: register and stack writes, liveness across inner calls.
        reg_writes = {r: [] for r in seg["regs"]}
        stack_writes = {rng: [] for rng in seg["stack"]}
        frame, consts, loads, calls = {}, {}, {}, []
        for i in part:
            regs = written_regs(i)
            if seg["rsp"]:
                require("rsp" not in regs, f"{seg['name']} moves rsp at {i.address:#x}")
            for r in seg["regs"]:
                if r in regs:
                    reg_writes[r].append(i.address)
            for b, disp, size in stores(i):
                if b == "rsp":
                    for rng in seg["stack"]:
                        if disp < rng[1] and rng[0] < disp + size:
                            stack_writes[rng].append(i.address)
            if i.mnemonic == "call" and i.address != seg["end"]:
                for r in seg["keep"]:
                    require(r in CALLEE_SAVED, f"{seg['name']}: {r} live across {i.address:#x}")
                live = [rng for rng, w in seg["stack"].items() if w and w[0] < i.address]
                live += seg.get("protect", [])
                callee = callee_of(img, i, loads)
                key = int(callee, 16) if callee.startswith("0x") else callee
                pointers = {r: frame[r] for r in ARGS if r in frame}
                for r, x in pointers.items():
                    for lo, hi in live:
                        require(not lo <= x < hi, f"{seg['name']}: {r} points into live {lo:#x} at {i.address:#x}")
                writes = None
                if "rdi" in pointers and key not in WRITERS:
                    # An output pointer is written at non-negative offsets only.
                    require(all(hi <= pointers["rdi"] for _, hi in live),
                            f"{seg['name']}: unknown writer {callee} below a live range at {i.address:#x}")
                if "rdi" in pointers and key in WRITERS:
                    size = consts.get("rdx") if key == "memcpy" else WRITERS[key]
                    require(size is not None, f"{seg['name']}: memcpy size at {i.address:#x}")
                    writes = (pointers["rdi"], pointers["rdi"] + size)
                    for lo, hi in live:
                        require(not (writes[0] < hi and lo < writes[1]),
                                f"{seg['name']}: {callee} writes live {lo:#x} at {i.address:#x}")
                calls.append(dict(site=hex(i.address), callee=callee,
                                  frame_args={r: hex(x) for r, x in sorted(pointers.items())},
                                  writes=None if writes is None else [hex(writes[0]), hex(writes[1])]))
                for table in (frame, consts, loads):
                    for r in CALLER_SAVED:
                        table.pop(r, None)
                continue
            for r in regs:
                for table in (frame, consts, loads):
                    table.pop(r, None)
            ops = i.operands
            if not ops or ops[0].type != X86.X86_OP_REG:
                continue
            dest = FULL.get(i.reg_name(ops[0].reg))
            if i.mnemonic == "lea" and ops[1].mem.base == X86.X86_REG_RSP and ops[1].mem.index == 0:
                frame[dest] = ops[1].mem.disp
            elif i.mnemonic == "mov" and ops[1].type == X86.X86_OP_REG and ops[1].reg == X86.X86_REG_RSP:
                frame[dest] = 0
            elif i.mnemonic == "mov" and ops[1].type == X86.X86_OP_IMM:
                consts[dest] = ops[1].imm
            elif i.mnemonic == "mov" and base.rip(i) is not None:
                loads[dest] = base.rip(i)
        for r, sites in reg_writes.items():
            require(sites == seg["regs"][r], f"{seg['name']} writes of {r}: {[hex(s) for s in sites]}")
        for rng, sites in stack_writes.items():
            require(sites == seg["stack"][rng], f"{seg['name']} stores to rsp+{rng}: {[hex(s) for s in sites]}")
        out.append(dict(name=seg["name"], function=seg["function"], start=hex(seg["start"]),
                        end=hex(seg["end"]), instructions=len(part), branches=[hex(b) for b in branches],
                        predecessors=[hex(p) for p in preds], fallthrough=falls,
                        entries={hex(t): [hex(s) for s in v] for t, v in entries.items()}, calls=calls,
                        registers={r: [hex(s) for s in v] for r, v in reg_writes.items()},
                        stack={f"{lo:#x}..{hi:#x}": [hex(s) for s in v] for (lo, hi), v in stack_writes.items()}))
    return out


def check_census(img):
    out = {}
    for (function, reg), sites in REG_CENSUS.items():
        found = [i.address for i in img.sweep(FUNCTIONS[function][0]) if reg in written_regs(i)]
        require(found == sites, f"{function} writes of {reg}: {[hex(f) for f in found]}")
        out[f"{function}.{reg}"] = [hex(s) for s in sites]
    for (function, reg, disp), sites in FIELD_CENSUS.items():
        found = [i.address for i in img.sweep(FUNCTIONS[function][0])
                 if any(op.type == X86.X86_OP_MEM and op.mem.disp == disp and op.mem.base
                        and i.reg_name(op.mem.base) == reg for op in i.operands)]
        require(found == sites, f"{function} [{reg} + {disp:#x}] operands: {[hex(f) for f in found]}")
        out[f"{function}.[{reg}+{disp:#x}]"] = [hex(s) for s in sites]
    return out


def check_out_stores(img):
    out = {}
    for func, (reg, sites) in OUT_STORES.items():
        found = [(i.address, d, s) for i in img.sweep(func) for b, d, s in stores(i) if b == reg]
        require([f[0] for f in found] == sites, f"stores through {reg} in {func:#x}: {found}")
        require(all(0 <= d and d + s <= WRITERS[func] for _, d, s in found), f"extent {func:#x}")
        out[hex(func)] = dict(register=reg, stores=[hex(s) for s in sites], bytes=WRITERS[func])
    return out


def check_scans(img):
    """Each scan accepts an entry on the global marker, else on the typed marker."""
    out = {}
    for name, s in SCANS.items():
        ins = {i.address: i for i in img.sweep(FUNCTIONS[name][0])}
        typed_branch = s["kind"] - 0x2A
        path = [a for a in sorted(ins) if s["global_skip"] < a < typed_branch]
        exits = {ins[a].op_str for a in path if ins[a].mnemonic.startswith("j")}
        require(exits == {hex(s["accept"])}, f"{name} global accept {exits}")
        require(s["reject"] + ins[s["reject"]].size == s["accept"], f"{name} typed accept falls through")
        # Between the typed branch and the decision only forward skips (the
        # conditional frees of the two marker strings) stay inside the block.
        between = [a for a in sorted(ins) if typed_branch <= a < s["reject"]]
        skips = [(a, int(ins[a].op_str, 16)) for a in between if ins[a].mnemonic.startswith("j")]
        require(all(ins[a].mnemonic == "je" and a < t <= s["reject"] for a, t in skips),
                f"{name} branches before the typed decision {skips}")
        out[name] = {k: hex(v) for k, v in s.items()}
        out[name]["skips"] = [[hex(a), hex(t)] for a, t in skips]
    return out


def tables(img):
    names = []
    for kind in range(3):
        pointer = img.relative.get(0x6408C50 + 8 * kind)
        length = struct.unpack("<Q", img.read(0x47B450 + 8 * kind, 8))[0]
        require(pointer is not None and 0 < length < 16, f"kind {kind} name")
        names.append(img.read(pointer, length).decode())
    require(names == ["Exchange", "Rpc", "EvmState"], f"kind names {names}")
    typed = img.read(TYPED_MARKER, 25)
    require(typed == b"\xc0\x15/CHECKPOINT_COMPLETE_\xc0\x00", "typed marker template")
    glob = img.read(GLOBAL_MARKER, 23)
    require(glob == b"\xc0\x14/CHECKPOINT_COMPLETE\x00", "global marker template")
    ckpt = img.read(CHECKPOINT, 14)
    require(ckpt == b"\xc0\x0b/checkpoint\x00", "checkpoint template")
    for va, raw in {**EVM_HOME_TEMPLATES, **CHAM_TEMPLATES}.items():
        require(img.read(va, len(raw)) == raw, f"template {va:#x}")
    require(img.relative.get(STATIC_CONFIG) == 0x17785F0, "STATIC_CONFIG initializer")
    require(img.read(STATIC_CONFIG + 0x50, 4) == b"\x03\x00\x00\x00", "STATIC_CONFIG Once incomplete")
    require(img.relative.get(0x64E0918) == STATIC_CONFIG, "STATIC_CONFIG GOT slot")
    home = base.render(EVM_HOME_TEMPLATES[0x43DDE9],
                       [base.render(EVM_HOME_TEMPLATES[0x44D722], ["{cham_dir}"])])
    entry = base.render(ckpt, [home]) + "/{entry}"
    # The typed name is upper-cased by 0x141d8f0 (RE-009-node115-checkpoint-marker-uppercase).
    return dict(kind_names=names, evm_hub_home=home, scanned=base.render(ckpt, [home]),
                global_marker=base.render(glob, [entry]),
                typed_marker=base.render(typed, [entry, names[2].upper()]),
                cham_dir=[base.render(raw, ["{home_dir}"]) for raw in CHAM_TEMPLATES.values()],
                static_config=dict(cell=hex(STATIC_CONFIG), initializer="0x17785f0", once_state=3,
                                   got_slot="0x64e0918", cham_dir_offset="0x18"))


ROUTES = [
    dict(route="a", builder_call="0x3c135c2", chain="0x2b41f2d -> loader 0x3c12800 -> boundary 0x3c13520",
         selector="0x4468c20 over scan 0x4468e30", home="0x16929b0() at 0x2b41ed7",
         height="[r15] at 0x2b41ecf, loader argument +0x18",
         row="selected row (None panics at 0x3c129e5), rebuilt at loader rsp, copied by the boundary"),
    dict(route="b", builder_call="0x2add95b", chain="0x2adce40",
         selector="0x25d3f20 (scan inlined)", home="0x16929b0() at 0x2add0f1",
         height="state+0x28 at 0x2add0e5",
         row="selected row, words kept in r15, r12 and rsp+0x170, rebuilt at rsp+0x20"),
    dict(route="c", builder_call="0x2cc19ea", chain="0x2cc1120",
         selector="0x25d3f20 (scan inlined)", home="0x16929b0() at 0x2cc15c6",
         height="state+0x28 at 0x2cc15ba",
         row="selected row, words kept in rbp, r14 and rsp+0x16b0, rebuilt at rsp+0x140"),
    dict(route="d", builder_call="0x5646ba2", chain="0x2ad9fcc -> 0x56467d0",
         selector="0x59ffa30 (scan inlined)",
         home="first triple of the descriptor 0x2bacad0(future+0x548, 0x16929b0()) built at 0x2ad8ec7",
         height="rdx argument, equal to state+0x28 (0x5646a06)",
         row="{len, fresh copy of the selected path bytes, len, selected height} at rsp+0x140"),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, default=base.ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    img = base.Image(args.target)
    extents = {}
    for name, (start, end) in FUNCTIONS.items():
        require(img.exact(start) == end, f"{name} extent")
        extents[name] = [hex(start), hex(end), end - start]
    controls, equivalent, observed = check_facts(img)
    refs, selectors = references(img)
    out_stores = check_out_stores(img)
    census = check_census(img)
    segments = check_segments(img)
    scans = check_scans(img)
    data = tables(img)
    payload = dict(
        target_sha256=base.SHA256,
        capstone=base.cs.__version__,
        extents=extents,
        observed=observed,
        controls=dict(rejected=controls, equivalent_rex_b=equivalent),
        references=refs,
        selector_references=selectors,
        out_stores=out_stores,
        register_census=census,
        segments=segments,
        scans=scans,
        data=data,
        routes=ROUTES,
    )
    text = json.dumps(payload, indent=1, sort_keys=True) + "\n"
    path = HERE / "records.json"
    print(base.SHA256, "Capstone", base.cs.__version__)
    print(len(extents), "exact FDE extents,", len(FACTS), "instruction facts,", controls,
          "one-bit mutations rejected,", equivalent, "equivalent REX.B encodings")
    print("builder 0x3c13610: slot", refs[hex(BUILDER)]["relative_slots"], "call sites",
          refs[hex(BUILDER)]["call_sites"], "; composer caller", refs[hex(COMPOSER)]["call_sites"])
    print(len(segments), "linear segments,", sum(len(s["calls"]) for s in segments), "inner calls checked;",
          len(scans), "scans accept", data["global_marker"], "else", data["typed_marker"])
    print("scanned directory", data["scanned"], "; cham_dir", " or ".join(data["cham_dir"]))
    if args.write:
        path.write_text(text)
        print("records.json written")
    else:
        require(path.read_text() == text, "records.json differs; rerun with --write")
        print("records.json matches")


if __name__ == "__main__":
    main()
