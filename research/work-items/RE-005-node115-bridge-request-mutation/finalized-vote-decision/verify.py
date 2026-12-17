#!/usr/bin/env python3
"""Re-derive the node #115 finalized-withdrawal vote decision (0x368c5b0).

Static only: the pinned ELF is read as bytes and never executed. Function
extents come from .eh_frame_hdr/.eh_frame, instructions from a Capstone
linear sweep of each FDE range, Location records and GOT slots from
.rela.dyn. The derived record must equal records.json, every single-byte
negative control must be rejected, and the Rust constants in
src/bridge/src/raw_signature_tracker.rs must equal the decoded immediates.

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
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
RUST = ROOT / "src/bridge/src/raw_signature_tracker.rs"

# Enclosing functions (FDE start -> role). Ends are derived, then pinned.
FUNCS = {
    0x44D7B10: "Bridge2 VoteEthFinalizedWithdrawal state step",
    0x3F0EB10: "tracker wrapper: sentinel test and result projection",
    0x368C5B0: "raw_signature_tracker vote (finalized withdrawals)",
    0x36872C0: "voter-set quorum predicate",
    0x4351F60: "outstanding vote count for one voter",
    0x3F161E0: "tracker entry or_insert",
    0x3F17320: "per-value voter sets or_default",
    0x4559A60: "flat 32-byte key search, 0x68-byte rows",
    0x455B110: "flat 32-byte key search, 0x60-byte rows",
    0x368B9D0: "other caller of the quorum wrapper (not analyzed)",
}

# (va, enclosing FDE start, exact Capstone text, claim)
ANCHORS = [
    (0x44D7B61, 0x44D7B10, "mov rax, qword ptr [r8 + 0x58]", "epoch word of history R8 for the voter lookup"),
    (0x44D7B6A, 0x44D7B10, "mov r12, r8", "history kept in R12"),
    (0x44D7B6D, 0x44D7B10, "mov rsi, r8", "lookup history argument"),
    (0x44D7B73, 0x44D7B10, "mov rcx, rax", "lookup epoch argument"),
    (0x44D7D90, 0x44D7B10, "mov word ptr [rbx], 0x94", "missing request epilogue"),
    (0x44D7DA0, 0x44D7B10, "pop r12", "epilogue restore"),
    (0x44D7DA9, 0x44D7B10, "ret", "epilogue end"),
    (0x44D7B76, 0x44D7B10, "call qword ptr [rip + 0x200e8fc]", "voter lookup through GOT 0x64e6478"),
    (0x44D7DAA, 0x44D7B10, "lea r13, [r14 + 0xb8]", "tracker = Bridge2 owner+0xb8"),
    (0x44D7DC1, 0x44D7B10, "movups xmmword ptr [rsp + 0x21], xmm1", "voter bytes 16..32"),
    (0x44D7DC6, 0x44D7B10, "movups xmmword ptr [rsp + 0x11], xmm0", "voter bytes 0..16"),
    (0x44D7DCB, 0x44D7B10, "mov byte ptr [rsp + 0x10], 1", "voter option tag is always 1 here"),
    (0x44D7DD0, 0x44D7B10, "mov qword ptr [rsp], 1", "seventh argument"),
    (0x44D7DEA, 0x44D7B10, "lea r8, [rsp + 0x10]", "R8 = tagged voter"),
    (0x44D7DF2, 0x44D7B10, "mov r9, r12", "R9 = same history"),
    (0x44D7DF5, 0x44D7B10, "call 0x3f0eb10", "sole direct call of the wrapper"),
    (0x44D7DFA, 0x44D7B10, "cmp dword ptr [rsp + 0x60], 1", "follow-ups only for a present result"),
    (0x3F0EB24, 0x3F0EB10, "mov rax, qword ptr [rsp + 0x1a0]", "seventh argument reloaded"),
    (0x3F0EB2C, 0x3F0EB10, "movabs r12, 0x8000000000000000", "niche base"),
    (0x3F0EB36, 0x3F0EB10, "mov qword ptr [rsp], rax", "forwarded as seventh argument"),
    (0x3F0EB42, 0x3F0EB10, "call 0x368c5b0", "sole direct call of the vote"),
    (0x3F0EB47, 0x3F0EB10, "lea rax, [r12 + 1]", "sentinel 2^63+1"),
    (0x3F0EB4C, 0x3F0EB10, "cmp qword ptr [rsp + 0x118], rax", "first result qword tested"),
    (0x3F0EB56, 0x3F0EB10, "mov qword ptr [rbx], 0", "absent result"),
    (0x368C5C1, 0x368C5B0, "mov qword ptr [rsp + 0x20], r9", "history context"),
    (0x368C5C6, 0x368C5B0, "mov qword ptr [rsp + 0x1a8], rcx", "voted value pointer"),
    (0x368C5CE, 0x368C5B0, "mov qword ptr [rsp + 0xd8], rdx", "tracker key pointer"),
    (0x368C5D6, 0x368C5B0, "mov rbx, rsi", "tracker"),
    (0x368C5D9, 0x368C5B0, "mov qword ptr [rsp + 0x190], rdi", "result pointer"),
    (0x368C5E1, 0x368C5B0, "movabs r12, 0x8000000000000000", "niche base"),
    (0x368C5EB, 0x368C5B0, "movzx eax, byte ptr [r8]", "voter option tag"),
    (0x368C5EF, 0x368C5B0, "lea r13, [r12 + 1]", "no-decision sentinel"),
    (0x368C5F4, 0x368C5B0, "mov qword ptr [rsp + 0x2d8], r13", "result starts as no decision"),
    (0x368C5FC, 0x368C5B0, "cmp al, 1", "Some voter"),
    (0x368C5FE, 0x368C5B0, "jne 0x368c619", "None skips the body"),
    (0x368C600, 0x368C5B0, "movups xmm0, xmmword ptr [r8 + 1]", "voter key bytes 0..16"),
    (0x368C605, 0x368C5B0, "movups xmm1, xmmword ptr [r8 + 0x11]", "voter key bytes 16..32"),
    (0x368C643, 0x368C5B0, "mov r15, qword ptr [rax + 0x58]", "active epoch from history+0x58"),
    (0x368C647, 0x368C5B0, "lea rcx, [rbx + 0x18]", "tracker map at +0x18"),
    (0x368C690, 0x368C5B0, "mov word ptr [rsp + 0x30], 0x9b", "missing epoch status"),
    (0x368C697, 0x368C5B0, "lea rdi, [rsp + 0x30]", "only the local status record is passed"),
    (0x368C69C, 0x368C5B0, "call 0x36dae30", "status record handed off"),
    (0x368C7CF, 0x368C5B0, "je 0x368c690", "empty epoch tree"),
    (0x368C808, 0x368C5B0, "cmp r15, qword ptr [rdi + rcx*8 + 0x220]", "epoch tree key compare"),
    (0x368C86D, 0x368C5B0, "call 0x4551810", "flat epoch search"),
    (0x368C874, 0x368C5B0, "jne 0x368c690", "flat epoch miss"),
    (0x368C8A7, 0x368C5B0, "imul rax, rdx, 0x38", "0x38-byte epoch rows"),
    (0x368C8C9, 0x368C5B0, "call 0x4559a60", "flat member search"),
    (0x368C8CE, 0x368C5B0, "test rax, rax", "zero means found"),
    (0x368C8D1, 0x368C5B0, "jne 0x368c6a1", "non-member skips the body"),
    (0x368C976, 0x368C5B0, "movzx r13d, word ptr [rbx + 0x482]", "member tree node length"),
    (0x368C999, 0x368C5B0, "mov edx, 0x20", "32-byte member compare"),
    (0x368C9A6, 0x368C5B0, "call qword ptr [rip + 0x2e531a4]", "memcmp"),
    (0x368CA0C, 0x368C5B0, "mov rbx, qword ptr [rbx + r15*8 + 0x488]", "member tree child"),
    (0x368C8DF, 0x368C5B0, "cmp rbx, r12", "tracker map representation"),
    (0x368C910, 0x368C5B0, "call 0x35be450", "tracker tree search"),
    (0x368C91A, 0x368C5B0, "je 0x368cb7b", "tree key miss goes to the count"),
    (0x368C932, 0x368C5B0, "add rdi, 0x168", "tree value"),
    (0x368CA21, 0x368C5B0, "call 0x4557cc0", "tracker flat search"),
    (0x368CA28, 0x368C5B0, "jne 0x368cb7b", "flat key miss goes to the count"),
    (0x368CA59, 0x368C5B0, "imul rcx, rdx, 0x68", "0x68-byte tracker rows"),
    (0x368CA61, 0x368C5B0, "add rdi, 0x20", "value after the 32-byte key"),
    (0x368CA65, 0x368C5B0, "cmp byte ptr [rdi + 0x20], 0", "zero byte marks a decision"),
    (0x368CA69, 0x368C5B0, "jne 0x368ca9a", "undecided skips the compare"),
    (0x368CA6B, 0x368C5B0, "movdqu xmm0, xmmword ptr [rdi + 0x21]", "decided value +0x21"),
    (0x368CA70, 0x368C5B0, "movdqu xmm1, xmmword ptr [rdi + 0x31]", "decided value +0x31"),
    (0x368CA75, 0x368C5B0, "pcmpeqb xmm1, xmmword ptr [rsp + 0xb0]", "decided value bytes 16..32"),
    (0x368CA7E, 0x368C5B0, "pcmpeqb xmm0, xmmword ptr [rsp + 0xa0]", "decided value bytes 0..16"),
    (0x368CA8F, 0x368C5B0, "cmp eax, 0xffff", "all 32 bytes equal"),
    (0x368CA94, 0x368C5B0, "jne 0x368c6a1", "other value skips the body"),
    (0x368CAC0, 0x368C5B0, "movzx ebp, word ptr [rbx + 0x42a]", "per-value tree node length"),
    (0x368CB2B, 0x368C5B0, "je 0x368cc68", "tree value hit bypasses the count"),
    (0x368CB6D, 0x368C5B0, "call 0x455b110", "flat per-value search"),
    (0x368CB72, 0x368C5B0, "test rax, rax", "zero means found"),
    (0x368CB75, 0x368C5B0, "je 0x368cc68", "flat value hit bypasses the count"),
    (0x368CC46, 0x368C5B0, "mov qword ptr [rsp + 0x78], rax", "voter captured at iterator +0x48"),
    (0x368CC50, 0x368C5B0, "lea rsi, [rip + 0x2ddbee1]", "raw_signature_tracker.rs:231:9"),
    (0x368CC57, 0x368C5B0, "call 0x4351f60", "outstanding vote count"),
    (0x368CC5C, 0x368C5B0, "cmp rax, 0x897", "limit 2199"),
    (0x368CC62, 0x368C5B0, "ja 0x368c6a1", "above the limit skips the body"),
    (0x368CC9D, 0x368C5B0, "call 0x3cd0480", "tracker entry"),
    (0x368CCA7, 0x368C5B0, "call 0x3f161e0", "or_insert"),
    (0x368CDCE, 0x368C5B0, "call 0x3cd29b0", "per-value entry"),
    (0x368CDD8, 0x368C5B0, "call 0x3f17320", "or_default voter sets"),
    (0x368CDE0, 0x368C5B0, "cmp byte ptr [r15 + 0x20], 0", "decision byte"),
    (0x368CDE5, 0x368C5B0, "je 0x368cea6", "decided: record only"),
    (0x368CDF3, 0x368C5B0, "call 0x36872c0", "quorum before the vote"),
    (0x368CDF8, 0x368C5B0, "mov r14d, eax", "before result kept"),
    (0x368CE2A, 0x368C5B0, "call 0x3cdf6b0", "insert voter"),
    (0x368CE2F, 0x368C5B0, "test r14b, r14b", "before result"),
    (0x368CE32, 0x368C5B0, "jne 0x368c6a1", "already quorate: no decision"),
    (0x368CE40, 0x368C5B0, "call 0x36872c0", "quorum after the vote"),
    (0x368CE45, 0x368C5B0, "test al, al", "after result"),
    (0x368CE47, 0x368C5B0, "je 0x368c6a1", "pending: no decision"),
    (0x368CE4D, 0x368C5B0, "mov byte ptr [r15 + 0x20], 0", "decision byte stored"),
    (0x368CE64, 0x368C5B0, "movdqu xmmword ptr [r15 + 0x21], xmm0", "decided value bytes 0..16"),
    (0x368CE6A, 0x368C5B0, "movdqu xmmword ptr [r15 + 0x31], xmm1", "decided value bytes 16..32"),
    (0x368CE99, 0x368C5B0, "call 0x391e790", "clone first set (tree)"),
    (0x368CEE7, 0x368C5B0, "call 0x4586260", "clone first set (flat)"),
    (0x368CF82, 0x368C5B0, "call 0x391ca70", "clone second set (tree)"),
    (0x368CF95, 0x368C5B0, "call 0x458ac40", "clone second set (flat)"),
    (0x368CED5, 0x368C5B0, "call 0x3cdf6b0", "late vote insert"),
    (0x368CEDA, 0x368C5B0, "jmp 0x368c6a1", "late vote: no decision"),
    (0x368D06E, 0x368C5B0, "lea rcx, [r12 + 1]", "sentinel for the clone niche"),
    (0x368D073, 0x368C5B0, "cmp r14, rcx", "cloned set word 0 against the sentinel"),
    (0x368D091, 0x368C5B0, "lea rsi, [rsp + 0x2e0]", "result body"),
    (0x368D0E0, 0x368C5B0, "mov qword ptr [rsp + 0x2d8], r14", "result word 0 = cloned set word 0"),
    (0x368D131, 0x368C5B0, "movdqu xmmword ptr [rsi + 0x48], xmm1", "value at result +0x50"),
    (0x368D136, 0x368C5B0, "movdqu xmmword ptr [rsi + 0x38], xmm0", "value at result +0x40"),
    (0x368D1A7, 0x368C5B0, "mov rax, qword ptr [rbx + 0x30]", "tracker map length"),
    (0x368D1B1, 0x368C5B0, "lea rdx, [rax + rax]", "twice the length"),
    (0x368D1B5, 0x368C5B0, "cmp rdx, 0x899", "twice the length against 0x899"),
    (0x368D1BC, 0x368C5B0, "setb dl", "below 0x899"),
    (0x368D1C1, 0x368C5B0, "jne 0x368d2b1", "small map skips the collection"),
    (0x368D275, 0x368C5B0, "mov qword ptr [rsp + 0x78], 0xa", "at most ten items"),
    (0x368D28B, 0x368C5B0, "call 0x3dbacc0", "collect"),
    (0x368D2AB, 0x368C5B0, "call qword ptr [rip + 0x2e521ef]", "collection freed"),
    (0x368D2B9, 0x368C5B0, "mov rax, qword ptr [rsp + 0x190]", "result pointer"),
    (0x368D2C5, 0x368C5B0, "movups xmm0, xmmword ptr [rsp + 0x318]", "result +0x40"),
    (0x368D2CD, 0x368C5B0, "movups xmmword ptr [rax + 0x40], xmm0", "value lane out"),
    (0x368D2D1, 0x368C5B0, "movups xmm0, xmmword ptr [rsp + 0x2d8]", "result +0x00"),
    (0x368D2FD, 0x368C5B0, "movups xmmword ptr [rax], xmm0", "96-byte result copied out"),
    (0x368C0CB, 0x368B9D0, "call 0x36872c0", "other quorum caller"),
    (0x368C114, 0x368B9D0, "call 0x36872c0", "other quorum caller"),
    (0x3687391, 0x36872C0, "call 0x451d640", "collect first-family voters"),
    (0x3687396, 0x36872C0, "mov rsi, qword ptr [r14 + 0x58]", "active epoch"),
    (0x36873A0, 0x36872C0, "call 0x36c7f70", "stake quorum"),
    (0x36873B4, 0x36872C0, "je 0x36874a7", "false returns false"),
    (0x36873C4, 0x36872C0, "cmp qword ptr [rbx + 0x20], rax", "second family at +0x20"),
    (0x3687481, 0x36872C0, "call 0x37c9b00", "second family next"),
    (0x3687489, 0x36872C0, "jne 0x36874b4", "an element traps"),
    (0x36874B4, 0x36872C0, "ud2", "trap"),
    (0x435203C, 0x4351F60, "mov rax, rdx", "entry value"),
    (0x435203F, 0x4351F60, "add rax, 0x21", "decided value"),
    (0x4352043, 0x4351F60, "cmp byte ptr [rdx + 0x20], 0", "decision byte"),
    (0x435204C, 0x4351F60, "cmove rbx, rax", "decided value pointer or null"),
    (0x435211A, 0x4351F60, "mov r13, qword ptr [rsp + 0x98]", "voter from iterator +0x48"),
    (0x43521DE, 0x4351F60, "pcmpeqb xmm2, xmm0", "value compare"),
    (0x43521F3, 0x4351F60, "cmp eax, 0xffff", "all 32 bytes equal"),
    (0x43521F8, 0x4351F60, "je 0x4352160", "decided value adds zero"),
    (0x4352160, 0x4351F60, "xor eax, eax", "zero"),
    (0x435221B, 0x4351F60, "call 0x35bd570", "tree membership"),
    (0x4352228, 0x4351F60, "xor al, 1", "tree hit is one"),
    (0x4352246, 0x4351F60, "call 0x4552770", "flat membership"),
    (0x435224E, 0x4351F60, "sete al", "flat hit is one"),
    (0x4352360, 0x4351F60, "cmp r14, r12", "count within the iterated length"),
    (0x4352363, 0x4351F60, "jb 0x43523c1", "else panic"),
    (0x435236A, 0x4351F60, "add r14, r12", "entry total"),
    (0x4352377, 0x4351F60, "cmovb rax, rcx", "saturate"),
    (0x435237B, 0x4351F60, "cmovb r14, rax", "saturate"),
    (0x43523B4, 0x4351F60, "lea rdi, [rip + 0x213538d]", "per-entry add overflow Location"),
    (0x43523C1, 0x4351F60, "lea rdi, [rip + 0x2135638]", "count bound Location"),
    (0x3F16211, 0x3F161E0, "mov byte ptr [rsp + 0x28], 1", "new entry undecided"),
    (0x3F16216, 0x3F161E0, "mov qword ptr [rsp + 8], 0", "empty per-value map"),
    (0x3F1621F, 0x3F161E0, "mov qword ptr [rsp + 0x10], 8", "dangling pointer"),
    (0x3F1622B, 0x3F161E0, "movups xmmword ptr [rsp + 0x18], xmm0", "head and length zero"),
    (0x3F17351, 0x3F17320, "mov qword ptr [rsp], 0", "first set empty"),
    (0x3F17359, 0x3F17320, "mov qword ptr [rsp + 8], 1", "first set dangling pointer"),
    (0x3F17365, 0x3F17320, "movups xmmword ptr [rsp + 0x10], xmm0", "first set head and length"),
    (0x3F1736A, 0x3F17320, "mov qword ptr [rsp + 0x20], 0", "second set empty"),
    (0x3F17373, 0x3F17320, "mov qword ptr [rsp + 0x28], 1", "second set dangling pointer"),
    (0x3F1737C, 0x3F17320, "movups xmmword ptr [rsp + 0x30], xmm0", "second set head and length"),
    (0x4559B2C, 0x4559A60, "imul rdi, r13, 0x68", "0x68-byte rows"),
    (0x4559B33, 0x4559A60, "mov edx, 0x20", "32-byte compare"),
    (0x4559B70, 0x4559A60, "je 0x4559b85", "equal"),
    (0x4559B7B, 0x4559A60, "mov eax, 1", "miss is one"),
    (0x4559B85, 0x4559A60, "xor eax, eax", "hit is zero"),
    (0x4559C0F, 0x4559A60, "setne al", "miss is one"),
    (0x455B2CD, 0x455B110, "shl rax, 5", "0x60-byte rows"),
    (0x455B2D4, 0x455B110, "mov edx, 0x20", "32-byte compare"),
    (0x455B2F5, 0x455B110, "setne al", "miss is one"),
]

# (FDE start, range, register names, the only VAs allowed to write them)
GPR = {"r12": ["r12", "r12d", "r12w", "r12b"], "rsi": ["rsi", "esi", "si", "sil"],
       "rdx": ["rdx", "edx", "dx", "dl", "dh"], "rcx": ["rcx", "ecx", "cx", "cl", "ch"],
       "r8": ["r8", "r8d", "r8w", "r8b"], "r9": ["r9", "r9d", "r9w", "r9b"]}
REG_WRITES = [
    (0x44D7B10, 0x44D7B6D, 0x44D7DF5, ["r12"], [0x44D7DA0]),
    (0x3F0EB10, 0x3F0EB10, 0x3F0EB42, ["rsi", "rdx", "rcx", "r8", "r9"], []),
]

RIP_TARGETS = {
    0x44D7B76: 0x64E6478,
    0x368C9A6: 0x64DFB50,
    0x368CC50: 0x6468B38,
    0x368D2AB: 0x64DF4A0,
    0x43523B4: 0x6487748,
    0x43523C1: 0x6487A00,
}
LOCATIONS = {
    0x6468B38: ("l1/src/raw_signature_tracker.rs", 231, 9),
    0x6487748: ("core/src/iter/traits/accum.rs", 204, 1),
    0x6487A00: ("core/src/iter/adapters/filter.rs", 243, 17),
}
# Direct rel32 call sites; no rel32 jump, RIP-relative LEA or RELATIVE slot.
CENSUS = {
    0x368C5B0: [0x3F0EB42],
    0x3F0EB10: [0x44D7DF5],
    0x4351F60: [0x368CC57],
    0x36872C0: [0x368C0CB, 0x368C114, 0x368CDF3, 0x368CE40],
}

# (name, va, replacement byte, anchor or record expected in the failure)
CONTROLS = [
    ("voter tag 0", 0x44D7DCF, 0x00, 0x44D7DCB),
    ("history overwritten", 0x44D7DF4, 0xCC, 0x44D7B6D),
    ("sentinel 2^63+2", 0x3F0EB4B, 0x02, 0x3F0EB47),
    ("epoch from +0x50", 0x368C646, 0x50, 0x368C643),
    ("member branch inverted", 0x368C8D2, 0x84, 0x368C8D1),
    ("decided compare mask", 0x368CA90, 0xFE, 0x368CA8F),
    ("decided conflict accepted", 0x368CA95, 0x84, 0x368CA94),
    ("existing value charged", 0x368CB76, 0x85, 0x368CB75),
    ("limit 2200", 0x368CC5E, 0x98, 0x368CC5C),
    ("limit ja to jae", 0x368CC63, 0x83, 0x368CC62),
    ("late vote branch inverted", 0x368CDE6, 0x85, 0x368CDE5),
    ("before latch removed", 0x368CE33, 0x84, 0x368CE32),
    ("after gate inverted", 0x368CE48, 0x85, 0x368CE47),
    ("decision byte 1", 0x368CE51, 0x01, 0x368CE4D),
    ("second family accepted", 0x36874B5, 0x05, 0x36874B4),
    ("decided value counted", 0x43521F9, 0x85, 0x43521F8),
    ("wrapping total", 0x4352379, 0x43, 0x4352377),
    ("Location line 232", 0x6468B48, 0xE8, 0x6468B38),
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
    head = img.read(fde, 16)
    _, cie_delta, pc_rel, pc_len = struct.unpack("<IiiI", head)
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
    rows = np.frombuffer(img.data, dtype=[("off", "<u8"), ("info", "<u8"), ("add", "<i8")],
                         count=r["size"] // 24, offset=r["offset"])
    return rows


def symbol_name(img, index):
    d, s = img.secs[".dynsym"], img.secs[".dynstr"]
    name = struct.unpack_from("<I", img.data, d["offset"] + 24 * index)[0]
    end = img.data.index(b"\0", s["offset"] + name)
    return img.data[s["offset"] + name:end].decode()


def derive(img, rows):
    errors = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    record = {"fde": {}, "anchors": [], "rip_targets": {}, "locations": {}, "got": {}}
    decoded = {}
    for start in FUNCS:
        begin, end = fde_range(img, start)
        record["fde"][f"{start:#x}"] = f"{end:#x}"
        insns = {}
        pos = begin
        for ins in md.disasm(img.read(begin, end - begin), begin):
            insns[ins.address] = ins
            pos = ins.address + ins.size
        if pos != end:
            errors.append(f"{start:#x}: linear sweep stops at {pos:#x}, FDE ends at {end:#x}")
        decoded[start] = insns
    for va, fn, text, claim in ANCHORS:
        ins = decoded[fn].get(va)
        got = f"{ins.mnemonic} {ins.op_str}".strip() if ins else None
        if got != text:
            errors.append(f"{va:#x}: expected '{text}', decoded '{got}'")
            continue
        record["anchors"].append({"va": f"{va:#x}", "bytes": ins.bytes.hex(), "text": text, "claim": claim})
        m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", text)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            target = va + ins.size + disp
            record["rip_targets"][f"{va:#x}"] = f"{target:#x}"
            if RIP_TARGETS.get(va) != target:
                errors.append(f"{va:#x}: RIP target {target:#x}")
    detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    detail.detail = True
    record["register_writes"] = {}
    for fn, lo, hi, regs, allowed in REG_WRITES:
        names = {n for r in regs for n in GPR[r]}
        end = int(record["fde"][f"{fn:#x}"], 16)
        writers = [ins.address for ins in detail.disasm(img.read(fn, end - fn), fn)
                   if lo <= ins.address < hi
                   and names & {detail.reg_name(r) for r in ins.regs_access()[1]}]
        record["register_writes"][f"{lo:#x}..{hi:#x} {'/'.join(regs)}"] = [f"{w:#x}" for w in writers]
        if writers != allowed:
            errors.append(f"{lo:#x}: writers of {regs} are {[hex(w) for w in writers]}")
    relative = rows[(rows["info"] & 0xFFFFFFFF) == 8]
    for loc, (suffix, want_line, want_col) in LOCATIONS.items():
        hit = relative[relative["off"] == loc]
        raw = img.read(loc, 24)
        length, line, col = struct.unpack_from("<QII", raw, 8)
        path = img.read(int(hit["add"][0]), length).decode() if len(hit) == 1 else ""
        record["locations"][f"{loc:#x}"] = {"path": path, "line": line, "col": col}
        if not path.endswith(suffix) or (line, col) != (want_line, want_col):
            errors.append(f"{loc:#x}: Location {path}:{line}:{col}")
    for slot in (0x64E6478, 0x64DFB50, 0x64DF4A0):
        hit = rows[rows["off"] == slot]
        kind = int(hit["info"][0]) & 0xFFFFFFFF if len(hit) == 1 else None
        if kind == 8:
            record["got"][f"{slot:#x}"] = f"RELATIVE {int(hit['add'][0]):#x}"
        elif kind == 6:
            record["got"][f"{slot:#x}"] = "GLOB_DAT " + symbol_name(img, int(hit["info"][0]) >> 32)
        else:
            errors.append(f"{slot:#x}: no single relocation")
    expect = {"0x64e6478": "RELATIVE 0x36ca5b0", "0x64dfb50": "GLOB_DAT memcmp"}
    for slot, value in expect.items():
        if record["got"].get(slot) != value:
            errors.append(f"{slot}: {record['got'].get(slot)}")
    return record, errors


def census(img, rows):
    t = img.secs[".text"]
    arr = np.frombuffer(img.data, dtype=np.uint8, count=t["size"], offset=t["offset"])
    base, n = t["addr"], t["size"]

    def rel32(pos, k):
        v = sum(arr[pos + k + i].astype(np.int64) << (8 * i) for i in range(4))
        return np.where(v >= 1 << 31, v - (1 << 32), v)

    out = {}
    e8 = np.flatnonzero(arr[:n - 4] == 0xE8)
    e8t = base + e8 + 5 + rel32(e8, 1)
    e9 = np.flatnonzero(arr[:n - 4] == 0xE9)
    e9t = base + e9 + 5 + rel32(e9, 1)
    lea = np.flatnonzero((arr[:n - 6] & 0xFB) == 0x48)
    lea = lea[(arr[lea + 1] == 0x8D) & ((arr[lea + 2] & 0xC7) == 0x05)]
    leat = base + lea + 7 + rel32(lea, 3)
    relative = rows[(rows["info"] & 0xFFFFFFFF) == 8]
    errors = []
    for target, callers in CENSUS.items():
        row = {
            "e8_rel32": [f"{base + int(p):#x}" for p in e8[e8t == target]],
            "e9_rel32": [f"{base + int(p):#x}" for p in e9[e9t == target]],
            "rip_lea": [f"{base + int(p):#x}" for p in lea[leat == target]],
            "relative_slots": [f"{int(o):#x}" for o in relative["off"][relative["add"] == target]],
        }
        out[f"{target:#x}"] = row
        if row != {"e8_rel32": [f"{c:#x}" for c in callers], "e9_rel32": [], "rip_lea": [], "relative_slots": []}:
            errors.append(f"{target:#x}: census {row}")
    return out, errors


def rust_constants(record):
    text = RUST.read_text()
    found = {}
    for name in ("OUTSTANDING_VOTE_LIMIT", "NO_DECISION_SENTINEL"):
        m = re.search(rf"pub const {name}: u64 = (0x[0-9a-fA-F_]+);", text)
        found[name] = int(m.group(1).replace("_", ""), 16) if m else None
    anchors = {a["va"]: a["text"] for a in record["anchors"]}
    limit = int(anchors.get("0x368cc5c", "cmp rax, 0x0").split(", ")[1], 16)
    base = int(anchors.get("0x368c5e1", "movabs r12, 0x0").split(", ")[1], 16)
    sentinel = base + (1 if anchors.get("0x368c5ef") == "lea r13, [r12 + 1]" else 0)
    errors = []
    if found["OUTSTANDING_VOTE_LIMIT"] != limit:
        errors.append(f"OUTSTANDING_VOTE_LIMIT {found['OUTSTANDING_VOTE_LIMIT']} != {limit:#x}")
    if found["NO_DECISION_SENTINEL"] != sentinel:
        errors.append(f"NO_DECISION_SENTINEL {found['NO_DECISION_SENTINEL']} != {sentinel:#x}")
    return {k: f"{v:#x}" for k, v in found.items() if v is not None}, errors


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
    record["rust_constants"], rust_errors = rust_constants(record)
    errors += rust_errors
    record = {"target": {"path": TARGET, "sha256": SHA256, "size": SIZE}, **record}

    for name, va, byte, witness in CONTROLS:
        _, bad = derive(Image(data, {va: byte}), rows)
        if not any(f"{witness:#x}" in e for e in bad):
            errors.append(f"control '{name}' ({va:#x} -> {byte:#04x}) was not rejected at {witness:#x}")
    stale = dict(record)
    stale["anchors"] = record["anchors"][:-1]

    path = HERE / "records.json"
    rendered = json.dumps(record, indent=1) + "\n"
    if args.write:
        path.write_text(rendered)
    elif path.read_text() != rendered:
        errors.append("records.json differs from the re-derived record")
    if json.dumps(stale, indent=1) + "\n" == rendered:
        errors.append("control failed: a dropped anchor matched")

    print(f"FDE ranges: {len(record['fde'])}; anchors: {len(record['anchors'])}/{len(ANCHORS)}; "
          f"RIP targets: {len(record['rip_targets'])}; Locations: {len(record['locations'])}")
    for loc, v in record["locations"].items():
        print(f"  Location {loc}: {v['path']}:{v['line']}:{v['col']}")
    for slot, v in record["got"].items():
        print(f"  slot {slot}: {v}")
    for target, v in record["census"].items():
        print(f"  census {target}: " + "; ".join(f"{k}={v[k]}" for k in v))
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
