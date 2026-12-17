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
SLOTS = {0x64E5AE8: SPECIAL, 0x64E4EF8: 0x3C479C0, 0x64E5B00: SETTLE}
SLOT_CALLS = {0x23F1861: 0x64E5AE8, 0x23F2029: 0x64E4EF8, 0x23F2089: 0x64E5B00, 0x23F25C2: COPY_SLOT}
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
    ({0x23F0C34: 0xB3}, "0x23f0c31 reads order +0xb3"),
    ({0x23F0D04: 0x58}, "0x23f0d00 stores s to frame 0x58"),
    ({0x23F149B: 0x15}, "0x23f1497 stages s at frame 0x715"),
    ({0x23F184E: 0x15}, "0x23f184a loads ebp from frame 0x715"),
    ({0x23F1F11: 0x35}, "0x23f1f0d stores the marker at fill +0x285"),
    ({0x23F1C1B: 0x75}, "0x23f1c1b je -> jne (pair order inverted)"),
    ({0x23F0DCE: 0x00}, "0x23f0dcd xor al, 0 (book half s instead of s ^ 1)"),
    ({0x22EFA86: 0x45}, "0x22efa85 cmove -> cmovne (record i takes users[1 - i])"),
    ({0x23F0B68: 0x99, 0x23F0B69: 0x01}, "0x23f0b67 jumps to 0x23f0d05, past the frame 0x50 store"),
    ({0x23F1E84: 0xB8}, "0x23f1e80 copies the fill body from frame 0xcb8"),
    ({0x23F1DB8: 0x00}, "0x23f1db7 builds the second record with edx = 0"),
]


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

    # Trace with the use va recorded on each step for rendering.
    def walk(va, loc):
        steps = fr.trace(va, loc)
        out, at = [], (va,)
        for s in steps:
            if s[0] == "def":
                out.append(render(s + (at,), f.by_va))
                at = s[2]
            else:
                out.append(render(s, f.by_va))
        return out

    rec = {}
    rec["fde"] = ["%#x" % lo, "%#x" % hi]
    rec["instructions"] = len(rows)
    rec["blocks"] = len(f.blocks)
    rec["tables"] = {"%#x" % j: ["%#x" % t for t in ts] for j, ts in sorted(tables.items())}
    rec["indirect_jumps"] = ["%#x" % v for v in f.indirect]
    rec["rsp_writers"] = ["%#x" % v for v in fr.rsp_writers]
    rec["wild_frame_writes"] = ["%#x" % v for v in fr.wild]
    rec["memcpy_calls"] = {"%#x" % va: ["%#x" % d, "%#x" % s, "%#x" % n] for va, (d, s, n) in sorted(fr.copies.items())}
    rec["chain"] = walk(STORE, ("reg", "rbp"))
    rec["fill_users"] = {"+0x100": walk(FIRST_READ, ("frame", FILL + 0x100, 20)),
                         "+0x228": walk(FIRST_READ, ("frame", FILL + 0x228, 20))}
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
                            "memory_writes": sum(1 for r in srows for op in r.operands
                                                 if op.type == X.X86_OP_MEM and op.access & capstone.CS_AC_WRITE),
                            "calls": sum(1 for r in srows if X.X86_GRP_CALL in r.groups)}
    rec["facts"] = ["%#x %s" % (va, text(disasm(md_text, blob, image, va))) for va, _ in FACTS]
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
    # capstone and the shared interpreter agree on every instruction boundary of the FDE.
    xs = x.decode_range(image, MATCH, EXTENTS[MATCH])
    rec = analyse(image)
    lo = image.offset(MATCH)
    _, rows = fl.decode(image.blob[lo:lo + EXTENTS[MATCH] - MATCH], MATCH)
    require([r.va for r in xs] == [r.address for r in rows], "decoder boundaries")
    rec["x86_115_boundaries_equal"] = True
    failed = check(rec)
    require(not failed, "claims: %r" % failed)
    controls = []
    for patch, label in CONTROLS:
        for va in patch:
            require(image.blob[image.offset(va)] != patch[va], "control byte %#x" % va)
        try:
            bad = check(analyse(image, patch))
        except (ValueError, KeyError, StopIteration) as error:
            bad = ["error: %s" % str(error)[:80]]
        require(bad, "control not detected: " + label)
        controls.append({"patch": {"%#x" % k: "%02x->%02x" % (image.blob[image.offset(k)], v) for k, v in patch.items()},
                         "label": label, "failed": bad})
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
        "%d instruction facts; controls %d/%d detected" % (len(rec["facts"]), len(controls), len(CONTROLS))]
    summary = "\n".join(lines) + "\n"
    if sys.argv[1:] == ["--write"]:
        (HERE / "records.json").write_text(out)
        (HERE / "validation.txt").write_text(summary)
    require((HERE / "records.json").read_text() == out, "records.json drift")
    require((HERE / "validation.txt").read_text() == summary, "validation.txt drift")
    print(summary, end="")


if __name__ == "__main__":
    main()
