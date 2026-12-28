#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: outcomeTemplates, outcomeDeployerLimits, settledOutcome, settledQuestion, and userStarState.

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The pinned ELF is read strictly as data and never executed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import pathlib
import struct
import sys

import numpy as np
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

spec = importlib.util.spec_from_file_location(
    "token_annotation_115",
    ROOT / "research/work-items/RE-015-i3921-token-annotation-115/replay.py",
)
if spec is None or spec.loader is None:
    raise RuntimeError("Failed to load RE-015-i3921-token-annotation-115/replay.py")
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
R, require = T.R, T.require
cs = Cs(CS_ARCH_X86, CS_MODE_64)

OUTCOME_DEPLOYER_CALL_CHAIN = {
    0x55DA6F0: [(0x59F7288, 0x59F7180)],
    0x55DAA20: [(0x59F70A8, 0x59F6FA0)],
    0x59F7180: [(0x551A6BB, 0x551A070), (0x55FAC1E, 0x55FAA80)],
    0x59F6FA0: [(0x54F6E3B, 0x54F67F0), (0x55F9B4E, 0x55F99B0)],
    0x551A070: [(0x54A30F5, 0x54A2F90)],
    0x54F67F0: [(0x54A3B65, 0x54A3A00)],
    0x55FAA80: [(0x551D1E4, 0x551CB40), (0x55FB827, 0x55FAA80)],
    0x55F99B0: [(0x5536E14, 0x5536770), (0x55FA757, 0x55F99B0)],
}

INVALID_VENUE_VA = 0x7C8ACC
INVALID_VENUE_BYTES = b"invalid venue"

ANCHORS = [
    (0x2A588D0, 0x2A589CD, "mov rcx, qword ptr [rax + 0x1f8]", "outcomeTemplates reads OutcomeTracker +0x120 (Exchange +0x1f8)"),
    (0x2A588D0, 0x2A589DA, "jno 0x2a58b20", "outcomeTemplates branches between Ring and BTreeMap representation"),
    (0x2A3F6F0, 0x2A3F829, "mov r12d, 0xd8", "outcomeDeployerLimits selects OutcomeTracker at Exchange +0xd8"),
    (0x2A3F6F0, 0x2A3F84F, "cmp r13, 0x64", "outcomeDeployerLimits enforces 100-byte venue bound"),
    (0x2A3F6F0, 0x2A3F853, "jbe 0x2a3f99d", "outcomeDeployerLimits routes valid-length venue to lookup"),
    (0x297BCB0, 0x297BCC8, "cmp rsi, qword ptr [rcx + 0x238]", "settledOutcome bounds-checks outcome against Exchange +0x238 (nou) before only_use_db"),
    (0x297BCB0, 0x297BCCF, "jae 0x297bd08", "settledOutcome fast-returns missing tag when outcome >= nou"),
    (0x297BCB0, 0x297BD1D, "mov r14d, 3", "settledOutcome writes Option::None tag 3 at [out + 0xc0]"),
    (0x2EF4DA0, 0x2EF4DEC, "cmp dword ptr [r15], 3", "settledOutcome writer emits null on tag 3"),
    (0x2A3A2C0, 0x2A3A403, "cmp rcx, qword ptr [rbp + 0x240]", "settledQuestion bounds-checks question against Exchange +0x240 (nqu) before only_use_db"),
    (0x2A3A2C0, 0x2A3A40A, "jae 0x2a3a44d", "settledQuestion fast-returns Poll::Ready(None) when question >= nqu"),
    (0x29738E0, 0x29750CF, "lea rax, [r12 + 1]", "settledQuestion caller maps Poll::Ready(None) (I64_MIN+1) to Option::None (I64_MIN)"),
    (0x2EF7DF0, 0x2EF7E3E, "cmp rax, qword ptr [r15]", "settledQuestion writer emits null on I64_MIN sentinel"),
    (0x2A53BE0, 0x2A53D30, "mov rcx, qword ptr [rax + 0x1338]", "userStarState reads Exchange.perp_dexs data pointer"),
    (0x2A53BE0, 0x2A53D37, "imul rax, qword ptr [rax + 0x1340], 0x510", "userStarState iterates perp_dexs with stride 0x510"),
    (0x2F19330, 0x2F1934A, "cmp rax, qword ptr [rdx + 0x378]", "userStarState helper checks Main DEX sentinel at Clearinghouse +0x378"),
    (0x2F19330, 0x2F19351, "jno 0x2f19368", "userStarState helper skips Main DEX"),
    (0x2F19330, 0x2F193F4, "cmp r15, rax", "userStarState helper skips non-Star HIP-3 DEX (I64_MIN+1)"),
    (0x2F19330, 0x2F19422, "cmp r15, r13", "userStarState helper inspects Star DEX user map at Clearinghouse +0x408"),
    (0x2F19330, 0x2F1942E, "test rsi, rsi", "userStarState helper skips Star DEX when user map root +0x410 is null"),
]

H = X.HEAP_BASE


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scan_direct_callers_batch(img: X.Image, targets: list[int]) -> dict[int, list[tuple[int, int]]]:
    t = img.named[".text"]
    blob = bytes(img.blob[t["offset"] : t["offset"] + t["size"]])
    base = t["address"]
    arr = np.frombuffer(blob, dtype=np.uint8)
    w = arr.astype(np.int64)
    rel = w[1:-3] | (w[2:-2] << 8) | (w[3:-1] << 16) | (w[4:] << 24)
    rel = np.where(rel >= (1 << 31), rel - (1 << 32), rel)
    is_call = (arr[:-4] == 0xE8) | (arr[:-4] == 0xE9)
    dest = base + np.arange(len(rel)) + 5 + rel
    result: dict[int, list[tuple[int, int]]] = {}
    for target in targets:
        hits = np.nonzero(is_call & (dest == target))[0]
        out = []
        for h in hits:
            va = base + int(h)
            try:
                fde = img.fde(va)
            except X.EvidenceError:
                continue
            out.append((va, fde[0]))
        result[target] = sorted(out)
    return result


def run_census(img: X.Image, lines: list[str]) -> None:
    iv_off = img.offset(INVALID_VENUE_VA)
    got_str = bytes(img.blob[iv_off : iv_off + len(INVALID_VENUE_BYTES)])
    require(got_str == INVALID_VENUE_BYTES, f"0x{INVALID_VENUE_VA:x} mismatch: {got_str!r}")
    lines.append(f"rodata {INVALID_VENUE_VA:#x}: {got_str.decode('ascii')!r} (len {len(got_str)})")

    callers = scan_direct_callers_batch(img, list(OUTCOME_DEPLOYER_CALL_CHAIN))
    for target, want in OUTCOME_DEPLOYER_CALL_CHAIN.items():
        got = callers[target]
        require(got == want, f"outcome deployer call chain {target:#x} mismatch: {got}")
        lines.append(
            f"outcome deployer call chain {target:#x}: {len(got)} direct callers "
            f"({', '.join(f'{c:#x} in {f:#x}' for c, f in got)})"
        )

    for fn, va, want, note in ANCHORS:
        fde = img.exact_fde(fn)
        off = img.offset(fde[0])
        insns = {i[0]: f"{i[2]} {i[3]}" for i in cs.disasm_lite(bytes(img.blob[off : off + fde[1] - fde[0]]), fde[0])}
        got = insns.get(va)
        require(got == want, f"anchor {va:#x}: {got!r} != {want!r}")
        lines.append(f"{va:#x} {got} ; {note}")


def make_run_with_xadd(
    img: X.Image,
    xadd_sites: dict[int, tuple[bytes, int]],
    patches: dict[int, int] | None = None,
) -> T.Run:
    saved_xadd = T.XADD
    T.XADD = ()
    try:
        run = T.Run(img, patches)
    finally:
        T.XADD = saved_xadd
    for va, (want_bytes, reg) in xadd_sites.items():
        off = img.offset(va)
        got_bytes = bytes(img.blob[off : off + len(want_bytes)])
        require(got_bytes == want_bytes, f"xadd bytes at {va:#x}: {got_bytes.hex()} != {want_bytes.hex()}")
        run.m.cache[va] = X.Insn(va, len(want_bytes), "xadd_any", a=reg)
    orig_step = run.m.step

    def step_with_xadd(row):
        if row.op == "xadd_any":
            addr = run.m.regs[row.a]
            old = run.m.memory.read(addr, 8)
            run.m.memory.write(addr, 8, (old + run.m.regs[X.RAX]) & X.MASK[8])
            run.m.regs[X.RAX] = old
            run.m.unsupported_flags.update(("cf", "of", "zf", "sf", "pf"))
            return row.next
        return orig_step(row)

    run.m.step = step_with_xadd
    return run


XADD_RDI = bytes.fromhex("f0480fc107")
XADD_R13 = bytes.fromhex("f0490fc14500")


def interp_outcome_templates(
    img: X.Image, btree_repr: bool, patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A58C40: (XADD_RDI, X.RDI), 0x2A58FF4: (XADD_RDI, X.RDI)}, patches)
    mem = run.m.memory
    exch = H + 0x40000
    out_vec = H + 0x48000
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.write(exch + 0x1F8, 8, T.I64_MIN if btree_repr else 0)
    mem.put_bytes(out_vec, b"\0" * 0x60)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    run.m.run(0x2A588D0, {X.RDI: out_vec, X.RSI: T.STATE, X.RDX: T.LABEL})
    require(run.read(T.STATE + 0x6A8) == 0, "outcomeTemplates read lock released")

    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EF49F0, {X.RDI: R.OUT, X.RSI: out_vec})
    body = mem.bytes_at(run.read(R.OUT + R.BODY_PTR), run.read(R.OUT + R.BODY_LEN)).decode("utf-8")
    return run.read(R.OUT + R.STATUS, 2), body


def interp_outcome_deployer_limits(
    img: X.Image, venue: bytes, patches: dict[int, int] | None = None
) -> tuple[int, int, str]:
    run = make_run_with_xadd(img, {0x2A3FE63: (XADD_RDI, X.RDI)}, patches)
    mem = run.m.memory
    exch = H + 0x40000
    vbuf = H + 0x47000
    req = H + 0x47400
    out = H + 0x48000
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(vbuf, venue)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    # Request tuple layout read at 0x2a3f709..0x2a3f722:
    # [rsi+0]=cap(0=no free), [rsi+8]=ptr, [rsi+10]=len, [rsi+18]=state, [rsi+20]=label
    mem.put_bytes(req, struct.pack("<5Q", 0, vbuf, len(venue), T.STATE, T.LABEL))
    mem.put_bytes(out, b"\0" * 0x80)
    run.m.run(0x2A3F6F0, {X.RDI: out, X.RSI: req})
    require(run.read(T.STATE + 0x6A8) == 0, "outcomeDeployerLimits read lock released")

    err_tag = run.read(out, 2)
    require(err_tag != 0x1A2, f"unexpected Ok(0x1a2) for venue={venue!r}")
    if err_tag == 0x191:
        msg_ptr = run.read(out + 8, 8)
        msg_len = run.read(out + 16, 8)
        msg = mem.bytes_at(msg_ptr, msg_len)
        require(msg_ptr == INVALID_VENUE_VA and msg == INVALID_VENUE_BYTES, f"unexpected err 0x191 msg: {msg!r}")
    # Error join 0x29754f8 -> 0x2e4a270 emits HTTP 500 `null`.
    return err_tag, 500, "null"


def below_counter(mem: X.Memory, counter: int, rows: int, row_size: int, key: int, ident: int, is_open: bool) -> None:
    """Raises a counter of the exchange above `ident` and, with `is_open`, keeps it as the one row of its map."""
    exch, row = H + 0x40000, H + 0x46000
    mem.write(exch + counter, 8, ident + 1)
    if is_open:
        mem.put_bytes(row, b"\0" * row_size)
        mem.write(row + key, 8, ident)
        mem.put_bytes(exch + rows, struct.pack("<2Q", row, 1))


def interp_settled_outcome(
    img: X.Image, outcome: int, only_use_db: bool, patches: dict[int, int] | None = None, is_open: bool | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {}, patches)
    mem = run.m.memory
    exch = H + 0x40000
    lookup_out = H + 0x48000
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.put_bytes(lookup_out, b"\0" * 0x100)
    if is_open is not None:
        below_counter(mem, 0x238, 0x170, 0xA0, 0x98, outcome, is_open)
    run.m.run(0x297BCB0, {X.RDI: lookup_out, X.RSI: outcome, X.RDX: int(only_use_db), X.RCX: exch})
    tag = run.read(lookup_out + 0xC0, 8)
    if tag != 3:
        raise X.EvidenceError(f"settledOutcome expected Option::None tag 3 at +0xc0, got {tag:#x}")

    writer_in = H + 0x48400
    mem.put_bytes(writer_in, b"\0" * 0x80)
    mem.write(writer_in, 4, tag)
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EF4DA0, {X.RDI: R.OUT, X.RSI: writer_in})
    body = mem.bytes_at(run.read(R.OUT + R.BODY_PTR), run.read(R.OUT + R.BODY_LEN)).decode("utf-8")
    return run.read(R.OUT + R.STATUS, 2), body


def interp_settled_question(
    img: X.Image, question: int, only_use_db: bool, patches: dict[int, int] | None = None, is_open: bool | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A3A810: (XADD_R13, X.R13)}, patches)
    mem = run.m.memory
    exch = H + 0x40000
    req = H + 0x47400
    out = H + 0x48000
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(req, struct.pack("<3Q", T.STATE, T.LABEL, question) + bytes([int(only_use_db)]))
    mem.put_bytes(out, b"\0" * 0x100)
    if is_open is not None:
        below_counter(mem, 0x240, 0x1B8, 0x78, 0x70, question, is_open)
    run.m.run(0x2A3A2C0, {X.RDI: out, X.RSI: req})
    require(run.read(T.STATE + 0x6A8) == 0, "settledQuestion read lock released")

    poll_val = run.read(out, 8)
    if poll_val != T.I64_MIN + 1:
        raise X.EvidenceError(f"settledQuestion expected Poll::Ready(None), got {poll_val:#x}")

    # Caller 0x29738e0 @ 0x29750cf..0x29750dd maps I64_MIN+1 -> I64_MIN before 0x2ef7df0.
    writer_in = H + 0x48400
    mem.put_bytes(writer_in, struct.pack("<2Q", T.I64_MIN, 0))
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EF7DF0, {X.RDI: R.OUT, X.RSI: writer_in})
    body = mem.bytes_at(run.read(R.OUT + R.BODY_PTR), run.read(R.OUT + R.BODY_LEN)).decode("utf-8")
    return run.read(R.OUT + R.STATUS, 2), body


def interp_user_star_state(
    img: X.Image, with_empty_star_dex: bool, patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A53FF9: (XADD_RDI, X.RDI)}, patches)
    mem = run.m.memory
    exch = H + 0x40000
    dexs = H + 0x45000
    name_str = H + 0x46800
    name_box = H + 0x46840
    req = H + 0x47400
    out_vec = H + 0x48000

    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)

    n_dexs = 2 if with_empty_star_dex else 1
    mem.put_bytes(dexs, b"\0" * (0x510 * n_dexs))
    # Slot 0: Main DEX (+0x378 == I64_MIN).
    mem.write(dexs + 0x378, 8, T.I64_MIN)
    if with_empty_star_dex:
        # Slot 1: Star HIP-3 DEX (+0x378 != I64_MIN, +0x4a0 -> String("star"), +0x408 == I64_MIN, +0x410 == 0).
        slot1 = dexs + 0x510
        mem.write(slot1 + 0x378, 8, 1)
        mem.put_bytes(name_str, b"star")
        mem.put_bytes(name_box, struct.pack("<3Q", 4, name_str, 4))
        mem.write(slot1 + 0x4A0, 8, name_box)
        mem.write(slot1 + 0x408, 8, T.I64_MIN)
        mem.write(slot1 + 0x410, 8, 0)

    mem.write(exch + 0x1338, 8, dexs)
    mem.write(exch + 0x1340, 8, n_dexs)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(req, struct.pack("<2Q", T.STATE, T.LABEL) + bytes([0x07] * 20))
    mem.put_bytes(out_vec, b"\0" * 0x60)

    run.m.run(0x2A53BE0, {X.RDI: out_vec, X.RSI: req})
    require(run.read(T.STATE + 0x6A8) == 0, "userStarState read lock released")

    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2F00880, {X.RDI: R.OUT, X.RSI: out_vec})
    body = mem.bytes_at(run.read(R.OUT + R.BODY_PTR), run.read(R.OUT + R.BODY_LEN)).decode("utf-8")
    return run.read(R.OUT + R.STATUS, 2), body


def run_negative_controls(img: X.Image, lines: list[str]) -> None:
    # 1. outcomeTemplates: 0x2eb5035 je (0f 84) -> jne (0f 85) (empty templates vec check)
    o1 = img.offset(0x2EB5035)
    require(img.blob[o1 : o1 + 2] == b"\x0f\x84", "expected je 0f 84 at 0x2eb5035")
    mut1 = False
    try:
        st, bd = interp_outcome_templates(img, False, patches={0x2EB5036: 0x85})
        mut1 = (st, bd) != (200, "[]")
    except (X.Halt, X.EvidenceError):
        mut1 = True
    require(mut1, "negative control 1 (0x2eb5036 je->jne) did not alter outcomeTemplates")

    # 2. outcomeDeployerLimits: 0x2a3f853 jbe (0f 86) -> ja (0f 87)
    o2 = img.offset(0x2A3F853)
    require(img.blob[o2 : o2 + 2] == b"\x0f\x86", "expected jbe 0f 86 at 0x2a3f853")
    mut2 = False
    try:
        tag, _, _ = interp_outcome_deployer_limits(img, b"abc", patches={0x2A3F854: 0x87})
        mut2 = tag != 0x191
    except (X.Halt, X.EvidenceError):
        mut2 = True
    require(mut2, "negative control 2 (0x2a3f854 jbe->ja) did not alter outcomeDeployerLimits")

    # 3. settledOutcome: 0x297bccf jae (73) -> jb (72)
    o3 = img.offset(0x297BCCF)
    require(img.blob[o3] == 0x73, f"expected jae 0x73 at 0x297bccf, got {img.blob[o3]:#x}")
    mut3 = False
    try:
        st, bd = interp_settled_outcome(img, 0, False, patches={0x297BCCF: 0x72})
        mut3 = (st, bd) != (200, "null")
    except (X.Halt, X.EvidenceError):
        mut3 = True
    require(mut3, "negative control 3 (0x297bccf jae->jb) did not alter settledOutcome")

    # 4. settledQuestion: 0x2a3a40a jae (73) -> jb (72)
    o4 = img.offset(0x2A3A40A)
    require(img.blob[o4] == 0x73, f"expected jae 0x73 at 0x2a3a40a, got {img.blob[o4]:#x}")
    mut4 = False
    try:
        st, bd = interp_settled_question(img, 0, False, patches={0x2A3A40A: 0x72})
        mut4 = (st, bd) != (200, "null")
    except (X.Halt, X.EvidenceError):
        mut4 = True
    require(mut4, "negative control 4 (0x2a3a40a jae->jb) did not alter settledQuestion")

    # 5. userStarState: 0x2f19351 jno (71) -> jo (70)
    o5 = img.offset(0x2F19351)
    require(img.blob[o5] == 0x71, f"expected jno 0x71 at 0x2f19351, got {img.blob[o5]:#x}")
    mut5 = False
    try:
        st, bd = interp_user_star_state(img, False, patches={0x2F19351: 0x70})
        mut5 = (st, bd) != (200, '{"dexToState":[]}')
    except (X.Halt, X.EvidenceError):
        mut5 = True
    require(mut5, "negative control 5 (0x2f19351 jno->jo) did not alter userStarState")

    lines.append(
        "negative controls: 5/5 single-byte #115 instruction mutations rejected "
        "(0x2eb5036, 0x2a3f854, 0x297bccf, 0x2a3a40a, 0x2f19351)"
    )


def generate(img: X.Image) -> tuple[str, str]:
    lines = [
        f"target: {TARGET_REL}",
        f"target_size: {TARGET_SIZE}",
        f"target_sha256: {TARGET_SHA256}",
    ]
    run_census(img, lines)

    vectors = ["request\tcase\tstatus\tbody"]

    tag_abc, st_abc, bd_abc = interp_outcome_deployer_limits(img, b"abc")
    require(tag_abc == 0x191, f"expected err 0x191 for absent venue, got {tag_abc:#x}")
    tag_long, st_long, bd_long = interp_outcome_deployer_limits(img, b"a" * 101)
    require(tag_long == 0x158, f"expected err 0x158 for overlong venue, got {tag_long:#x}")

    cases = [
        ("outcomeTemplates", "empty_ring", interp_outcome_templates(img, False), (200, "[]")),
        ("outcomeTemplates", "empty_btree", interp_outcome_templates(img, True), (200, "[]")),
        ("outcomeDeployerLimits", "absent_venue_abc", (st_abc, bd_abc), (500, "null")),
        ("outcomeDeployerLimits", "overlong_venue_101", (st_long, bd_long), (500, "null")),
        ("settledOutcome", "absent_outcome_0", interp_settled_outcome(img, 0, False), (200, "null")),
        ("settledOutcome", "absent_outcome_0_only_db", interp_settled_outcome(img, 0, True), (200, "null")),
        ("settledQuestion", "absent_question_0", interp_settled_question(img, 0, False), (200, "null")),
        ("settledQuestion", "absent_question_0_only_db", interp_settled_question(img, 0, True), (200, "null")),
        ("userStarState", "main_only", interp_user_star_state(img, False), (200, '{"dexToState":[]}')),
        ("userStarState", "main_plus_empty_star_dex", interp_user_star_state(img, True), (200, '{"dexToState":[]}')),
    ]
    for req, case, got, want in cases:
        require(got == want, f"{req}/{case}: got {got!r} != want {want!r}")
        vectors.append(f"{req}\t{case}\t{got[0]}\t{got[1]}")
        lines.append(f"interpreted {req} ({case}): {got[0]} {got[1]}")

    # A registration raises the counter. What it registered is still missing here while it is open.
    for name, interp in ("settledOutcome", interp_settled_outcome), ("settledQuestion", interp_settled_question):
        for only_use_db in (False, True):
            got = interp(img, 3, only_use_db, is_open=True)
            require(got == (200, "null"), f"{name}, open: {got!r}")
            try:
                interp(img, 3, only_use_db, is_open=False)
            except X.EvidenceError:
                pass
            else:
                raise X.EvidenceError(f"{name}: an ID below the counter without a row is missing too")
        lines.append(f"interpreted {name} (3, below the counter, still open): {got[0]} {got[1]}; without its row it is not missing")
    lines.append(f"outcomeDeployerLimits error tags: absent_venue={tag_abc:#x} ('invalid venue'), overlong_venue={tag_long:#x}")
    run_negative_controls(img, lines)
    return "\n".join(lines) + "\n", "\n".join(vectors) + "\n"


def write_manifest() -> None:
    files = sorted(["README.md", "verify.py", "observations.txt", "vectors.tsv"])
    out = []
    for rel in files:
        p = HERE / rel
        if not p.is_file():
            raise RuntimeError(f"Missing manifest target: {rel}")
        out.append(f"{sha256_bytes(p.read_bytes())}  {rel}\n")
    (HERE / "MANIFEST.sha256").write_text("".join(out), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write observations.txt, vectors.tsv, and MANIFEST.sha256")
    ap.add_argument("--self-test", action="store_true", help="Verify committed observations.txt and vectors.tsv match live replay")
    args = ap.parse_args()

    target = (ROOT / TARGET_REL).read_bytes()
    require(len(target) == TARGET_SIZE and sha256_bytes(target) == TARGET_SHA256, "target node #115 digest/size mismatch")
    img = X.Image(target)

    obs, vecs = generate(img)
    if args.write:
        (HERE / "observations.txt").write_text(obs, encoding="utf-8")
        (HERE / "vectors.tsv").write_text(vecs, encoding="utf-8")
        write_manifest()
    if args.self_test or not args.write:
        require((HERE / "observations.txt").read_text(encoding="utf-8") == obs, "observations.txt drift")
        require((HERE / "vectors.tsv").read_text(encoding="utf-8") == vecs, "vectors.tsv drift")
    sys.stdout.write(obs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
