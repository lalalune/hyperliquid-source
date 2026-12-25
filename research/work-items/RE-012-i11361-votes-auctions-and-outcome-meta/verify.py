#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: votes, outcomeMeta, perpDeployAuctionStatus, spotPairDeployAuctionStatus, and spotDeployState.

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

AUCTION_CTOR_SLOT = 0x64E6B68
AUCTION_CTOR_VA = 0x3BE5A00
AUCTION_CTOR_CALLERS = [
    (0x28D31C8, 0x28CD7A0),
    (0x5392296, 0x538CD30),
    (0x539D0B6, 0x5397B50),
]

FS_EXCHANGE_WRITERS = [
    (0x28CD7A0, 0x28CEBC0),
    (0x538CD30, 0x538E164),
    (0x5397B50, 0x5398F84),
]

FS_DESER_WRITERS = [
    (0x1866630, 0x18672DA),
    (0x2FEDF20, 0x2FEEBCA),
    (0x483AE60, 0x483BC27),
]

ANCHORS = [
    (0x2A3B6A0, 0x2A3B7E6, "mov rcx, qword ptr [rax + 0x1a28]", "votes reads Exchange +0x1a28 governance map"),
    (0x2A3B6A0, 0x2A3B7F3, "jno 0x2a3b95d", "votes branches between Ring and BTreeMap representation"),
    (0x2B91DB0, 0x2B91F31, "movsd xmm0, qword ptr [r14 + 0x248]", "OutcomeTracker::outcome_meta reads fs at Exchange +0x248"),
    (0x2B91DB0, 0x2B91F52, "movsd qword ptr [rbx + 0x48], xmm0", "OutcomeTracker::outcome_meta stores fee_scale at OutcomeMeta +0x48"),
    (0x2F16A00, 0x2F16ACF, "cmp r12, r15", "outcomeMeta writer compares ordered fee_scale against +0.0 sentinel"),
    (0x2F16A00, 0x2F16AD2, "je 0x2f16afd", "outcomeMeta writer omits feeScale when fee_scale is +0.0"),
    (0x1866630, 0x18667B4, "xorpd xmm0, xmm0", "OutcomeTracker deserializer defaults absent fs to +0.0"),
    (0x1866630, 0x18667B8, "movsd qword ptr [rsp + 0x100], xmm0", "OutcomeTracker deserializer stores default +0.0 fs"),
    (0x2A56B40, 0x2A56C75, "mov esi, 0x45f0", "spotPairDeployAuctionStatus selects Exchange +0x45f0"),
    (0x2A56B40, 0x2A56C7A, "cmp dword ptr [rax + rsi], 2", "spotPairDeployAuctionStatus checks Option::None tag 2"),
    (0x2A56B40, 0x2A56C7E, "je 0x2a56dbe", "spotPairDeployAuctionStatus fast-returns None on tag 2"),
    (0x2A56B40, 0x2A56DAF, "mov esi, 0x45b0", "perpDeployAuctionStatus selects Exchange +0x45b0"),
    (0x2A56B40, 0x2A56DB4, "cmp dword ptr [rax + rsi], 2", "perpDeployAuctionStatus checks Option::None tag 2"),
    (0x2A56B40, 0x2A56DB8, "jne 0x2a56c84", "perpDeployAuctionStatus formats auction only when tag != 2"),
    (0x2EFFC50, 0x2EFFC9C, "cmp dword ptr [r15], 2", "deploy auction writer emits null on tag 2"),
    (0x2A5B8C0, 0x2A5BAA5, "cmp dword ptr [r13 + 0x4570], 2", "spotDeployState checks register_token_gas_auction Option::None tag 2"),
    (0x2A5B8C0, 0x2A5BAB4, "je 0x2a5bb04", "spotDeployState skips auction formatting when tag == 2"),
    (0x2379DC0, 0x2379E60, "cmp byte ptr [rax + r14 - 1], 0", "spotDeployState skips tokens without a deployer"),
    (0x2379DC0, 0x2379E9C, "jne 0x2379e20", "spotDeployState skips tokens deployed by another address"),
]

H = X.HEAP_BASE
XADD_RDI = bytes.fromhex("f0480fc107")
XADD_R12 = bytes.fromhex("f0490fc10424")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scan_indirect_slot_callers(img: X.Image, slot: int) -> list[tuple[int, int]]:
    t = img.named[".text"]
    blob = bytes(img.blob[t["offset"] : t["offset"] + t["size"]])
    base = t["address"]
    arr = np.frombuffer(blob, dtype=np.uint8)
    w = arr.astype(np.int64)
    disp = w[2:-3] | (w[3:-2] << 8) | (w[4:-1] << 16) | (w[5:] << 24)
    disp = np.where(disp >= (1 << 31), disp - (1 << 32), disp)
    is_call_ind = (arr[:-5] == 0xFF) & (arr[1:-4] == 0x15)
    dest = base + np.arange(len(disp)) + 6 + disp
    hits = np.nonzero(is_call_ind & (dest == slot))[0]
    out = []
    for h in hits:
        va = base + int(h)
        try:
            fde = img.fde(va)
        except X.EvidenceError:
            continue
        out.append((va, fde[0]))
    return sorted(out)


def scan_movsd_stores(img: X.Image, disp: int) -> list[tuple[int, int]]:
    t = img.named[".text"]
    blob = bytes(img.blob[t["offset"] : t["offset"] + t["size"]])
    base = t["address"]
    pat = struct.pack("<i", disp)
    needle = f"+ {disp:#x}]"
    seen: set[int] = set()
    hits: list[tuple[int, int]] = []
    pos = 0
    while True:
        idx = blob.find(pat, pos)
        if idx < 0:
            break
        pos = idx + 1
        try:
            fde = img.fde(base + idx)
        except X.EvidenceError:
            continue
        if fde[0] in seen:
            continue
        seen.add(fde[0])
        off = img.offset(fde[0])
        for iva, _, op, args in cs.disasm_lite(bytes(img.blob[off : off + fde[1] - fde[0]]), fde[0]):
            if op == "movsd" and args.split(",")[0].endswith(needle) and "rsp" not in args:
                hits.append((fde[0], iva))
    return sorted(hits)


def run_census(img: X.Image, lines: list[str]) -> None:
    rel = img.relative()
    ctor = rel.get(AUCTION_CTOR_SLOT)
    require(ctor == AUCTION_CTOR_VA, f"rel[{AUCTION_CTOR_SLOT:#x}] = {ctor!r} != {AUCTION_CTOR_VA:#x}")
    callers = scan_indirect_slot_callers(img, AUCTION_CTOR_SLOT)
    require(callers == AUCTION_CTOR_CALLERS, f"auction ctor callers mismatch: {callers}")
    lines.append(
        f"gas auction constructor rel[{AUCTION_CTOR_SLOT:#x}]={AUCTION_CTOR_VA:#x}: "
        f"{len(callers)} indirect callers ({', '.join(f'{c:#x} in {f:#x}' for c, f in callers)})"
    )

    fs_ex = scan_movsd_stores(img, 0x248)
    require(fs_ex == FS_EXCHANGE_WRITERS, f"Exchange +0x248 movsd writers mismatch: {fs_ex}")
    lines.append(
        f"OutcomeTracker.fs Exchange +0x248 movsd writers: {len(fs_ex)} "
        f"({', '.join(f'{f:#x} @ {v:#x}' for f, v in fs_ex)})"
    )

    fs_deser = scan_movsd_stores(img, 0x170)
    require(fs_deser == FS_DESER_WRITERS, f"OutcomeTracker +0x170 movsd writers mismatch: {fs_deser}")
    lines.append(
        f"OutcomeTracker.fs struct +0x170 movsd writers: {len(fs_deser)} deserializers "
        f"({', '.join(f'{f:#x} @ {v:#x}' for f, v in fs_deser)})"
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


def read_reply(run: T.Run) -> tuple[int, str]:
    status = run.read(R.OUT + R.STATUS, 2)
    body = run.m.memory.bytes_at(run.read(R.OUT + R.BODY_PTR), run.read(R.OUT + R.BODY_LEN)).decode("utf-8")
    return status, body


def interp_votes(
    img: X.Image, btree_repr: bool, patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A3BA88: (XADD_RDI, X.RDI), 0x2A3BDC6: (XADD_RDI, X.RDI)}, patches)
    mem = run.m.memory
    exch, req, out = H + 0x40000, H + 0x47400, H + 0x48000
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.write(exch + 0x1A28, 8, T.I64_MIN if btree_repr else 0)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(req, struct.pack("<2Q", T.STATE, T.LABEL) + bytes([0x07] * 20))
    mem.put_bytes(out, b"\0" * 0x60)
    run.m.run(0x2A3B6A0, {X.RDI: out, X.RSI: req})
    require(run.read(T.STATE + 0x6A8) == 0, "votes read lock released")

    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EFCAA0, {X.RDI: R.OUT, X.RSI: out})
    return read_reply(run)


def interp_outcome_meta(
    img: X.Image, fee_scale: float, patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A38B5E: (XADD_RDI, X.RDI), 0x2A39056: (XADD_RDI, X.RDI)}, patches)
    mem = run.m.memory
    exch, out, arc = H + 0x40000, H + 0x48000, H + 0x48400
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(exch + 0x248, struct.pack("<d", fee_scale))
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(out, b"\0" * 0x80)
    run.m.run(0x2A389F0, {X.RDI: out, X.RSI: T.STATE, X.RDX: T.LABEL})
    require(run.read(T.STATE + 0x6A8) == 0, "outcomeMeta read lock released")

    mem.put_bytes(arc, struct.pack("<2Q", 1, 1) + mem.bytes_at(out, 0x50))
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EFECB0, {X.RDI: R.OUT, X.RSI: arc})
    return read_reply(run)


def interp_deploy_auction_status(
    img: X.Image, kind: int, exch_off: int, patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A56E18: (XADD_RDI, X.RDI), 0x2A56F80: (XADD_RDI, X.RDI)}, patches)
    mem = run.m.memory
    exch, req, out = H + 0x40000, H + 0x47400, H + 0x48000
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.write(exch + exch_off, 4, 2)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(req, struct.pack("<2Q", T.STATE, T.LABEL) + bytes([kind]))
    mem.put_bytes(out, b"\0" * 0x80)
    run.m.run(0x2A56B40, {X.RDI: out, X.RSI: req})
    require(run.read(T.STATE + 0x6A8) == 0, "deployAuctionStatus read lock released")

    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EFFC50, {X.RDI: R.OUT, X.RSI: out})
    return read_reply(run)


def interp_spot_deploy_state(
    img: X.Image, token_deployer: bytes | None, n_tokens: int, patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A5BEF4: (XADD_R12, X.R12)}, patches)
    mem = run.m.memory
    exch, toks, req, out = H + 0x40000, H + 0x45000, H + 0x47400, H + 0x48000
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.write(exch + 0x4570, 4, 2)
    if n_tokens:
        mem.put_bytes(toks, b"\0" * (0x158 * n_tokens))
        if token_deployer is not None:
            mem.write(toks + 0x142, 1, 1)
            mem.put_bytes(toks + 0x143, token_deployer)
        mem.write(exch + 0xB0, 8, toks)
        mem.write(exch + 0xB8, 8, n_tokens)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(req, struct.pack("<2Q", T.STATE, T.LABEL) + bytes([0x07] * 20))
    mem.put_bytes(out, b"\0" * 0x90)
    run.m.run(0x2A5B8C0, {X.RDI: out, X.RSI: req})
    require(run.read(T.STATE + 0x6A8) == 0, "spotDeployState read lock released")

    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EF89B0, {X.RDI: R.OUT, X.RSI: out})
    return read_reply(run)


def run_negative_controls(img: X.Image, lines: list[str]) -> None:
    # 1. votes: 0x2eafbc5 je (0f 84) -> jne (0f 85)
    o1 = img.offset(0x2EAFBC5)
    require(img.blob[o1 : o1 + 2] == b"\x0f\x84", "expected je 0f 84 at 0x2eafbc5")
    mut1 = False
    try:
        st, bd = interp_votes(img, False, patches={0x2EAFBC6: 0x85})
        mut1 = (st, bd) != (200, "[]")
    except (X.Halt, X.EvidenceError):
        mut1 = True
    require(mut1, "negative control 1 (0x2eafbc6 je->jne) did not alter votes")

    # 2. outcomeMeta: 0x2f16ad2 je (74) -> jne (75) (feeScale +0.0 omission)
    o2 = img.offset(0x2F16AD2)
    require(img.blob[o2] == 0x74, f"expected je 0x74 at 0x2f16ad2, got {img.blob[o2]:#x}")
    mut2 = False
    try:
        st, bd = interp_outcome_meta(img, 0.0, patches={0x2F16AD2: 0x75})
        mut2 = (st, bd) != (200, '{"outcomes":[],"questions":[],"deployers":[]}')
    except (X.Halt, X.EvidenceError):
        mut2 = True
    require(mut2, "negative control 2 (0x2f16ad2 je->jne) did not alter outcomeMeta")

    # 3. perpDeployAuctionStatus: 0x2a56db8 jne (0f 85) -> je (0f 84)
    o3 = img.offset(0x2A56DB8)
    require(img.blob[o3 : o3 + 2] == b"\x0f\x85", "expected jne 0f 85 at 0x2a56db8")
    mut3 = False
    try:
        st, bd = interp_deploy_auction_status(img, 0, 0x45B0, patches={0x2A56DB9: 0x84})
        mut3 = (st, bd) != (200, "null")
    except (X.Halt, X.EvidenceError):
        mut3 = True
    require(mut3, "negative control 3 (0x2a56db9 jne->je) did not alter perpDeployAuctionStatus")

    # 4. spotPairDeployAuctionStatus: 0x2a56c7e je (0f 84) -> jne (0f 85)
    o4 = img.offset(0x2A56C7E)
    require(img.blob[o4 : o4 + 2] == b"\x0f\x84", "expected je 0f 84 at 0x2a56c7e")
    mut4 = False
    try:
        st, bd = interp_deploy_auction_status(img, 2, 0x45F0, patches={0x2A56C7F: 0x85})
        mut4 = (st, bd) != (200, "null")
    except (X.Halt, X.EvidenceError):
        mut4 = True
    require(mut4, "negative control 4 (0x2a56c7f je->jne) did not alter spotPairDeployAuctionStatus")

    # 5. spotDeployState: 0x2a5bab4 je (74) -> jne (75)
    o5 = img.offset(0x2A5BAB4)
    require(img.blob[o5] == 0x74, f"expected je 0x74 at 0x2a5bab4, got {img.blob[o5]:#x}")
    mut5 = False
    try:
        st, bd = interp_spot_deploy_state(img, None, 0, patches={0x2A5BAB4: 0x75})
        mut5 = (st, bd) != (200, '{"states":[],"gasAuction":null}')
    except (X.Halt, X.EvidenceError):
        mut5 = True
    require(mut5, "negative control 5 (0x2a5bab4 je->jne) did not alter spotDeployState")

    lines.append(
        "negative controls: 5/5 single-byte #115 instruction mutations rejected "
        "(0x2eafbc6, 0x2f16ad2, 0x2a56db9, 0x2a56c7f, 0x2a5bab4)"
    )


def generate(img: X.Image) -> tuple[str, str]:
    lines = [
        f"target: {TARGET_REL}",
        f"target_size: {TARGET_SIZE}",
        f"target_sha256: {TARGET_SHA256}",
    ]
    run_census(img, lines)

    vectors = ["request\tcase\tstatus\tbody"]
    cases = [
        ("votes", "empty_ring", interp_votes(img, False), (200, "[]")),
        ("votes", "empty_btree", interp_votes(img, True), (200, "[]")),
        ("outcomeMeta", "untouched_default_fs_zero", interp_outcome_meta(img, 0.0), (200, '{"outcomes":[],"questions":[],"deployers":[]}')),
        ("outcomeMeta", "positive_control_fs_half", interp_outcome_meta(img, 0.5), (200, '{"outcomes":[],"questions":[],"deployers":[],"feeScale":"0.5"}')),
        ("perpDeployAuctionStatus", "absent_none", interp_deploy_auction_status(img, 0, 0x45B0), (200, "null")),
        ("spotPairDeployAuctionStatus", "absent_none", interp_deploy_auction_status(img, 2, 0x45F0), (200, "null")),
        ("spotDeployState", "no_tokens_no_auction", interp_spot_deploy_state(img, None, 0), (200, '{"states":[],"gasAuction":null}')),
        ("spotDeployState", "native_token_no_deployer", interp_spot_deploy_state(img, None, 1), (200, '{"states":[],"gasAuction":null}')),
        ("spotDeployState", "other_deployer_token", interp_spot_deploy_state(img, bytes([0x99] * 20), 1), (200, '{"states":[],"gasAuction":null}')),
    ]
    for req, case, got, want in cases:
        require(got == want, f"{req}/{case}: got {got!r} != want {want!r}")
        vectors.append(f"{req}\t{case}\t{got[0]}\t{got[1]}")
        lines.append(f"interpreted {req} ({case}): {got[0]} {got[1]}")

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
