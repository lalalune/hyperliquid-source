#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: perpsAtOpenInterestCap (Main), gossipPriorityAuctionStatus, and aqav2InterestHistory.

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

AUCTION_4450_FDES = [0x2A57250, 0x4DFE6D0, 0x5397B50, 0x54A9C70, 0x5575380]
AUCTION_4450_WRITERS = {0x5397B50: [0x539C244]}
AUCTION_38E0_FDES = [
    0x28CD7A0,
    0x2AF0660,
    0x2AF45F0,
    0x2AF7150,
    0x2BDF8F0,
    0x2C32660,
    0x2CBBBE0,
    0x2CC1120,
    0x538CD30,
    0x54B66B0,
    0x5575080,
    0x55EA030,
]
AUCTION_38E0_WRITERS = {0x28CD7A0: [0x28D1EA8], 0x538CD30: [0x5391424]}

OI_CAP_VOTE_SITES = {
    0x28CD7A0: (0x28D5CB0, 0x28D5CBD, 0x28D5CE1),
    0x538CD30: (0x5394D45, 0x5394D52, 0x5394D76),
    0x5397B50: (0x539FB65, 0x539FB72, 0x539FB96),
}

AQAV2_CALL_CHAIN = {
    0x4DA8390: [(0x55C152F, 0x55C1110), (0x55C199F, 0x55C1580)],
    0x4DA8E10: [(0x55C1537, 0x55C1110), (0x55C19A7, 0x55C1580)],
    0x55C1110: [(0x50D42AF, 0x50D3F40)],
    0x55C1580: [(0x50D389F, 0x50D3530)],
    0x50D3F40: [(0x54CB4EA, 0x54CAE80), (0x54CC21C, 0x54CBC70)],
    0x50D3530: [(0x54CAD1A, 0x54CA6B0), (0x54CC88C, 0x54CC2E0)],
    0x54CAE80: [(0x539200B, 0x538CD30), (0x5392018, 0x538CD30), (0x5392025, 0x538CD30), (0x5392032, 0x538CD30), (0x54CF27F, 0x54CF1B0)],
    0x54CA6B0: [(0x539CE2B, 0x5397B50), (0x539CE38, 0x5397B50), (0x539CE45, 0x5397B50), (0x539CE52, 0x5397B50), (0x54CF48F, 0x54CF3C0)],
    0x54CBC70: [(0x50A5309, 0x50A4F80)],
    0x54CC2E0: [(0x50A5739, 0x50A53B0)],
    0x54CF1B0: [(0x538D39D, 0x538CD30)],
    0x54CF3C0: [(0x53981BD, 0x5397B50)],
}

ANCHORS = [
    (0x447EDF0, 0x447F65B, "mov qword ptr [r14 + 0x3d0], 0", "Clearinghouse::new zeroes assets_at_oi_cap"),
    (0x44883F0, 0x4488408, "cmp rax, qword ptr [rdi + 0x378]", "is_asset_at_open_interest_cap checks Main sentinel"),
    (0x44883F0, 0x4488411, "mov rax, qword ptr [rbx + 0x3d0]", "Main reads assets_at_oi_cap BTreeSet root"),
    (0x2A57250, 0x2A57490, "cmp rax, qword ptr [rdx + 0x4450]", "gossipPriorityAuctionStatus checks Exchange +0x4450"),
    (0x2F003B0, 0x2F00404, "cmp r12, qword ptr [r15]", "gossipPriorityAuctionStatus writer checks Option::None"),
    (0x2A37270, 0x2A37390, "cmp rbx, qword ptr [r15 + 0xb8]", "aqav2InterestHistory bounds-checks token against spot_tokens.len"),
    (0x2A37270, 0x2A3785F, "mov r12, qword ptr [r15 + 0x398]", "aqav2InterestHistory reads Exchange +0x398 AQAv2 map"),
    (0x2EFBAD0, 0x2EFBB2F, "mov rax, qword ptr [r15]", "aqav2InterestHistory writer checks Option::None sentinel"),
]

H = X.HEAP_BASE


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scan_disp_fdes(img: X.Image, disp: int) -> tuple[list[int], dict[int, list[int]]]:
    t = img.named[".text"]
    blob = bytes(img.blob[t["offset"] : t["offset"] + t["size"]])
    base = t["address"]
    pat = struct.pack("<i", disp)
    seen: set[int] = set()
    fdes: list[int] = []
    writers: dict[int, list[int]] = {}
    pos = 0
    while True:
        idx = blob.find(pat, pos)
        if idx < 0:
            break
        pos = idx + 1
        va = base + idx
        try:
            fde = img.fde(va)
        except X.EvidenceError:
            continue
        if fde[0] in seen:
            continue
        seen.add(fde[0])
        off = img.offset(fde[0])
        insns = list(cs.disasm_lite(bytes(img.blob[off : off + fde[1] - fde[0]]), fde[0]))
        matched = False
        stores = []
        needle = f"+ {disp:#x}]"
        for iva, _, op, args in insns:
            if needle in args and "rsp" not in args:
                matched = True
                dst = args.split(",")[0]
                if op == "mov" and dst.endswith(needle):
                    stores.append(iva)
        if matched:
            fdes.append(fde[0])
            if stores:
                writers[fde[0]] = stores
    fdes.sort()
    return fdes, writers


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
    f4450, w4450 = scan_disp_fdes(img, 0x4450)
    require(f4450 == AUCTION_4450_FDES, f"+0x4450 FDEs mismatch: {[hex(x) for x in f4450]}")
    require(w4450 == AUCTION_4450_WRITERS, f"+0x4450 writers mismatch: {w4450}")
    lines.append(f"gossipPriorityAuction +0x4450 (LiveAux): {len(f4450)} referencing FDEs, {len(w4450)} writer (VoteGlobalAction 0x5397b50 @ 0x539c244)")

    f38e0, w38e0 = scan_disp_fdes(img, 0x38E0)
    require(f38e0 == AUCTION_38E0_FDES, f"+0x38e0 FDEs mismatch: {[hex(x) for x in f38e0]}")
    require(w38e0 == AUCTION_38E0_WRITERS, f"+0x38e0 writers mismatch: {w38e0}")
    lines.append(f"gossipPriorityAuction +0x38e0 (NoopAux): {len(f38e0)} referencing FDEs, {len(w38e0)} writers (VoteGlobalAction 0x28cd7a0 @ 0x28d1ea8, 0x538cd30 @ 0x5391424)")

    for fva, (cmp_va, add_va, store_va) in sorted(OI_CAP_VOTE_SITES.items()):
        fde = img.exact_fde(fva)
        off = img.offset(fde[0])
        insns = {i[0]: f"{i[2]} {i[3]}" for i in cs.disasm_lite(bytes(img.blob[off : off + fde[1] - fde[0]]), fde[0])}
        require("+ 0x378]" in insns.get(cmp_va, ""), f"missing +0x378 guard at {cmp_va:#x}")
        require("0x3d0" in insns.get(add_va, ""), f"missing +0x3d0 address at {add_va:#x}")
        require("movdqu" in insns.get(store_va, ""), f"missing BTreeSet replace store at {store_va:#x}")
    lines.append("assets_at_oi_cap +0x3d0: initialized to 0 in Clearinghouse::new (0x447edf0 @ 0x447f65b); replaced in VoteGlobalAction copies 0x28cd7a0, 0x538cd30, 0x5397b50 (word 30 = GlobalVote::l)")

    aqav2_callers = scan_direct_callers_batch(img, list(AQAV2_CALL_CHAIN))
    for target, want in AQAV2_CALL_CHAIN.items():
        got = aqav2_callers[target]
        require(got == want, f"AQAv2 call chain {target:#x} callers mismatch: {got}")
        lines.append(
            f"aqav2 call chain {target:#x}: {len(got)} direct callers "
            f"({", ".join(f"{c:#x} in {f:#x}" for c, f in got)})"
        )

    for fn, va, want, note in ANCHORS:
        fde = img.exact_fde(fn)
        off = img.offset(fde[0])
        insns = {i[0]: f"{i[2]} {i[3]}" for i in cs.disasm_lite(bytes(img.blob[off : off + fde[1] - fde[0]]), fde[0])}
        got = insns.get(va)
        require(got == want, f"anchor {va:#x}: {got!r} != {want!r}")
        lines.append(f"{va:#x} {got} ; {note}")


def interp_perps_at_oi_cap(
    img: X.Image, markets: list[str], capped_indices: list[int], patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = T.Run(img, patches)
    mem = run.m.memory
    ch = H + 0x40000
    meta = H + 0x41000
    univ = H + 0x42000
    str_base = H + 0x42400
    node = H + 0x42800
    it = H + 0x43000
    vec = H + 0x43100

    mem.put_bytes(ch, b"\0" * 0x500)
    mem.write(ch + 0x378, 8, T.I64_MIN)
    if capped_indices:
        mem.put_bytes(node, b"\0" * 0x80)
        for idx, asset in enumerate(sorted(capped_indices)):
            mem.write(node + 0x08 + idx * 8, 8, asset)
        mem.write(node + 0x62, 2, len(capped_indices))
        mem.write(ch + 0x3D0, 8, node)
        mem.write(ch + 0x3D8, 8, 0)
        mem.write(ch + 0x3E0, 8, len(capped_indices))

    mem.put_bytes(meta, b"\0" * 0x80)
    mem.put_bytes(univ, b"\0" * (0x20 * max(1, len(markets))))
    cursor = str_base
    for idx, name in enumerate(markets):
        raw = name.encode("utf-8")
        mem.put_bytes(cursor, raw)
        mem.write(univ + idx * 0x20 + 0x08, 8, cursor)
        mem.write(univ + idx * 0x20 + 0x10, 8, len(raw))
        cursor += (len(raw) + 15) & ~15

    mem.write(meta + 0x08, 8, univ)
    mem.write(meta + 0x10, 8, len(markets))
    mem.write(meta + 0x50, 8, 0)
    mem.put_bytes(it, struct.pack("<5Q", meta, 0, len(markets), ch, meta))
    mem.put_bytes(vec, b"\0" * 0x30)
    memcmp_slot = 0x64DFB50
    fake_memcmp = 0x7FFF0001
    mem.statics[memcmp_slot] = fake_memcmp

    def stub_memcmp(m):
        a = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RDX])
        b = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX])
        res = -1 if a < b else (1 if a > b else 0)
        m.regs[X.RAX] = res & 0xFFFFFFFF

    run.m.slots[fake_memcmp] = stub_memcmp
    run.m.run(0x2EED380, {X.RDI: vec, X.RSI: it})

    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EF4640, {X.RDI: R.OUT, X.RSI: vec})
    body = mem.bytes_at(run.read(R.OUT + R.BODY_PTR), run.read(R.OUT + R.BODY_LEN)).decode("utf-8")
    return run.read(R.OUT + R.STATUS, 2), body


def interp_gossip_priority_auction(img: X.Image, patches: dict[int, int] | None = None) -> tuple[int, str]:
    saved_xadd = T.XADD
    T.XADD = (0x2A57AB5, 0x2A57E45)
    try:
        run = T.Run(img, patches)
        mem = run.m.memory
        exch = H + 0x40000
        out_auc = H + 0x48000
        mem.put_bytes(T.STATE, b"\0" * 0xC00)
        mem.put_bytes(exch, b"\0" * 0x4D00)
        mem.write(T.STATE + 0xB00, 8, exch)
        mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
        mem.write(exch + 0x4450, 8, T.I64_MIN)
        mem.put_bytes(out_auc, b"\0" * 0x80)
        mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
        run.m.run(0x2A57250, {X.RDI: out_auc, X.RSI: T.STATE, X.RDX: T.LABEL})
        require(run.read(T.STATE + 0x6A8) == 0, "gossipPriorityAuctionStatus read lock released")

        mem.put_bytes(R.OUT, b"\0" * 0x90)
        run.m.run(0x2F003B0, {X.RDI: R.OUT, X.RSI: out_auc})
        body = mem.bytes_at(run.read(R.OUT + R.BODY_PTR), run.read(R.OUT + R.BODY_LEN)).decode("utf-8")
        return run.read(R.OUT + R.STATUS, 2), body
    finally:
        T.XADD = saved_xadd


def interp_aqav2_absent(img: X.Image, patches: dict[int, int] | None = None) -> tuple[int, str]:
    run = T.Run(img, patches)
    mem = run.m.memory
    val = H + 0x48000
    mem.put_bytes(val, struct.pack("<3Q", T.I64_MIN + 1, 0, 0))
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EFBAD0, {X.RDI: R.OUT, X.RSI: val})
    body = mem.bytes_at(run.read(R.OUT + R.BODY_PTR), run.read(R.OUT + R.BODY_LEN)).decode("utf-8")
    return run.read(R.OUT + R.STATUS, 2), body


def run_negative_controls(img: X.Image, lines: list[str]) -> None:
    off1 = img.offset(0x448840F)
    require(img.blob[off1] == 0x71, f"expected jno 0x71 at 0x448840f, got {img.blob[off1]:#x}")
    mut1 = False
    try:
        st, bd = interp_perps_at_oi_cap(img, ["BTC"], [0], patches={0x448840F: 0x70})
        mut1 = (st, bd) != (200, '["BTC"]')
    except (X.Halt, X.EvidenceError):
        mut1 = True
    require(mut1, "negative control 1 (0x448840f jno->jo) did not alter result")

    off2 = img.offset(0x2EEC9E2)
    require(img.blob[off2] == 0x74, f"expected je 0x74 at 0x2eec9e2, got {img.blob[off2]:#x}")
    st2, bd2 = interp_perps_at_oi_cap(img, ["BTC"], [], patches={0x2EEC9E2: 0x75})
    require((st2, bd2) != (200, "[]"), "negative control 2 (0x2eec9e2 je->jne) did not alter result")

    off3 = img.offset(0x2F00407)
    require(img.blob[off3 : off3 + 2] == b"\x0f\x81", "expected jno 0f 81 at 0x2f00407")
    mut3 = False
    try:
        st3, bd3 = interp_gossip_priority_auction(img, patches={0x2F00408: 0x80})
        mut3 = (st3, bd3) != (200, "null")
    except (X.Halt, X.EvidenceError):
        mut3 = True
    require(mut3, "negative control 3 (0x2f00407 jno->jo) did not alter result")

    off4 = img.offset(0x2EFBB32)
    require(img.blob[off4 : off4 + 4] == b"\x49\x8d\x4c\x24", "unexpected opcode at 0x2efbb32")
    require(img.blob[off4 + 4] == 0x01, f"expected disp 1 at 0x2efbb36, got {img.blob[off4+4]:#x}")
    mut4 = False
    try:
        st4, bd4 = interp_aqav2_absent(img, patches={0x2EFBB36: 0x02})
        mut4 = (st4, bd4) != (200, "null")
    except (X.Halt, X.EvidenceError):
        mut4 = True
    require(mut4, "negative control 4 (0x2efbb36 disp 1->2) did not alter result")

    lines.append("negative controls: 4/4 single-byte #115 instruction mutations rejected (0x448840f, 0x2eec9e2, 0x2f00407, 0x2efbb36)")


def generate(img: X.Image) -> tuple[str, str]:
    lines = [
        f"target: {TARGET_REL}",
        f"target_size: {TARGET_SIZE}",
        f"target_sha256: {TARGET_SHA256}",
    ]
    run_census(img, lines)

    vectors = ["request\tcase\tstatus\tbody"]
    cases = [
        ("perpsAtOpenInterestCap", "main_empty_1_market", interp_perps_at_oi_cap(img, ["BTC"], []), (200, "[]")),
        ("perpsAtOpenInterestCap", "main_empty_2_markets", interp_perps_at_oi_cap(img, ["BTC", "ETH"], []), (200, "[]")),
        ("perpsAtOpenInterestCap", "main_positive_control_btc_capped", interp_perps_at_oi_cap(img, ["BTC", "ETH"], [0]), (200, '["BTC"]')),
        ("perpsAtOpenInterestCap", "main_positive_control_sorted", interp_perps_at_oi_cap(img, ["ETH", "BTC"], [0, 1]), (200, '["BTC","ETH"]')),
        ("gossipPriorityAuctionStatus", "untouched_none", interp_gossip_priority_auction(img), (200, "null")),
        ("aqav2InterestHistory", "absent_token_none", interp_aqav2_absent(img), (200, "null")),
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
