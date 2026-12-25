#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: maxMarketOrderNtls, spotMeta, spotClearinghouseState, delegatorSummary, maxBuilderFee, and approvedBuilders.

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

MAX_MARKET_ORDER_NTLS_SLOT = 0x64E6D80
MAX_MARKET_ORDER_NTLS_VA = 0x2F16100

ANCHORS = [
    (0x2F16100, 0x2F16128, "movabs rax, 0x746a528800", "maxMarketOrderNtls embeds 500_000_000_000 constant"),
    (0x2EF6820, 0x2EF6871, "call 0x2eb1920", "maxMarketOrderNtls writer invokes pair-array serializer"),
    (0x2A49610, 0x2A49736, "call 0x2667140", "spotMeta timed closure delegates to SpotMeta builder"),
    (0x2EF5C90, 0x2EF5CE1, "call 0x2f190f0", "spotMeta writer serializes {universe,tokens} object"),
    (0x296A390, 0x296A3BB, "lea rdi, [rdx + 0x3f0]", "spotClearinghouseState looks up user spot state at Exchange +0x3f0"),
    (0x296A390, 0x296A3D4, "jne 0x296ccd8", "spotClearinghouseState checks empty SpotUserState OnceLock"),
    (0x2A5A490, 0x2A5A5B8, "cmp dword ptr [rbx + 0x80], 1", "delegatorSummary checks Exchange +0x80 native token Option"),
    (0x2A5A490, 0x2A5A5BF, "jne 0x2a5a86f", "delegatorSummary returns zero summary when no native token is set"),
    (0x2A43D70, 0x2A43EFB, "mov edi, 0x13f8", "maxBuilderFee selects builder fee map at Exchange +0x13f8"),
    (0x2A43D70, 0x2A43F12, "je 0x2a441d5", "maxBuilderFee returns 0 when user has no entry"),
    (0x2F00030, 0x2F00077, "call 0x2ee1ee0", "maxBuilderFee writer formats bare u64 integer"),
    (0x2A4E390, 0x2A4E4C4, "mov esi, 0x1348", "approvedBuilders selects user-to-builders map at Exchange +0x1348"),
    (0x2EB1D90, 0x2EB1DCA, "je 0x2eb1e9a", "approvedBuilders array writer fast-closes empty vector"),
]

H = X.HEAP_BASE
XADD_RDI = bytes.fromhex("f0480fc107")
XADD_R15 = bytes.fromhex("f0490fc107")
XADD_R13 = bytes.fromhex("f0490fc14500")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_census(img: X.Image, lines: list[str]) -> None:
    rel = img.relative()
    got_ctor = rel.get(MAX_MARKET_ORDER_NTLS_SLOT)
    require(
        got_ctor == MAX_MARKET_ORDER_NTLS_VA,
        f"rel[{MAX_MARKET_ORDER_NTLS_SLOT:#x}]={got_ctor!r} != {MAX_MARKET_ORDER_NTLS_VA:#x}",
    )
    lines.append(f"maxMarketOrderNtls slot rel[{MAX_MARKET_ORDER_NTLS_SLOT:#x}]={MAX_MARKET_ORDER_NTLS_VA:#x}")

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


def interp_max_market_order_ntls(img: X.Image, patches: dict[int, int] | None = None) -> tuple[int, str]:
    run = make_run_with_xadd(img, {}, patches)
    mem = run.m.memory
    out = H + 0x48000
    mem.put_bytes(out, b"\0" * 0x40)
    run.m.run(0x2F16100, {X.RDI: out})
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EF6820, {X.RDI: R.OUT, X.RSI: out})
    return read_reply(run)


def interp_spot_meta(
    img: X.Image, include_debug_details: bool, patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A499B9: (XADD_RDI, X.RDI)}, patches)
    mem = run.m.memory
    exch, req, out = H + 0x40000, H + 0x47400, H + 0x48000
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(req, struct.pack("<2Q", T.STATE, T.LABEL) + bytes([int(include_debug_details)]))
    mem.put_bytes(out, b"\0" * 0x80)
    run.m.run(0x2A49610, {X.RDI: out, X.RSI: req})
    require(run.read(T.STATE + 0x6A8) == 0, "spotMeta read lock released")
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EF5C90, {X.RDI: R.OUT, X.RSI: out})
    return read_reply(run)


def interp_spot_clearinghouse_state(img: X.Image, patches: dict[int, int] | None = None) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A3B366: (XADD_R15, X.R15)}, patches)
    mem = run.m.memory
    mem.statics[0x64FD9A8] = 0
    mem.statics[0x64FD9F0] = 0
    exch, req, out = H + 0x40000, H + 0x47400, H + 0x48000
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(req, struct.pack("<2Q", T.STATE, T.LABEL) + b"\0" + bytes([0x07] * 20))
    mem.put_bytes(out, b"\0" * 0x80)
    run.m.run(0x2A3AF70, {X.RDI: out, X.RSI: req})
    require(run.read(T.STATE + 0x6A8) == 0, "spotClearinghouseState read lock released")
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EFE550, {X.RDI: R.OUT, X.RSI: out})
    return read_reply(run)


def interp_delegator_summary(img: X.Image, patches: dict[int, int] | None = None) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A5A897: (XADD_RDI, X.RDI), 0x2A5A9A3: (XADD_RDI, X.RDI)}, patches)
    mem = run.m.memory
    exch, req, out = H + 0x40000, H + 0x47400, H + 0x48000
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(exch, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, exch)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(req, struct.pack("<2Q", T.STATE, T.LABEL) + bytes([0x07] * 20))
    mem.put_bytes(out, b"\0" * 0x60)
    run.m.run(0x2A5A490, {X.RDI: out, X.RSI: req})
    require(run.read(T.STATE + 0x6A8) == 0, "delegatorSummary read lock released")
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EF4290, {X.RDI: R.OUT, X.RSI: out})
    return read_reply(run)


def interp_max_builder_fee(
    img: X.Image, writer_override: int | None = None, patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A44248: (XADD_R13, X.R13), 0x2A44381: (XADD_R13, X.R13)}, patches)
    mem = run.m.memory
    if writer_override is None:
        exch, req = H + 0x40000, H + 0x47400
        mem.put_bytes(T.STATE, b"\0" * 0xC00)
        mem.put_bytes(exch, b"\0" * 0x4D00)
        mem.write(T.STATE + 0xB00, 8, exch)
        mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
        mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
        mem.put_bytes(req, struct.pack("<2Q", T.STATE, T.LABEL) + bytes([0x07] * 20) + bytes([0x01] * 20))
        fee = run.m.run(0x2A43D70, {X.RDI: req})
        require(run.read(T.STATE + 0x6A8) == 0, "maxBuilderFee read lock released")
    else:
        fee = writer_override
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2F00030, {X.RDI: R.OUT, X.RSI: fee})
    return read_reply(run)


def interp_approved_builders(
    img: X.Image, writer_rows: list[bytes] | None = None, patches: dict[int, int] | None = None
) -> tuple[int, str]:
    run = make_run_with_xadd(img, {0x2A4E507: (XADD_RDI, X.RDI), 0x2A4E8CB: (XADD_RDI, X.RDI)}, patches)
    mem = run.m.memory
    out = H + 0x48000
    if writer_rows is None:
        exch, req = H + 0x40000, H + 0x47400
        mem.put_bytes(T.STATE, b"\0" * 0xC00)
        mem.put_bytes(exch, b"\0" * 0x4D00)
        mem.write(T.STATE + 0xB00, 8, exch)
        mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
        mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
        mem.put_bytes(req, struct.pack("<2Q", T.STATE, T.LABEL) + bytes([0x07] * 20))
        mem.put_bytes(out, b"\0" * 0x60)
        run.m.run(0x2A4E390, {X.RDI: out, X.RSI: req})
        require(run.read(T.STATE + 0x6A8) == 0, "approvedBuilders read lock released")
    else:
        buf = H + 0x47800
        mem.put_bytes(buf, b"".join(writer_rows))
        mem.put_bytes(out, struct.pack("<3Q", len(writer_rows), buf, len(writer_rows)))
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    run.m.run(0x2EF6F80, {X.RDI: R.OUT, X.RSI: out})
    return read_reply(run)


def run_negative_controls(img: X.Image, lines: list[str]) -> None:
    # 1. maxMarketOrderNtls: 0x2f1612e (0x74 -> 0x75 inside 0x746a528800)
    o1 = img.offset(0x2F1612E)
    require(img.blob[o1] == 0x74, f"expected 0x74 at 0x2f1612e, got {img.blob[o1]:#x}")
    st1, bd1 = interp_max_market_order_ntls(img, patches={0x2F1612E: 0x75})
    require(
        (st1, bd1) != (200, '[[25,"30000000.0"],[20,"5000000.0"],[10,"2000000.0"],[1,"500000.0"]]'),
        "negative control 1 (0x2f1612e) did not alter maxMarketOrderNtls",
    )

    # 2. spotMeta: 0x2ef5cec je (74) -> jne (75)
    o2 = img.offset(0x2EF5CEC)
    require(img.blob[o2] == 0x74, f"expected je 0x74 at 0x2ef5cec, got {img.blob[o2]:#x}")
    mut2 = False
    try:
        st2, bd2 = interp_spot_meta(img, False, patches={0x2EF5CEC: 0x75})
        mut2 = (st2, bd2) != (200, '{"universe":[],"tokens":[]}')
    except (X.Halt, X.EvidenceError):
        mut2 = True
    require(mut2, "negative control 2 (0x2ef5cec je->jne) did not alter spotMeta")

    # 3. spotClearinghouseState: 0x2f0eb90 je (74) -> jne (75)
    o3 = img.offset(0x2F0EB90)
    require(img.blob[o3] == 0x74, f"expected je 0x74 at 0x2f0eb90, got {img.blob[o3]:#x}")
    mut3 = False
    try:
        st3, bd3 = interp_spot_clearinghouse_state(img, patches={0x2F0EB90: 0x75})
        mut3 = (st3, bd3) != (200, '{"balances":[]}')
    except (X.Halt, X.EvidenceError):
        mut3 = True
    require(mut3, "negative control 3 (0x2f0eb90 je->jne) did not alter spotClearinghouseState")

    # 4. delegatorSummary: 0x2a5a5bf jne (0f 85) -> je (0f 84)
    o4 = img.offset(0x2A5A5BF)
    require(img.blob[o4 : o4 + 2] == b"\x0f\x85", "expected jne 0f 85 at 0x2a5a5bf")
    mut4 = False
    try:
        st4, bd4 = interp_delegator_summary(img, patches={0x2A5A5C0: 0x84})
        mut4 = (st4, bd4) != (
            200,
            '{"delegated":"0.0","undelegated":"0.0","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}',
        )
    except (X.Halt, X.EvidenceError):
        mut4 = True
    require(mut4, "negative control 4 (0x2a5a5c0 jne->je) did not alter delegatorSummary")

    # 5. maxBuilderFee: 0x2a43f12 je (0f 84) -> jne (0f 85)
    o5 = img.offset(0x2A43F12)
    require(img.blob[o5 : o5 + 2] == b"\x0f\x84", "expected je 0f 84 at 0x2a43f12")
    mut5 = False
    try:
        st5, bd5 = interp_max_builder_fee(img, None, patches={0x2A43F13: 0x85})
        mut5 = (st5, bd5) != (200, "0")
    except (X.Halt, X.EvidenceError):
        mut5 = True
    require(mut5, "negative control 5 (0x2a43f13 je->jne) did not alter maxBuilderFee")

    # 6. approvedBuilders: 0x2eb1dca je (0f 84) -> jne (0f 85)
    o6 = img.offset(0x2EB1DCA)
    require(img.blob[o6 : o6 + 2] == b"\x0f\x84", "expected je 0f 84 at 0x2eb1dca")
    mut6 = False
    try:
        st6, bd6 = interp_approved_builders(img, None, patches={0x2EB1DCB: 0x85})
        mut6 = (st6, bd6) != (200, "[]")
    except (X.Halt, X.EvidenceError):
        mut6 = True
    require(mut6, "negative control 6 (0x2eb1dcb je->jne) did not alter approvedBuilders")

    lines.append(
        "negative controls: 6/6 single-byte #115 instruction mutations rejected "
        "(0x2f1612e, 0x2ef5cec, 0x2f0eb90, 0x2a5a5c0, 0x2a43f13, 0x2eb1dcb)"
    )


def generate(img: X.Image) -> tuple[str, str]:
    lines = [
        f"target: {TARGET_REL}",
        f"target_size: {TARGET_SIZE}",
        f"target_sha256: {TARGET_SHA256}",
    ]
    run_census(img, lines)

    vectors = ["request\tcase\tstatus\tbody"]
    b_a = bytes([0x0A] * 20)
    b_b = bytes([0xFE] * 20)
    want_builders = f'["0x{b_a.hex()}","0x{b_b.hex()}"]'
    cases = [
        (
            "maxMarketOrderNtls",
            "constant_tiers",
            interp_max_market_order_ntls(img),
            (200, '[[25,"30000000.0"],[20,"5000000.0"],[10,"2000000.0"],[1,"500000.0"]]'),
        ),
        ("spotMeta", "empty_no_debug", interp_spot_meta(img, False), (200, '{"universe":[],"tokens":[]}')),
        ("spotMeta", "empty_with_debug", interp_spot_meta(img, True), (200, '{"universe":[],"tokens":[]}')),
        ("spotClearinghouseState", "empty_user", interp_spot_clearinghouse_state(img), (200, '{"balances":[]}')),
        (
            "delegatorSummary",
            "no_native_token",
            interp_delegator_summary(img),
            (200, '{"delegated":"0.0","undelegated":"0.0","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}'),
        ),
        ("maxBuilderFee", "absent_user", interp_max_builder_fee(img, None), (200, "0")),
        ("maxBuilderFee", "positive_control_12", interp_max_builder_fee(img, 12), (200, "12")),
        ("approvedBuilders", "absent_user", interp_approved_builders(img, None), (200, "[]")),
        ("approvedBuilders", "positive_control_two", interp_approved_builders(img, [b_a, b_b]), (200, want_builders)),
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
