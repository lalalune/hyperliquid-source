#!/usr/bin/env python3
"""RE-010 node #115: live emulated #115 machine-code differential vectors for action-wire behavior closure.

Runs pinned Linux x86-64 node #115 machine code inside the shared offline interpreter tools/x86_115.py
(the binary is never executed; its bytes are read as data after SHA-256 verification):

  A. error_display_418 (0x46ef710..0x46f312f): all 418 error tags 0..=417 (337 literal arms + 81
     core::fmt::Arguments template arms, incl. tag 82 long-literal 0x80 opcode) -> exact display text.
  B. standalone_signer_92 (0x36c2050..0x36c2f99): all 92 action tags 0x86..=0xe1 + 4 VoteGlobal niche
     aliases (< 0x86 -> idx 20) + AgentSendAsset (idx 81) nonce match/mismatch (tag 96) + child
     return cases (tag 418 Some(addr), tag 418 None -> direct fallback, error tag + 110 payload bytes).
  C. multisig_payload_92 (0x36c3180..0x36c5348): all 92 action tags + 4 niche aliases -> exact 20
     typed-payload-check indices vs 72 direct L1 payload fallback indices (proving idx 52 MultiSig and
     idx 81 AgentSendAsset take direct fallback in multisig payload mode).
  D. action_serializer_1 (0x2bce570..0x2bd0ee5): all 92 action tags + 4 niche aliases -> exact
     ("Action", variant_name, "type", wire_name) slice tuple emitted to child serializers.
  E. rmp_signable::connection_id (0x36aa9a0..0x36aade6): 16 vectors across all 4 (vault, expires)
     combinations, all 4 chains (proving "a" for Mainnet=3 vs "b" otherwise), and boundary nonces,
     executing REAL #115 Keccak-256 (0x5cda910 / 0x5cdad40 / keccak_f1600) machine code.
  F. EIP712Domain::separator (0x169e950..0x169f713): 24 vectors across Exchange,
     HyperliquidSignTransaction, single-field masks, full 5-field mask, and empty-vs-absent fields,
     executing REAL #115 Keccak-256 + ethabi encoder machine code.
  G. vault_transfer_fold (0x283c6b0..0x283c768) & withdraw3_fold (0x246cd10..0x246cdc8): 16 vectors
     across 0x1a2 -> 0x0e and error tags -> 0x0f + exact 0x70-byte payload copy + verified Location VAs.
  H. user_outcome_node (0x283b5b0..0x283bf9d): all 7 refusing (enabled, paused, is_vault) guard
     combinations proving exact #115 error precedence 0x92 (146) > 0x193/7 (403) > 0x15 (21).

    python3 research/work-items/RE-010-node115-action-wire-behavior-emulation/emulate.py          # check
    python3 research/work-items/RE-010-node115-action-wire-behavior-emulation/emulate.py --write  # regenerate
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

VA_ERROR_DISPLAY = 0x46EF710
VA_STANDALONE_SIGNER = 0x36C2050
VA_MULTISIG_PAYLOAD = 0x36C3180
VA_ACTION_SERIALIZER_1 = 0x2BCE570
VA_RMP_CONN_ID = 0x36AA9A0
VA_EIP712_DOMAIN_SEP = 0x169E950
VA_VAULT_TRANSFER_FOLD = 0x283C6B0
VA_WITHDRAW3_FOLD = 0x246CD10
VA_USER_OUTCOME_NODE = 0x283B5B0

SLOT_FMT_WRITE = 0x64DF6F0
STANDALONE_GOTS = [0x64E8D68 + i * 8 for i in range(21)]
MULTISIG_GOTS = [0x64E8E30 + i * 8 for i in range(20)]

# Allocator & Keccak GOT slots verified in #115 .rela.dyn
SLOT_ALLOC = 0x64DF480
SLOT_FREE = 0x64DF4A0
SLOT_REALLOC = 0x64DF588
SLOT_REALLOC_AL = 0x64DF580
SLOT_ALLOC_AL = 0x64DF590
SLOT_KECCAK_UPDATE = 0x64E0148
SLOT_KECCAK_FINAL = 0x64E0150
SLOT_KECCAK_158 = 0x64E0158
SLOT_KECCAK_F1600 = 0x64ECB70
SLOT_ETHABI_ENC = 0x64E0140
SLOT_VEC_EXTEND = 0x64E2168

EIP712_HELPERS = {
    0x169BF30, 0x169C190, 0x169C900, 0x169C970, 0x169DCC0, 0x169E1D0,
    0x169E5A0, 0x169E650, 0x169E6D0, 0x16A0810, 0x16A0900, 0x16A1440,
}


def _scan_direct_calls(img: X.Image, fva: int) -> set[int]:
    s, e = img.exact_fde(fva)
    off = img.offset(s)
    code = img.blob[off : off + (e - s)]
    callees: set[int] = set()
    i = 0
    n = len(code) - 5
    while i <= n:
        if code[i] == 0xE8:
            rel_off = struct.unpack_from("<i", code, i + 1)[0]
            tgt = s + i + 5 + rel_off
            if tgt in img.fde_ends:
                callees.add(tgt)
        i += 1
    return callees


def _setup_real_keccak_machine(img: X.Image, rel: dict[int, int]):
    m = X.Machine(img)
    for slot, add in rel.items():
        m.memory.statics[slot] = add

    bump = [X.HEAP_BASE + 0x20000]
    sizes: dict[int, int] = {}

    def take(n: int, align: int = 16) -> int:
        p = (bump[0] + align - 1) & ~(align - 1)
        sz = max(n, 1)
        bump[0] = p + sz
        sizes[p] = sz
        return p

    def h_alloc(m: X.Machine) -> None:
        m.regs[X.RAX] = take(m.regs[X.RDI], 16)

    def h_free(m: X.Machine) -> None:
        pass

    def h_realloc(m: X.Machine) -> None:
        old, sz = m.regs[X.RDI], m.regs[X.RSI]
        p = take(sz, 16)
        keep = min(sizes.get(old, 0), sz)
        if keep:
            m.memory.copy(p, old, keep)
        m.regs[X.RAX] = p

    def h_copy(m: X.Machine) -> None:
        if m.regs[X.RDX]:
            data = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX])
            m.memory.put_bytes(m.regs[X.RDI], data)
        m.regs[X.RAX] = m.regs[X.RDI]

    def h_set(m: X.Machine) -> None:
        if m.regs[X.RDX]:
            m.memory.put_bytes(m.regs[X.RDI], bytes([m.regs[X.RSI] & 0xFF]) * m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    dynsym = img.named[".dynsym"]
    dynstr = img.named[".dynstr"]
    for slot, kind, _add, sym in img.relocations():
        if kind == 6:  # R_X86_64_GLOB_DAT
            st_name = struct.unpack_from("<I", img.blob, dynsym["offset"] + sym * 24)[0]
            end = img.blob.index(0, dynstr["offset"] + st_name)
            name = img.blob[dynstr["offset"] + st_name : end].decode()
            fake = 0xC0DE0000 + (slot & 0xFFFF)
            m.memory.statics[slot] = fake
            if name in ("memcpy", "memmove"):
                m.slots[fake] = h_copy
            elif name == "memset":
                m.slots[fake] = h_set

    for slot, fn in (
        (SLOT_ALLOC, h_alloc),
        (SLOT_FREE, h_free),
        (SLOT_REALLOC, h_realloc),
        (SLOT_ALLOC_AL, h_alloc),
        (SLOT_REALLOC_AL, h_realloc),
    ):
        if slot in rel:
            m.slots[rel[slot]] = fn

    real_targets = {
        rel[SLOT_KECCAK_UPDATE],
        rel[SLOT_KECCAK_FINAL],
        rel[SLOT_KECCAK_158],
        rel[SLOT_KECCAK_F1600],
        rel[SLOT_ETHABI_ENC],
        rel[SLOT_VEC_EXTEND],
    } | EIP712_HELPERS
    m.real = m.real | frozenset(real_targets)
    return m, take


def run_error_display_418(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    write_str_sent = 0xF0000010
    fmt_write_sent = 0xF0000020
    for tag in range(418):
        m = X.Machine(img)
        out: dict[str, str] = {}

        def hook_write_str(m: X.Machine, out=out) -> None:
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            out["kind"] = "lit"
            out["text"] = m.memory.bytes_at(ptr, ln).decode("utf-8")
            m.regs[X.RAX] = 0

        def hook_fmt_write(m: X.Machine, out=out) -> None:
            tpl_ptr = m.regs[X.RDX]
            pieces = []
            p = tpl_ptr
            while True:
                b = m.memory.read(p, 1)
                p += 1
                if b == 0:
                    break
                elif 1 <= b <= 0x7F:
                    pieces.append(m.memory.bytes_at(p, b).decode("utf-8"))
                    p += b
                elif b == 0x80:
                    ll = m.memory.read(p, 2)
                    p += 2
                    pieces.append(m.memory.bytes_at(p, ll).decode("utf-8"))
                    p += ll
                elif b == 0xC0:
                    pieces.append("{}")
                else:
                    raise ValueError(f"unexpected template opcode {hex(b)} at tag {tag}")
            out["kind"] = "tpl"
            out["text"] = "".join(pieces)
            m.regs[X.RAX] = 0

        m.memory.statics[SLOT_FMT_WRITE] = fmt_write_sent
        m.slots[fmt_write_sent] = hook_fmt_write
        m.slots[write_str_sent] = hook_write_str

        err_buf = X.HEAP_BASE + 0x1000
        vtable = X.HEAP_BASE + 0x2000
        fmt = X.HEAP_BASE + 0x3000
        m.memory.write(err_buf, 2, tag)
        m.memory.write(vtable + 0x18, 8, write_str_sent)
        m.memory.write(fmt, 8, 0x1234)
        m.memory.write(fmt + 8, 8, vtable)
        m.run(VA_ERROR_DISPLAY, {X.RDI: err_buf, X.RSI: fmt})
        rows.append(("error_display", hex(VA_ERROR_DISPLAY), f"{tag}", f"{out['kind']}|{out['text']}"))
    return rows


def run_standalone_signer_92(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    tags = [(0x86 + i, i) for i in range(92)] + [(0x00, 20), (0x01, 20), (0x42, 20), (0x85, 20)]
    for tag, _expected_idx in tags:
        m = X.Machine(img)
        hit = {"route": "none"}

        def hook_direct(m: X.Machine, hit=hit) -> None:
            hit["route"] = "direct"
            m.memory.write(m.regs[X.RDI], 2, 0x1A2)
            m.memory.put_bytes(m.regs[X.RDI] + 2, bytes([0xAA] * 20))

        m.calls[0x36AADF0] = hook_direct
        for gi, gva in enumerate(STANDALONE_GOTS):
            sent = 0xF0001000 + gi * 0x10
            m.memory.statics[gva] = sent

            def hook_child(m: X.Machine, gi=gi, hit=hit) -> None:
                hit["route"] = f"child:{gi}"
                m.memory.write(m.regs[X.RDI], 2, 0x1A2)
                m.memory.write(m.regs[X.RDI] + 2, 1, 1)
                m.memory.put_bytes(m.regs[X.RDI] + 3, bytes([0xBB] * 20))

            m.slots[sent] = hook_child

        out_buf, act_buf, suf_buf, sig_buf = (
            X.HEAP_BASE + 0x1000,
            X.HEAP_BASE + 0x2000,
            X.HEAP_BASE + 0x3000,
            X.HEAP_BASE + 0x4000,
        )
        m.memory.write(act_buf, 8, tag)
        m.memory.write(act_buf + 152, 8, 7777)
        m.memory.write(suf_buf + 16, 8, 7777)
        m.run(VA_STANDALONE_SIGNER, {X.RDI: out_buf, X.RSI: act_buf, X.RDX: 3, X.RCX: suf_buf, X.R8: sig_buf})
        out_tag = m.memory.read(out_buf, 2)
        rows.append(("standalone_route", hex(VA_STANDALONE_SIGNER), f"{tag}", f"{hit['route']}|{out_tag}"))

    # Special case 1: AgentSendAsset (idx 81, tag 0xd7) nonce mismatch -> tag 96 + byte 0, no direct call
    m = X.Machine(img)
    called_direct = [False]

    def hook_direct_fail(m: X.Machine) -> None:
        called_direct[0] = True

    m.calls[0x36AADF0] = hook_direct_fail
    out_buf, act_buf, suf_buf, sig_buf = X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x2000, X.HEAP_BASE + 0x3000, X.HEAP_BASE + 0x4000
    m.memory.write(act_buf, 8, 0x86 + 81)
    m.memory.write(act_buf + 152, 8, 111)
    m.memory.write(suf_buf + 16, 8, 222)
    m.run(VA_STANDALONE_SIGNER, {X.RDI: out_buf, X.RSI: act_buf, X.RDX: 3, X.RCX: suf_buf, X.R8: sig_buf})
    rows.append((
        "standalone_edge",
        hex(VA_STANDALONE_SIGNER),
        "idx81_nonce_mismatch",
        f"direct={int(called_direct[0])}|tag={m.memory.read(out_buf, 2)}|b2={m.memory.read(out_buf + 2, 1)}",
    ))

    # Special case 2: child returns (tag=418, None) -> falls back to direct signer 0x36aadf0
    m = X.Machine(img)
    trace = []

    def hook_direct_fb(m: X.Machine) -> None:
        trace.append("direct")
        m.memory.write(m.regs[X.RDI], 2, 0x1A2)
        m.memory.put_bytes(m.regs[X.RDI] + 2, bytes([0x55] * 20))

    m.calls[0x36AADF0] = hook_direct_fb
    for gi, gva in enumerate(STANDALONE_GOTS):
        sent = 0xF0001000 + gi * 0x10
        m.memory.statics[gva] = sent

        def hook_child_none(m: X.Machine) -> None:
            trace.append("child_none")
            m.memory.write(m.regs[X.RDI], 2, 0x1A2)
            m.memory.write(m.regs[X.RDI] + 2, 1, 0)  # None

        m.slots[sent] = hook_child_none
    m.memory.write(act_buf, 8, 0x86 + 1)  # ApproveAgent3 (typed child)
    m.run(VA_STANDALONE_SIGNER, {X.RDI: out_buf, X.RSI: act_buf, X.RDX: 3, X.RCX: suf_buf, X.R8: sig_buf})
    rows.append((
        "standalone_edge",
        hex(VA_STANDALONE_SIGNER),
        "child_none_fallback",
        f"trace={'->'.join(trace)}|tag={m.memory.read(out_buf, 2)}|addr={m.memory.bytes_at(out_buf + 2, 20).hex()}",
    ))

    # Special case 3: child returns error tag 147 + 110 payload bytes -> exact propagation, no direct call
    m = X.Machine(img)
    err_pay = bytes([(0x30 + i) & 0xFF for i in range(110)])
    called_direct2 = [False]
    m.calls[0x36AADF0] = lambda m: called_direct2.__setitem__(0, True)
    for gi, gva in enumerate(STANDALONE_GOTS):
        sent = 0xF0001000 + gi * 0x10
        m.memory.statics[gva] = sent

        def hook_child_err(m: X.Machine, err_pay=err_pay) -> None:
            m.memory.write(m.regs[X.RDI], 2, 147)
            m.memory.put_bytes(m.regs[X.RDI] + 2, err_pay)

        m.slots[sent] = hook_child_err
    m.memory.write(act_buf, 8, 0x86 + 1)
    m.run(VA_STANDALONE_SIGNER, {X.RDI: out_buf, X.RSI: act_buf, X.RDX: 3, X.RCX: suf_buf, X.R8: sig_buf})
    got_pay = m.memory.bytes_at(out_buf + 2, 110)
    rows.append((
        "standalone_edge",
        hex(VA_STANDALONE_SIGNER),
        "child_err_propagate",
        f"direct={int(called_direct2[0])}|tag={m.memory.read(out_buf, 2)}|pay_sha256={hashlib.sha256(got_pay).hexdigest()}",
    ))
    return rows


def run_multisig_payload_92(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    tags = [(0x86 + i, i) for i in range(92)] + [(0x00, 20), (0x01, 20), (0x42, 20), (0x85, 20)]
    for tag, _ in tags:
        m = X.Machine(img)
        state = {"child": None, "opt_tag": None}

        def hook_fallback(m: X.Machine, state=state) -> None:
            state["opt_tag"] = m.memory.read(m.regs[X.RSI], 1)
            m.memory.write(m.regs[X.RDI], 2, 0x1A2)

        m.calls[0x3703E90] = hook_fallback
        for gi, gva in enumerate(MULTISIG_GOTS):
            sent = 0xF0002000 + gi * 0x10
            m.memory.statics[gva] = sent

            def hook_child(m: X.Machine, gi=gi, state=state) -> None:
                state["child"] = gi
                m.memory.write(m.regs[X.RDI], 2, 0x1A2)
                m.memory.write(m.regs[X.RDI] + 2, 1, 1)
                m.memory.put_bytes(m.regs[X.RDI] + 3, bytes([0xCC] * 20))

            m.slots[sent] = hook_child

        out_buf, act_buf, suf_buf, sig_buf, ms_user = (
            X.HEAP_BASE + 0x1000,
            X.HEAP_BASE + 0x2000,
            X.HEAP_BASE + 0x3000,
            X.HEAP_BASE + 0x4000,
            X.HEAP_BASE + 0x5000,
        )
        m.memory.write(act_buf, 8, tag)
        m.run(
            VA_MULTISIG_PAYLOAD,
            {X.RDI: out_buf, X.RSI: act_buf, X.RDX: 3, X.RCX: suf_buf, X.R8: sig_buf, X.R9: ms_user},
            stack=(ms_user,),
        )
        kind = f"typed:{state['child']}" if state["child"] is not None else "direct"
        rows.append(("multisig_route", hex(VA_MULTISIG_PAYLOAD), f"{tag}", f"{kind}|opt={state['opt_tag']}"))
    return rows


def run_action_serializer_1(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    callees = _scan_direct_calls(img, VA_ACTION_SERIALIZER_1)
    tags = [0x86 + i for i in range(92)] + [0x00, 0x01, 0x42, 0x85]
    for tag in tags:
        m = X.Machine(img)
        captured: dict[str, tuple[str, str, str, str]] = {}

        def h_child(m: X.Machine, captured=captured) -> None:
            def try_str(base: int, off: int):
                p = m.memory.read(base + off, 8)
                ln = m.memory.read(base + off + 8, 8)
                if 0x400000 <= p < 0xB00000 and 1 <= ln <= 128:
                    try:
                        return m.memory.bytes_at(p, ln).decode("ascii")
                    except Exception:
                        return None
                return None

            for reg in (X.RDX, X.RSI):
                base = m.regs[reg]
                if base >= 0x700000000:
                    s0, s1, s2, s3 = (
                        try_str(base, 0),
                        try_str(base, 16),
                        try_str(base, 32),
                        try_str(base, 48),
                    )
                    if s0 == "Action" and s2 == "type" and s1 and s3:
                        captured["strs"] = (s0, s1, s2, s3)
                        break
            m.regs[X.RAX] = m.regs[X.RDI]

        for c in callees:
            m.calls[c] = h_child
        out_buf, act_buf, ser_buf = X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x2000, X.HEAP_BASE + 0x3000
        m.memory.write(act_buf, 8, tag)
        m.run(VA_ACTION_SERIALIZER_1, {X.RDI: out_buf, X.RSI: act_buf, X.RDX: ser_buf})
        s0, s1, s2, s3 = captured["strs"]
        rows.append(("serializer_wire", hex(VA_ACTION_SERIALIZER_1), f"{tag}", f"{s0}|{s1}|{s2}|{s3}"))
    return rows


def run_rmp_conn_id(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str]]:
    cases = [
        (b"\x81\xa4type\xa4noop", 0, 0, None, None),
        (b"\x81\xa4type\xa4noop", 1, 1, None, None),
        (b"\x81\xa4type\xa4noop", 2, 42, None, None),
        (b"\x81\xa4type\xa4noop", 3, 0x0102030405060708, None, None),
        (b"\x81\xa4type\xa4noop", 3, (1 << 64) - 1, None, None),
        (b"\x81\xa4type\xa4noop", 3, 1700000000000, bytes(20), None),
        (b"\x81\xa4type\xa4noop", 2, 1700000000001, bytes(range(1, 21)), None),
        (b"\x81\xa4type\xa4noop", 3, 1700000000002, None, 0),
        (b"\x81\xa4type\xa4noop", 3, 1700000000003, None, 1700000099999),
        (b"\x81\xa4type\xa4noop", 2, 42, bytes(range(1, 21)), 999999),
        (b"\x81\xa4type\xa4noop", 3, 0xDEADBEEFCAFEBABE, bytes([0xFF] * 20), (1 << 64) - 1),
        (b"\x82\xa4type\xa5order\xa1a\x00", 3, 123456789, None, None),
        (b"\x82\xa4type\xa5order\xa1a\x00", 2, 123456789, bytes(range(20, 40)), 1700000000500),
        (b"\x80", 0, 0, bytes(20), 0),
        (bytes(range(140)), 3, 99, None, None),
        (bytes(range(140)), 1, 99, bytes(range(0x10, 0x24)), 0x1122334455667788),
    ]
    rows = []
    for msgpack_bytes, chain_byte, nonce, vault, expires in cases:
        m, take = _setup_real_keccak_machine(img, rel)

        def h_rmp_ser(m: X.Machine, msgpack_bytes=msgpack_bytes) -> None:
            vec_ptr = m.memory.read(m.regs[X.RDX], 8)
            cap = max(len(msgpack_bytes) + 64, 128)
            buf = take(cap, 16)
            m.memory.put_bytes(buf, msgpack_bytes)
            m.memory.write(vec_ptr + 0, 8, cap)
            m.memory.write(vec_ptr + 8, 8, buf)
            m.memory.write(vec_ptr + 16, 8, len(msgpack_bytes))
            m.memory.write(m.regs[X.RDI], 8, 0x8000000000000004)

        m.calls[0x36B1600] = h_rmp_ser
        out_buf, act_buf, suf_buf = X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x2000, X.HEAP_BASE + 0x3000
        m.memory.write(suf_buf + 0, 8, 1 if expires is not None else 0)
        if expires is not None:
            m.memory.write(suf_buf + 8, 8, expires)
        m.memory.write(suf_buf + 16, 8, nonce)
        m.memory.write(suf_buf + 24, 1, 1 if vault is not None else 0)
        if vault is not None:
            m.memory.put_bytes(suf_buf + 25, vault)
        m.run(VA_RMP_CONN_ID, {X.RDI: out_buf, X.RSI: act_buf, X.RDX: chain_byte, X.RCX: suf_buf})
        src_ptr = m.memory.read(out_buf + 8, 8)
        src_len = m.memory.read(out_buf + 16, 8)
        source = m.memory.bytes_at(src_ptr, src_len).decode("ascii")
        conn_id = m.memory.bytes_at(out_buf + 0x18, 32).hex()
        v_str = vault.hex() if vault is not None else "-"
        e_str = str(expires) if expires is not None else "-"
        rows.append((
            "rmp_conn_id",
            hex(VA_RMP_CONN_ID),
            f"{msgpack_bytes.hex()}|{chain_byte}|{nonce}|{v_str}|{e_str}",
            f"{source}|{conn_id}",
        ))
    return rows


def run_eip712_domain_sep(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str]]:
    cases = [
        ("Exchange", "1", (1337).to_bytes(32, "big"), bytes(20), None),
        ("Exchange", "1", (0).to_bytes(32, "big"), bytes(20), None),
        ("Exchange", "1", (1).to_bytes(32, "big"), bytes(20), None),
        ("HyperliquidSignTransaction", "1", (42161).to_bytes(32, "big"), bytes(20), None),
        ("HyperliquidSignTransaction", "1", (421614).to_bytes(32, "big"), bytes(20), None),
        ("HyperliquidSignTransaction", "1", (999).to_bytes(32, "big"), bytes(20), None),
        ("HyperliquidSignTransaction", "1", (1337).to_bytes(32, "big"), bytes(20), None),
        ("HyperliquidSignTransaction", "1", ((1 << 64) - 1).to_bytes(32, "big"), bytes(20), None),
        ("HyperliquidSignTransaction", "1", bytes(range(32)), bytes(range(20)), bytes(range(32, 64))),
        (None, None, None, None, None),
        ("", None, None, None, None),
        (None, "", None, None, None),
        ("", "", None, None, None),
        ("Exchange", None, None, None, None),
        (None, "1", None, None, None),
        (None, None, (42161).to_bytes(32, "big"), None, None),
        (None, None, None, bytes(20), None),
        (None, None, None, None, bytes(32)),
        (None, None, None, bytes(range(1, 21)), bytes([0xAA] * 32)),
        ("Exchange", "1", None, bytes(range(20)), None),
        ("a" * 136, "v" * 138, (136).to_bytes(32, "big"), bytes(range(100, 120)), b"z" * 32),
        ("", "", bytes(32), bytes(20), bytes(32)),
        ("HyperliquidSignTransaction", "1", (1).to_bytes(32, "big"), bytes([0xFF] * 20), bytes([0x11] * 32)),
        ("TestDomain", "2", (0x66EEE).to_bytes(32, "big"), bytes.fromhex("00112233445566778899aabbccddeeff00112233"), None),
    ]
    rows = []
    for name, version, chain_be, contract, salt in cases:
        m, take = _setup_real_keccak_machine(img, rel)
        out_buf = X.HEAP_BASE + 0x1000
        dom_buf = X.HEAP_BASE + 0x2000
        r = bytearray([0xA5] * 144)
        struct.pack_into("<Q", r, 0, 1 if chain_be is not None else 0)
        if chain_be is not None:
            r[8:40] = chain_be[::-1]
        for off, s in ((40, name), (64, version)):
            if s is not None:
                b = s.encode("utf-8")
                p = take(max(len(b), 1), 16)
                if b:
                    m.memory.put_bytes(p, b)
                struct.pack_into("<QQQ", r, off, len(b), p, len(b))
            else:
                struct.pack_into("<Q", r, off, 1 << 63)
        r[88] = 1 if contract is not None else 0
        if contract is not None:
            r[89:109] = contract
        r[109] = 1 if salt is not None else 0
        if salt is not None:
            r[110:142] = salt
        m.memory.put_bytes(dom_buf, bytes(r))
        m.run(VA_EIP712_DOMAIN_SEP, {X.RDI: out_buf, X.RSI: dom_buf})
        sep = m.memory.bytes_at(out_buf, 32).hex()
        inp = "|".join([
            name.encode("utf-8").hex() if name is not None else "-",
            version.encode("utf-8").hex() if version is not None else "-",
            chain_be.hex() if chain_be is not None else "-",
            contract.hex() if contract is not None else "-",
            salt.hex() if salt is not None else "-",
        ])
        rows.append(("eip712_domain", hex(VA_EIP712_DOMAIN_SEP), inp, sep))
    return rows


def run_envelope_folds(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    for kind, fva, callee, want_loc in (
        ("vault_transfer_fold", VA_VAULT_TRANSFER_FOLD, 0x2C39AB0, 0x643BB20),
        ("withdraw3_fold", VA_WITHDRAW3_FOLD, 0x2C3BD50, 0x64304D8),
    ):
        for inner_tag in (0x1A2, 0, 21, 96, 146, 203, 417, 0x1A3):
            m = X.Machine(img)
            seen_loc: dict[str, int] = {}
            payload = struct.pack("<H", inner_tag) + bytes([(inner_tag * 7 + i) & 0xFF for i in range(2, 0x70)])

            def hook_inner(m: X.Machine, payload=payload, seen_loc=seen_loc) -> None:
                seen_loc["loc"] = m.memory.read(m.regs[X.RSP] + 24, 8)
                m.memory.put_bytes(m.regs[X.RDI], payload)

            m.calls[callee] = hook_inner
            out_buf = X.HEAP_BASE + 0x4000
            arg_rdx = X.HEAP_BASE + 0x5000
            m.memory.put_bytes(arg_rdx, bytes(range(20)))
            m.run(fva, {X.RDI: out_buf, X.RSI: 0x1111, X.RDX: arg_rdx, X.RCX: 0x2222})
            outer_byte = m.memory.read(out_buf, 1)
            out_pay = m.memory.bytes_at(out_buf + 0x10, 0x70)
            if seen_loc["loc"] != want_loc:
                raise ValueError(f"{kind} Location mismatch: {hex(seen_loc['loc'])} != {hex(want_loc)}")
            pay_sha = hashlib.sha256(out_pay).hexdigest() if outer_byte == 0x0F else "-"
            rows.append((
                kind,
                hex(fva),
                f"{inner_tag}|{payload.hex()}",
                f"outer={hex(outer_byte)}|loc={hex(seen_loc['loc'])}|pay_sha256={pay_sha}",
            ))
    return rows


def run_user_outcome_guards(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    for enabled in (0, 1):
        for paused in (0, 1):
            for is_vault in (0, 1):
                if enabled == 1 and paused == 0 and is_vault == 0:
                    continue
                m = X.Machine(img)

                def hook_vault_lookup(m: X.Machine, is_vault=is_vault) -> None:
                    m.memory.write(m.regs[X.RDI], 1, 0 if is_vault else 1)

                m.calls[0x1D65FC0] = hook_vault_lookup
                out_buf, act_buf, usr_buf, ctx_buf = (
                    X.HEAP_BASE + 0x6000,
                    X.HEAP_BASE + 0x7000,
                    X.HEAP_BASE + 0x8000,
                    X.HEAP_BASE + 0x9000,
                )
                m.memory.write(ctx_buf + 0x2A9, 1, enabled)
                m.memory.write(ctx_buf + 0x2A8, 1, paused)
                m.memory.write(ctx_buf + 0xA18, 8, 1 << 63)
                m.memory.write(ctx_buf + 0xA20, 8, 1)
                m.run(VA_USER_OUTCOME_NODE, {X.RDI: out_buf, X.RSI: act_buf, X.RDX: usr_buf, X.RCX: ctx_buf})
                b0 = m.memory.read(out_buf, 1)
                tag = m.memory.read(out_buf + 0x10, 2)
                sub = m.memory.read(out_buf + 0x12, 1)
                rows.append((
                    "user_outcome_guard",
                    hex(VA_USER_OUTCOME_NODE),
                    f"{enabled}|{paused}|{is_vault}",
                    f"outer={hex(b0)}|tag={tag}|sub={sub}",
                ))
    return rows


def generate_all() -> str:
    img = X.load_image()
    rel = img.relative()
    rows: list[tuple[str, str, str, str]] = []
    rows.extend(run_error_display_418(img))
    rows.extend(run_standalone_signer_92(img))
    rows.extend(run_multisig_payload_92(img))
    rows.extend(run_action_serializer_1(img))
    rows.extend(run_rmp_conn_id(img, rel))
    rows.extend(run_eip712_domain_sep(img, rel))
    rows.extend(run_envelope_folds(img))
    rows.extend(run_user_outcome_guards(img))
    lines = ["suite\tfde_va\tinput\toutput"]
    for suite, fva, inp, out in rows:
        lines.append(f"{suite}\t{fva}\t{inp}\t{out}")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    tsv = generate_all()
    count = len(tsv.splitlines()) - 1
    if args.write:
        OUT.write_text(tsv, encoding="utf-8")
        print(f"WROTE: {count} emulated #115 action-wire vectors -> {OUT.name}")
        return 0

    committed = OUT.read_text(encoding="utf-8")
    if committed != tsv:
        c_lines = committed.splitlines()
        t_lines = tsv.splitlines()
        for i, (cl, tl) in enumerate(zip(c_lines, t_lines), 1):
            if cl != tl:
                raise SystemExit(f"MISMATCH at line {i}:\n  committed={cl}\n  emulated ={tl}")
        raise SystemExit(f"MISMATCH line count: committed={len(c_lines)} emulated={len(t_lines)}")
    print(f"OK: {count} emulated #115 action-wire vectors match (9 FDEs, real #115 Keccak-256)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
