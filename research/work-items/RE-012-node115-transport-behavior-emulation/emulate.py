#!/usr/bin/env python3
"""RE-012 node #115: live emulated #115 machine-code differential vectors for transport.

Runs pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
tools/x86_115.py (the captured binary is never executed; its bytes are read as data after
the SHA-256 check in x86_115):

  1. decompress_lz4 (0x477f8c0, 2,658 B, calling real #115 0x477e5c0, 276 B):
     36 framing/LZ4 vectors (truncated header, limit boundary, empty, short/extended
     literals, RLE/overlapping/non-overlapping/extended matches, multi-sequence blocks,
     zero-offset, history underflow, literal truncation, output overflow).
  2. IpSemaphore::try_acquire (0x4770f40, 409 B):
     16 IP admission vectors (closed bit, global exhausted, global+per-IP acquire with
     atomic permit decrement by 2, per-IP denial rollback via 0x5ce5310, refcount drop).
  3. ProfiledRwLock site-row collapse (0x477c6b0, 450 B):
     14 rw_lock dedup/collapse vectors (empty, singleton, unique, adjacent dupes, triples,
     mixed lengths, empty-string keys, swap-incoming-into-retained-slot semantics).
  4. <Vec<WireSignature> as bincode::Encode>::encode (0x232d9e0, 251 B):
     14 peer-stream wire-signature vectors (len=0..4 with 72-byte element forwarding,
     length-encode error tags 0..7, element-encode error early-exit).
  5. NodeIp serde visitors (0x2674690 visit_str, 47 B; 0x26745e0 visit_bytes, 170 B;
     0x26a18b0 expecting, 25 B): 21 peer-stream NodeIp vectors.
  6. AlertConfig serde expectations (0x4783180 field, 25 B; 0x47831a0 struct, 25 B):
     2 rate-limiter AlertConfig vectors.
  7. <TcpGreeting as Debug>::fmt (0x2b40880, 253 B):
     6 peer-stream greeting Debug vectors (struct name, 3 field names/offsets, compact/alt).
  8. Listener frame_len_diag (0x2600090, 120 B):
     6 framing diagnostic budget vectors (0x2710 = 10,000 budget, write ok/err/exhausted).

Plus 10 #115 byte-patch mutation controls (every single patch MUST alter emulated rows).

Usage:
    python3 research/work-items/RE-012-node115-transport-behavior-emulation/emulate.py --write
    python3 research/work-items/RE-012-node115-transport-behavior-emulation/emulate.py --self-test
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT_TSV = HERE / "vectors.tsv"
OUT_JSON = HERE / "records.json"

# Local decode wrapper for `lock cmpxchg r/m8, r8` (0x477105b) without modifying tools/x86_115.py
SHARED_DECODE = X.decode


def _decode_with_cmpxchg8(read, va):
    try:
        return SHARED_DECODE(read, va)
    except X.EvidenceError:
        raw = bytes(read(va, 16))
    p = 1 if raw[0] == 0xF0 else 0
    rex = raw[p] if 0x40 <= raw[p] <= 0x4F else 0
    p += 1 if rex else 0
    if not (raw[0] == 0xF0 and rex in (0, 0x41) and raw[p : p + 2] == b"\x0f\xb0"):
        raise
    sub = raw[: p + 1] + b"\xb1" + raw[p + 2 :]
    row = SHARED_DECODE(lambda at, count: sub[at - va : at - va + count], va)
    if not (row.op == "cmpxchg" and row.b == ("r", X.RCX)):
        raise ValueError(f"unexpected cmpxchg8 at {hex(va)}")
    row.width = 1
    return row


X.decode = _decode_with_cmpxchg8

VA_LZ4_DECOMPRESS = 0x477F8C0
VA_LZ4_OVERLAP_COPY = 0x477E5C0
VA_LZ4_ERR_HEADER = 0x4775F10
VA_LZ4_ERR_LIMIT = 0x4775B40
VA_LZ4_ERR_DECOMPRESS = 0x477E770

VA_IP_SEM_TRY_ACQUIRE = 0x4770F40
VA_IP_SEM_PER_IP = 0x4774C50
VA_IP_SEM_ADD_PERMITS = 0x5CE5310

VA_RW_COLLAPSE = 0x477C6B0
VA_WIRE_SIG_VEC_ENCODE = 0x232D9E0
VA_VARINT_ENCODE_U64 = 0x2935E30
VA_WIRE_SIG_ITEM_ENCODE = 0x2CD80F0

VA_NODEIP_VISIT_STR = 0x2674690
VA_NODEIP_VISIT_BYTES = 0x26745E0
VA_NODEIP_EXPECTING = 0x26A18B0
VA_SERDE_UNKNOWN_VAR = 0x17FBBA0

VA_ALERT_FIELD_EXP = 0x4783180
VA_ALERT_STRUCT_EXP = 0x47831A0
VA_TCP_GREETING_DBG = 0x2B40880
VA_FRAME_LEN_DIAG = 0x2600090

# GOT slots observed directly in artifacts/node/115/hl-node
SLOT_ALLOC_RUST = 0x64DF598
SLOT_FREE_SDALLOCX = 0x64DF4A0
SLOT_MEMCPY = 0x64DF508
SLOT_MEMMOVE = 0x64DF568
SLOT_MEMSET = 0x64DF750
SLOT_BCMP = 0x64DF9F8
SLOT_FMT_WRITE = 0x64DF6F0
SLOT_FMT_DISPLAY_U64 = 0x64DF6E8
SLOT_BYTES_TO_STR = 0x64DF640
SLOT_ARC_DROP_SLOW = 0x64E21F8
SLOT_DBG_FIELD_2B408CF = 0x2B408CF + 7 + 0x399F1FA


def bind_slot(m: X.Machine, slot_va: int, hook, sid: int) -> int:
    target = 0xF0000000 + sid * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook
    return target


def make_bump_alloc(base: int = X.HEAP_BASE + 0x20000):
    cursor = [base]

    def alloc(n: int) -> int:
        addr = cursor[0]
        cursor[0] = (addr + max(n, 16) + 15) & ~15
        return addr

    return alloc


def _make_machine(img: X.Image, patches: dict[int, int] | None = None) -> X.Machine:
    return X.Machine(img, patches=patches or {})


def run_lz4_vectors(img: X.Image, patches: dict[int, int] | None = None) -> list[dict]:
    """Emulate real #115 decompress_lz4 (0x477f8c0) + real overlap copy (0x477e5c0)."""
    cases: list[tuple[str, bytes, int]] = [
        ("hdr_empty", b"", 64),
        ("hdr_1b", b"\x01", 64),
        ("hdr_2b", b"\x01\x00", 64),
        ("hdr_3b", b"\x01\x00\x00", 64),
        ("limit_exceeded_1", struct.pack("<I", 65) + b"\x00", 64),
        ("limit_exceeded_big", struct.pack("<I", 10_000_000) + b"\x00", 4_000_000),
        ("limit_exact_zero", struct.pack("<I", 0), 0),
        ("empty_ok", struct.pack("<I", 0), 64),
        ("lit_1b", struct.pack("<I", 1) + bytes([0x10]) + b"A", 64),
        ("lit_4b", struct.pack("<I", 4) + bytes([0x40]) + b"HL15", 64),
        ("lit_14b", struct.pack("<I", 14) + bytes([0xE0]) + b"0123456789abcd", 64),
        ("lit_15b", struct.pack("<I", 15) + bytes([0xF0, 0x00]) + b"abcdefghijklmno", 64),
        ("lit_16b", struct.pack("<I", 16) + bytes([0xF0, 0x01]) + b"0123456789abcdef", 64),
        ("lit_32b", struct.pack("<I", 32) + bytes([0xF0, 17]) + (b"X" * 32), 64),
        ("lit_270b", struct.pack("<I", 270) + bytes([0xF0, 255, 0]) + bytes(i & 0xFF for i in range(270)), 512),
        ("limit_exact_4b", struct.pack("<I", 4) + bytes([0x40]) + b"TEST", 4),
        ("match_nonoverlap_4", struct.pack("<I", 8) + bytes([0x40]) + b"ABCD" + struct.pack("<H", 4), 64),
        ("match_rle_1_5", struct.pack("<I", 5) + bytes([0x10]) + b"Z" + struct.pack("<H", 1), 64),
        ("match_rle_1_19", struct.pack("<I", 19) + bytes([0x1E]) + b"A" + struct.pack("<H", 1), 64),
        ("match_rle_ext_31", struct.pack("<I", 31) + bytes([0x1F]) + b"Q" + struct.pack("<H", 1) + bytes([11]), 64),
        ("match_overlap_2", struct.pack("<I", 10) + bytes([0x24]) + b"AB" + struct.pack("<H", 2), 64),
        ("match_overlap_3", struct.pack("<I", 15) + bytes([0x38]) + b"ABC" + struct.pack("<H", 3), 64),
        ("match_overlap_5", struct.pack("<I", 24) + bytes([0x5F]) + b"12345" + struct.pack("<H", 5) + bytes([0]), 64),
        ("multi_seq_18b", struct.pack("<I", 18) + bytes([0x62]) + b"HELLO_" + struct.pack("<H", 6) + bytes([0x60]) + b"WORLD!", 64),
        ("multi_seq_21b", struct.pack("<I", 21) + bytes([0x84]) + b"01234567" + struct.pack("<H", 8) + bytes([0x50]) + b"abcde", 64),
        ("match_nonoverlap_16", struct.pack("<I", 32) + bytes([0xFC, 1]) + b"0123456789ABCDEF" + struct.pack("<H", 16), 64),
        ("match_rle_ext_280", struct.pack("<I", 280) + bytes([0x1F]) + b"M" + struct.pack("<H", 1) + bytes([255, 5]), 512),
        ("underfill_4_of_10", struct.pack("<I", 10) + bytes([0x40]) + b"WXYZ", 64),
        ("err_zero_offset", struct.pack("<I", 10) + bytes([0x40]) + b"ABCD" + struct.pack("<H", 0), 64),
        ("err_history_underflow", struct.pack("<I", 10) + bytes([0x40]) + b"ABCD" + struct.pack("<H", 5), 64),
        ("err_trunc_literal", struct.pack("<I", 8) + bytes([0x80]) + b"ABC", 64),
        ("err_trunc_offset", struct.pack("<I", 10) + bytes([0x40]) + b"ABCD" + b"\x04", 64),
        ("err_trunc_lit_ext", struct.pack("<I", 20) + bytes([0xF0]), 64),
        ("err_out_overflow_lit", struct.pack("<I", 3) + bytes([0x50]) + b"ABCDE", 64),
        ("err_out_overflow_match", struct.pack("<I", 6) + bytes([0x40]) + b"ABCD" + struct.pack("<H", 4), 64),
        ("err_trunc_match_ext", struct.pack("<I", 40) + bytes([0x4F]) + b"ABCD" + struct.pack("<H", 4), 64),
    ]

    rows = []
    for name, blob, max_size in cases:
        alloc = make_bump_alloc()
        err_info = [None]

        def hook_alloc(m: X.Machine):
            m.regs[X.RAX] = alloc(m.regs[X.RSI])

        def hook_free(m: X.Machine):
            pass

        def hook_memmove(m: X.Machine):
            dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            if n:
                data = m.memory.bytes_at(src, n)
                m.memory.put_bytes(dst, data)
            m.regs[X.RAX] = dst

        def hook_memset(m: X.Machine):
            dst, val, n = m.regs[X.RDI], m.regs[X.RSI] & 0xFF, m.regs[X.RDX]
            if n:
                m.memory.put_bytes(dst, bytes([val]) * n)
            m.regs[X.RAX] = dst

        def hook_err_header(m: X.Machine):
            err_info[0] = ("Header", 0, 0, 0)
            m.regs[X.RAX] = 0xDEAD0001

        def hook_err_limit(m: X.Machine):
            err_info[0] = ("Limit", 0, 0, 0)
            m.regs[X.RAX] = 0xDEAD0002

        def hook_fmt_limit(m: X.Machine):
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 0, 1, 0))

        def hook_err_decompress(m: X.Machine):
            p = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RDI], 8))[0]
            tag, v1, v2 = struct.unpack("<QQQ", m.memory.bytes_at(p, 24))
            err_info[0] = ("Decompress", tag, v1, v2)
            m.regs[X.RAX] = 0xDEAD0003

        m = _make_machine(img, patches)
        m.calls = {
            VA_LZ4_ERR_HEADER: hook_err_header,
            VA_LZ4_ERR_LIMIT: hook_err_limit,
            VA_LZ4_ERR_DECOMPRESS: hook_err_decompress,
        }
        m.real = frozenset({VA_LZ4_OVERLAP_COPY})
        bind_slot(m, SLOT_ALLOC_RUST, hook_alloc, 1)
        bind_slot(m, SLOT_FREE_SDALLOCX, hook_free, 2)
        bind_slot(m, SLOT_MEMCPY, hook_memmove, 6)
        bind_slot(m, SLOT_MEMMOVE, hook_memmove, 3)
        bind_slot(m, SLOT_MEMSET, hook_memset, 4)
        bind_slot(m, SLOT_FMT_DISPLAY_U64, hook_fmt_limit, 5)

        ret_va = alloc(32)
        src_va = alloc(max(len(blob), 1))
        if blob:
            m.memory.put_bytes(src_va, blob)

        m.run(VA_LZ4_DECOMPRESS, {X.RDI: ret_va, X.RSI: src_va, X.RDX: len(blob), X.RCX: max_size})
        w0, w1, w2 = struct.unpack("<QQQ", m.memory.bytes_at(ret_va, 24))
        if w0 == 0x8000000000000000:
            kind, tag, v1, v2 = err_info[0]
            out_str = f"ERR:{kind}:{tag}"
        else:
            out_bytes = m.memory.bytes_at(w1, w2) if w2 else b""
            out_str = f"OK:{w2}:{out_bytes.hex()}"

        rows.append(
            {
                "fn": "decompress_lz4",
                "va": hex(VA_LZ4_DECOMPRESS),
                "case": name,
                "input": f"{max_size}:{blob.hex()}",
                "output": out_str,
            }
        )
    return rows


def run_ip_semaphore_vectors(img: X.Image, patches: dict[int, int] | None = None) -> list[dict]:
    """Emulate real #115 IpSemaphore::try_acquire (0x4770f40)."""
    cases = [
        ("closed_bit_only", 1, 2, True, 0),
        ("closed_with_permits", 5, 3, True, 0),
        ("closed_high_permits", 0x101, 2, True, 0),
        ("global_exhausted", 0, 2, True, 0),
        ("acquire_1_of_1", 2, 2, True, 0),
        ("acquire_1_of_2", 4, 2, True, 0),
        ("acquire_1_of_5", 10, 4, True, 0),
        ("acquire_1_of_100", 200, 2, True, 0),
        ("acquire_1_of_1000", 2000, 5, True, 0),
        ("per_ip_denied_tag0_from_1", 2, 2, False, 0),
        ("per_ip_denied_tag1_from_1", 2, 2, False, 1),
        ("per_ip_denied_tag0_from_5", 10, 2, False, 0),
        ("per_ip_denied_tag1_from_5", 10, 3, False, 1),
        ("per_ip_denied_tag0_from_50", 100, 2, False, 0),
        ("closed_refcount_2", 3, 2, False, 1),
        ("exhausted_refcount_4", 0, 4, False, 0),
    ]
    rows = []
    for name, init_state, init_arc, per_ip_ok, per_ip_err in cases:
        alloc = make_bump_alloc()
        rollback_calls = [0]
        per_ip_calls = [0]

        def hook_per_ip(m: X.Machine):
            per_ip_calls[0] += 1
            out_p = m.regs[X.RDI]
            if per_ip_ok:
                m.memory.put_bytes(out_p, struct.pack("<QI", 0xABCD0000, 1))
            else:
                m.memory.put_bytes(out_p, struct.pack("<QB", 0, per_ip_err))

        def hook_add_permits(m: X.Machine):
            rollback_calls[0] += 1
            lock_ptr = m.regs[X.RDI]
            n_permits = m.regs[X.RSI]
            sem_state_addr = lock_ptr + 0x20
            cur = struct.unpack("<Q", m.memory.bytes_at(sem_state_addr, 8))[0]
            m.memory.put_bytes(sem_state_addr, struct.pack("<Q", cur + (n_permits << 1)))
            m.memory.put_bytes(lock_ptr, b"\x00")

        def hook_arc_drop(m: X.Machine):
            pass

        m = _make_machine(img, patches)
        m.calls = {
            VA_IP_SEM_PER_IP: hook_per_ip,
            VA_IP_SEM_ADD_PERMITS: hook_add_permits,
        }
        bind_slot(m, SLOT_ARC_DROP_SLOW, hook_arc_drop, 1)

        arc_va = alloc(0x60)
        sem_va = alloc(0x80)
        ret_va = alloc(0x40)
        m.memory.put_bytes(arc_va, struct.pack("<Q", init_arc))
        m.memory.put_bytes(arc_va + 0x10, b"\x00" * 8)
        m.memory.put_bytes(arc_va + 0x30, struct.pack("<Q", init_state))
        m.memory.put_bytes(sem_va, struct.pack("<Q", arc_va))

        m.run(VA_IP_SEM_TRY_ACQUIRE, {X.RDI: ret_va, X.RSI: sem_va, X.RDX: 0x0100007F})
        out_arc, out_b8, out_ip_ptr, out_ip_cnt = struct.unpack("<QQQI", m.memory.bytes_at(ret_va, 28))
        final_state = struct.unpack("<Q", m.memory.bytes_at(arc_va + 0x30, 8))[0]
        final_arc = struct.unpack("<Q", m.memory.bytes_at(arc_va, 8))[0]

        if out_arc != 0:
            res = f"SOME:permits_after={final_state>>1}:arc={final_arc}:per_ip={per_ip_calls[0]}:rb={rollback_calls[0]}"
        else:
            res = f"NONE:tag={out_b8 & 0xFF}:permits_after={final_state>>1}:closed={final_state&1}:arc={final_arc}:per_ip={per_ip_calls[0]}:rb={rollback_calls[0]}"

        rows.append(
            {
                "fn": "ip_semaphore_try_acquire",
                "va": hex(VA_IP_SEM_TRY_ACQUIRE),
                "case": name,
                "input": f"state={init_state},arc={init_arc},per_ip_ok={int(per_ip_ok)},err={per_ip_err}",
                "output": res,
            }
        )
    return rows


def run_rw_collapse_vectors(img: X.Image, patches: dict[int, int] | None = None) -> list[dict]:
    """Emulate real #115 ProfiledRwLock site-row collapse (0x477c6b0)."""
    cases: list[tuple[str, list[tuple[str, int]]]] = [
        ("empty", []),
        ("single", [("a", 10)]),
        ("two_unique", [("a", 10), ("b", 20)]),
        ("two_same", [("a", 10), ("a", 20)]),
        ("three_unique", [("a", 1), ("b", 2), ("c", 3)]),
        ("three_same", [("k", 1), ("k", 2), ("k", 3)]),
        ("leading_dupe", [("a", 1), ("a", 2), ("b", 3)]),
        ("trailing_dupe", [("a", 1), ("b", 2), ("b", 3)]),
        ("middle_dupe", [("a", 1), ("b", 2), ("b", 3), ("c", 4)]),
        ("two_dupe_groups", [("a", 1), ("a", 2), ("b", 3), ("b", 4)]),
        ("non_adjacent_same", [("a", 1), ("b", 2), ("a", 3)]),
        ("empty_keys_dupe", [("", 100), ("", 200), ("x", 300)]),
        ("long_keys_dupe", [("compute_write/apply_block", 11), ("compute_write/apply_block", 22), ("compute_read/other", 33)]),
        ("mixed_lengths", [("a", 1), ("aa", 2), ("aa", 3), ("aaa", 4), ("a", 5)]),
    ]
    rows = []
    for name, items in cases:
        alloc = make_bump_alloc()
        freed = [0]

        def hook_bcmp(m: X.Machine):
            a, b, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            ba = m.memory.bytes_at(a, n) if n else b""
            bb = m.memory.bytes_at(b, n) if n else b""
            m.regs[X.RAX] = 0 if ba == bb else 1

        def hook_free(m: X.Machine):
            freed[0] += 1

        m = _make_machine(img, patches)
        bind_slot(m, SLOT_BCMP, hook_bcmp, 1)
        bind_slot(m, SLOT_FREE_SDALLOCX, hook_free, 2)

        buf_va = alloc(max(len(items) * 0x30, 0x30))
        for i, (k, val) in enumerate(items):
            kb = k.encode("utf-8")
            if kb:
                kva = alloc(len(kb))
                m.memory.put_bytes(kva, kb)
                cap = len(kb)
            else:
                kva = 1
                cap = 0
            m.memory.put_bytes(buf_va + i * 0x30, struct.pack("<QQQQQQ", cap, kva, len(kb), val, val + 1000, val + 2000))

        vec_va = alloc(24)
        m.memory.put_bytes(vec_va, struct.pack("<QQQ", len(items), buf_va, len(items)))
        m.run(VA_RW_COLLAPSE, {X.RDI: vec_va})

        _, ptr_out, len_out = struct.unpack("<QQQ", m.memory.bytes_at(vec_va, 24))
        out_items = []
        for i in range(len_out):
            cap, kva, klen, va1, va2, va3 = struct.unpack("<QQQQQQ", m.memory.bytes_at(ptr_out + i * 0x30, 0x30))
            ks = m.memory.bytes_at(kva, klen).decode("utf-8") if klen else ""
            out_items.append(f"{ks}:{va1}")

        rows.append(
            {
                "fn": "rw_lock_collapse",
                "va": hex(VA_RW_COLLAPSE),
                "case": name,
                "input": ",".join(f"{k}:{v}" for k, v in items),
                "output": f"len={len_out};freed={freed[0]};items=" + ",".join(out_items),
            }
        )
    return rows


def run_wire_sig_vec_encode_vectors(img: X.Image, patches: dict[int, int] | None = None) -> list[dict]:
    """Emulate real #115 <Vec<WireSignature> as bincode::Encode>::encode (0x232d9e0)."""
    cases = [
        ("empty_ok", 0, 8, -1, 8),
        ("one_ok", 1, 8, -1, 8),
        ("two_ok", 2, 8, -1, 8),
        ("three_ok", 3, 8, -1, 8),
        ("four_ok", 4, 8, -1, 8),
        ("len_err_tag0", 2, 0, -1, 8),
        ("len_err_tag1", 2, 1, -1, 8),
        ("len_err_tag3", 2, 3, -1, 8),
        ("len_err_tag7", 2, 7, -1, 8),
        ("item0_err_tag0", 3, 8, 0, 0),
        ("item1_err_tag2", 3, 8, 1, 2),
        ("item2_err_tag5", 3, 8, 2, 5),
        ("item0_err_single", 1, 8, 0, 4),
        ("item3_err_last", 4, 8, 3, 1),
    ]
    rows = []
    for name, n_items, len_tag, fail_idx, item_err_tag in cases:
        alloc = make_bump_alloc()
        seen_len = [None]
        seen_items: list[bytes] = []

        def hook_varint(m: X.Machine):
            seen_len[0] = m.regs[X.RCX]
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<I", len_tag) + b"\x00" * 28)

        def hook_item(m: X.Machine):
            idx = len(seen_items)
            item_bytes = m.memory.bytes_at(m.regs[X.RSI], 72)
            seen_items.append(item_bytes)
            tag = item_err_tag if idx == fail_idx else 8
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<I", tag) + b"\x00" * 28)

        m = _make_machine(img, patches)
        m.calls = {VA_VARINT_ENCODE_U64: hook_varint, VA_WIRE_SIG_ITEM_ENCODE: hook_item}
        buf_va = alloc(max(n_items * 72, 72))
        expected_items = []
        for i in range(n_items):
            blob = bytes((i * 37 + j) & 0xFF for j in range(72))
            expected_items.append(blob)
            m.memory.put_bytes(buf_va + i * 72, blob)
        vec_va = alloc(24)
        m.memory.put_bytes(vec_va, struct.pack("<QQQ", n_items, buf_va, n_items))
        ret_va = alloc(40)
        enc_va = alloc(16)

        m.run(VA_WIRE_SIG_VEC_ENCODE, {X.RDI: ret_va, X.RSI: vec_va, X.RDX: enc_va})
        ret_tag = struct.unpack("<I", m.memory.bytes_at(ret_va, 4))[0]
        item_hashes = [hashlib.sha256(b[:64]).hexdigest()[:8] for b in seen_items]
        exact_fwd = all(seen_items[i][:64] == expected_items[i][:64] for i in range(len(seen_items)))
        rows.append(
            {
                "fn": "wire_sig_vec_encode",
                "va": hex(VA_WIRE_SIG_VEC_ENCODE),
                "case": name,
                "input": f"n={n_items},len_tag={len_tag},fail_idx={fail_idx},item_tag={item_err_tag}",
                "output": f"ret={ret_tag};len_arg={seen_len[0]};calls={len(seen_items)};fwd64={int(exact_fwd)};h={','.join(item_hashes)}",
            }
        )
    return rows


def run_serde_visitor_vectors(img: X.Image, patches: dict[int, int] | None = None) -> list[dict]:
    """Emulate NodeIp::visit_str (0x2674690), visit_bytes (0x26745e0), and expecting (0x26a18b0, 0x4783180, 0x47831a0)."""
    rows = []
    str_cases = ["Ip", "ip", "IP", "I", "", "Ip ", "Ip\x00", "Ipv4", "NodeIp", "pI"]

    for s in str_cases:
        alloc = make_bump_alloc()
        err_called = [0]

        def hook_unknown(m: X.Machine):
            err_called[0] += 1
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<B", 0) + b"\x00" * 31)

        m = _make_machine(img, patches)
        m.calls = {VA_SERDE_UNKNOWN_VAR: hook_unknown}
        raw = s.encode("utf-8")
        sva = alloc(max(len(raw), 1))
        if raw:
            m.memory.put_bytes(sva, raw)
        ret_va = alloc(40)
        m.run(VA_NODEIP_VISIT_STR, {X.RDI: ret_va, X.RSI: sva, X.RDX: len(raw)})
        tag = m.memory.bytes_at(ret_va, 1)[0]
        rows.append(
            {
                "fn": "nodeip_visit_str",
                "va": hex(VA_NODEIP_VISIT_STR),
                "case": repr(s),
                "input": raw.hex(),
                "output": f"OK:tag={tag}" if err_called[0] == 0 else "ERR:unknown_variant",
            }
        )

    byte_cases = [b"Ip", b"ip", b"IP", b"I", b"", b"Ip ", b"Ip\x00", b"\xff\xfe", b"Ipv4", b"NodeIp"]
    for raw in byte_cases:
        alloc = make_bump_alloc()
        err_called = [0]

        def hook_bytes_to_str(m: X.Machine):
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 0, m.regs[X.RSI], m.regs[X.RDX]))

        def hook_unknown(m: X.Machine):
            err_called[0] += 1
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<B", 0) + b"\x00" * 31)

        def hook_free(m: X.Machine):
            pass

        m = _make_machine(img, patches)
        m.calls = {VA_SERDE_UNKNOWN_VAR: hook_unknown}
        bind_slot(m, SLOT_BYTES_TO_STR, hook_bytes_to_str, 1)
        bind_slot(m, SLOT_FREE_SDALLOCX, hook_free, 2)
        sva = alloc(max(len(raw), 1))
        if raw:
            m.memory.put_bytes(sva, raw)
        ret_va = alloc(40)
        m.run(VA_NODEIP_VISIT_BYTES, {X.RDI: ret_va, X.RSI: sva, X.RDX: len(raw)})
        tag = m.memory.bytes_at(ret_va, 1)[0]
        rows.append(
            {
                "fn": "nodeip_visit_bytes",
                "va": hex(VA_NODEIP_VISIT_BYTES),
                "case": raw.hex() or "empty",
                "input": raw.hex(),
                "output": f"OK:tag={tag}" if err_called[0] == 0 else "ERR:unknown_variant",
            }
        )

    for fn_name, fn_va in [
        ("nodeip_expecting", VA_NODEIP_EXPECTING),
        ("alert_config_field_expecting", VA_ALERT_FIELD_EXP),
        ("alert_config_struct_expecting", VA_ALERT_STRUCT_EXP),
    ]:
        alloc = make_bump_alloc()
        captured = []

        def hook_write_str(m: X.Machine):
            captured.append(m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).decode("utf-8"))
            m.regs[X.RAX] = 0

        m = _make_machine(img, patches)
        wstr_target = 0xF0000100
        m.slots[wstr_target] = hook_write_str
        vtable_va = alloc(32)
        m.memory.put_bytes(vtable_va + 0x18, struct.pack("<Q", wstr_target))
        fmt_va = alloc(32)
        m.memory.put_bytes(fmt_va, struct.pack("<QQ", 0x1234, vtable_va))
        m.run(fn_va, {X.RDI: 0, X.RSI: fmt_va})
        rows.append(
            {
                "fn": fn_name,
                "va": hex(fn_va),
                "case": "expecting",
                "input": "",
                "output": "".join(captured),
            }
        )
    return rows


def run_tcp_greeting_debug_vectors(img: X.Image, patches: dict[int, int] | None = None) -> list[dict]:
    """Emulate <TcpGreeting as Debug>::fmt (0x2b40880)."""
    rows = []
    for alt in (0, 1):
        for fail_header in (0, 1):
            for vals in ([(0, 1, 0x7F000001), (1, 2, 0x0A000001)] if not fail_header else [(0, 1, 0)]):
                alloc = make_bump_alloc()
                events: list[str] = []

                def hook_write_str(m: X.Machine):
                    s = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).decode("utf-8")
                    events.append(f"W:{s}")
                    m.regs[X.RAX] = fail_header

                def hook_debug_field(m: X.Machine):
                    name = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).decode("utf-8")
                    off = m.regs[X.RCX] - obj_va if obj_va <= m.regs[X.RCX] < obj_va + 16 else -1
                    if off == -1:
                        inner = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RCX], 8))[0]
                        off = inner - obj_va
                    events.append(f"F:{name}@+{off}")
                    m.memory.put_bytes(m.regs[X.RDI] + 9, b"\x01")
                    m.regs[X.RAX] = m.regs[X.RDI]

                m = _make_machine(img, patches)
                bind_slot(m, SLOT_DBG_FIELD_2B408CF, hook_debug_field, 1)
                wstr_target = 0xF0000200
                m.slots[wstr_target] = hook_write_str
                vtable_va = alloc(32)
                m.memory.put_bytes(vtable_va + 0x18, struct.pack("<Q", wstr_target))
                fmt_va = alloc(32)
                flags_byte = 0x80 if alt else 0x00
                m.memory.put_bytes(fmt_va, struct.pack("<QQI", 0x1234, vtable_va, flags_byte << 16))
                obj_va = alloc(16)
                m.memory.put_bytes(obj_va, struct.pack("<BBI", vals[0], vals[1], vals[2]))
                m.run(VA_TCP_GREETING_DBG, {X.RDI: obj_va, X.RSI: fmt_va})
                ret = m.regs[X.RAX] & 0xFF
                rows.append(
                    {
                        "fn": "tcp_greeting_debug_fmt",
                        "va": hex(VA_TCP_GREETING_DBG),
                        "case": f"alt={alt},fail={fail_header},v={vals[0]}_{vals[1]}",
                        "input": f"alt={alt},fail={fail_header}",
                        "output": f"ret={ret};" + "|".join(events),
                    }
                )
    return rows


def run_frame_len_diag_vectors(img: X.Image, patches: dict[int, int] | None = None) -> list[dict]:
    """Emulate listener frame_len_diag (0x2600090, 120 B)."""
    rows = []
    cases = [
        ("ok_budget_plenty", 0, 9950, 0),
        ("ok_budget_1", 0, 1, 0),
        ("ok_budget_0_ellipsis_ok", 0, 0, 0),
        ("ok_budget_0_ellipsis_err", 0, 0, 1),
        ("write_err_budget_plenty", 1, 9950, 0),
        ("write_err_budget_0", 1, 0, 0),
    ]
    for name, w_ret, rem_after, ell_ret in cases:
        alloc = make_bump_alloc()
        init_budget = [None]
        ellipsis = []

        def hook_fmt_write(m: X.Machine):
            init_budget[0] = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RDI] + 8, 8))[0]
            m.memory.put_bytes(m.regs[X.RDI] + 8, struct.pack("<Q", rem_after))
            m.regs[X.RAX] = w_ret

        def hook_write_str(m: X.Machine):
            ellipsis.append(m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).decode("utf-8"))
            m.regs[X.RAX] = ell_ret

        m = _make_machine(img, patches)
        bind_slot(m, SLOT_FMT_WRITE, hook_fmt_write, 1)
        wstr_target = 0xF0000300
        m.slots[wstr_target] = hook_write_str
        vtable_va = alloc(32)
        m.memory.put_bytes(vtable_va + 0x18, struct.pack("<Q", wstr_target))
        fmt_va = alloc(32)
        m.memory.put_bytes(fmt_va, struct.pack("<QQ", 0x5678, vtable_va))
        val_va = alloc(16)
        m.memory.put_bytes(val_va, struct.pack("<Q", 11_000_001))

        m.run(VA_FRAME_LEN_DIAG, {X.RDI: val_va, X.RSI: fmt_va})
        ret = m.regs[X.RAX] & 0xFF
        rows.append(
            {
                "fn": "frame_len_diag",
                "va": hex(VA_FRAME_LEN_DIAG),
                "case": name,
                "input": f"w_ret={w_ret},rem={rem_after},ell_ret={ell_ret}",
                "output": f"ret={ret};budget={init_budget[0]};tail={''.join(ellipsis)}",
            }
        )
    return rows


def run_all(img: X.Image, patches: dict[int, int] | None = None) -> list[dict]:
    rows = []
    rows.extend(run_lz4_vectors(img, patches))
    rows.extend(run_ip_semaphore_vectors(img, patches))
    rows.extend(run_rw_collapse_vectors(img, patches))
    rows.extend(run_wire_sig_vec_encode_vectors(img, patches))
    rows.extend(run_serde_visitor_vectors(img, patches))
    rows.extend(run_tcp_greeting_debug_vectors(img, patches))
    rows.extend(run_frame_len_diag_vectors(img, patches))
    return rows


def format_tsv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["fn", "va", "case", "input", "output"], delimiter="\t", lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def run_mutation_controls(img: X.Image, baseline_rows: list[dict]) -> list[str]:
    """10 byte-patch controls across the #115 FDEs; every single patch MUST alter emulated output."""
    controls: list[tuple[str, dict[int, int], callable]] = [
        ("lz4_header_threshold", {0x477F8DC: 99}, run_lz4_vectors),
        ("lz4_limit_branch_invert", {0x477F8FD: 0x83}, run_lz4_vectors),
        ("ip_sem_closed_bit_mask", {0x4770F71: 0x02}, run_ip_semaphore_vectors),
        ("ip_sem_permit_threshold", {0x4770F7B: 10}, run_ip_semaphore_vectors),
        ("rw_collapse_min_len", {0x477C6CE: 99}, run_rw_collapse_vectors),
        ("wire_sig_ok_tag", {0x232DA12: 9}, run_wire_sig_vec_encode_vectors),
        ("nodeip_visit_str_magic", {0x2674699: 0x58}, run_serde_visitor_vectors),
        ("nodeip_visit_bytes_tag", {0x26745FD: 7}, run_serde_visitor_vectors),
        ("tcp_greeting_name_len", {0x2B408AD: 5}, run_tcp_greeting_debug_vectors),
        ("frame_len_diag_budget", {0x260009E: 0x34, 0x260009F: 0x12}, run_frame_len_diag_vectors),
    ]
    by_fn = {}
    for fn_runner in {c[2] for c in controls}:
        by_fn[fn_runner] = fn_runner(img, None)
    passed = []
    for name, patch_map, fn_runner in controls:
        mut_rows = fn_runner(img, patch_map)
        if mut_rows == by_fn[fn_runner]:
            raise AssertionError(f"Negative mutation control '{name}' did NOT alter emulated output!")
        passed.append(name)
    return passed


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    img = X.load_image()
    rows = run_all(img)
    tsv_text = format_tsv(rows)
    tsv_sha = hashlib.sha256(tsv_text.encode("utf-8")).hexdigest()

    by_fn: dict[str, int] = {}
    for r in rows:
        by_fn[r["fn"]] = by_fn.get(r["fn"], 0) + 1

    controls = run_mutation_controls(img, rows)

    summary = {
        "work_item": "RE-012-node115-transport-behavior-emulation",
        "component": "transport",
        "issue": 3911,
        "target_binary": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "total_vectors": len(rows),
        "vectors_by_fn": by_fn,
        "vectors_tsv_sha256": tsv_sha,
        "byte_patch_controls_rejected": len(controls),
        "byte_patch_control_names": controls,
        "emulated_fdes": [
            {"fn": "decompress_lz4", "va": "0x477f8c0", "bytes": 2658},
            {"fn": "lz4_overlap_copy", "va": "0x477e5c0", "bytes": 276},
            {"fn": "ip_semaphore_try_acquire", "va": "0x4770f40", "bytes": 409},
            {"fn": "rw_lock_collapse", "va": "0x477c6b0", "bytes": 450},
            {"fn": "wire_sig_vec_encode", "va": "0x232d9e0", "bytes": 251},
            {"fn": "nodeip_visit_str", "va": "0x2674690", "bytes": 47},
            {"fn": "nodeip_visit_bytes", "va": "0x26745e0", "bytes": 170},
            {"fn": "nodeip_expecting", "va": "0x26a18b0", "bytes": 25},
            {"fn": "alert_config_field_expecting", "va": "0x4783180", "bytes": 25},
            {"fn": "alert_config_struct_expecting", "va": "0x47831a0", "bytes": 25},
            {"fn": "tcp_greeting_debug_fmt", "va": "0x2b40880", "bytes": 253},
            {"fn": "frame_len_diag", "va": "0x2600090", "bytes": 120},
        ],
    }

    if args.write:
        OUT_TSV.write_text(tsv_text, encoding="utf-8", newline="\n")
        OUT_JSON.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"WROTE {len(rows)} live #115 emulated transport vectors across {len(by_fn)} entrypoints (12 FDEs); {len(controls)}/10 byte-patch controls rejected.")
        return

    committed_tsv = OUT_TSV.read_text(encoding="utf-8")
    if committed_tsv != tsv_text:
        raise AssertionError("Committed vectors.tsv differs from live #115 emulation!")
    committed_json = json.loads(OUT_JSON.read_text(encoding="utf-8"))
    if committed_json != summary:
        raise AssertionError("Committed records.json differs from live #115 emulation!")

    print(
        f"PASS: {len(rows)} live #115 emulated transport vectors across {len(by_fn)} entrypoints (12 FDEs), "
        f"{len(controls)}/10 byte-patch controls rejected, sha256={tsv_sha[:12]}."
    )


if __name__ == "__main__":
    main()
