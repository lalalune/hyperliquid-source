#!/usr/bin/env python3
"""Live tools/x86_115.py differential emulation for RE-011-node115-evm-behavior-emulation.

Interprets 9 core node #115 `evm` FDEs (+ real #115 callees `0x38f9750` & `__udivti3`
`0x63efec0`) directly from `artifacts/node/115/hl-node` (SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) without executing the
captured binary:
  1. `0x46a0eb0` (`scaled_precompile_divisor_selector`, 241 B)
  2. `0x38e3b40` (`l1_block_number_precompile_0809`, 429 B)
  3. `0x38be030` (`read_precompile_dispatcher`, 1,124 B, calling real `0x38e3b40`)
  4. `0x3897560` (`Received` deposit log decoder, 510 B, calling real `0x38f9750`)
  5. `0x3897340` (`Transfer` deposit log decoder, 536 B, calling real `0x38f9750`)
  6. `0x5be2560` (`GasParams::new_spec` mode 13, 1,127 B) +
     `0x5be0720` (`mode13_intrinsic_gas_calc`, 915 B) +
     `0x2b93030` (`mode13_gas_admission`, 401 B, calling real `0x5be0720`)
  7. `0x36a08b0` (`bole_reserve_utilization`, 315 B, calling real `__udivti3` `0x63efec0`)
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
VECTORS_PATH = HERE / "vectors.tsv"
SUMMARY_PATH = HERE / "summary.json"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

RECV_TOPIC = bytes.fromhex("88a5966d370b9919b20f3e2c13ff65706f196a4e32cc2c12bf57088f88525874")
XFER_TOPIC = bytes.fromhex("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")

MEMCPY_SENTINEL = 0x7F000001
MEMCMP_SENTINEL = 0x7F000002
MEMSET_SENTINEL = 0x7F000003


def _alloc(m, size: int, align: int = 16) -> int:
    p = getattr(m, "_hp", x.HEAP_BASE + 0x1000)
    p = (p + align - 1) & ~(align - 1)
    m._hp = p + max(size, align)
    return p


def _reset(m) -> None:
    m.memory.reset()
    m._hp = x.HEAP_BASE + 0x1000


def _make_machine(img, rel: dict[int, int], real=(), patches=None):
    m = x.Machine(img, patches=patches)
    m.memory.statics.update(rel)
    m.real = frozenset(real)
    m.keep_rdx = True

    def malloc_hook(mach):
        mach.regs[x.RAX] = _alloc(mach, max(mach.regs[x.RDI], 16))

    def free_noop(mach):
        mach.regs[x.RAX] = 0

    m.slots[rel[0x64DF480]] = malloc_hook
    m.slots[rel[0x64DF4A0]] = free_noop
    m.slots[rel[0x64E1AC8]] = free_noop
    m.slots[rel[0x64E1AD0]] = free_noop

    m.memory.statics[0x64DF508] = MEMCPY_SENTINEL
    m.memory.statics[0x64DFB50] = MEMCMP_SENTINEL
    m.memory.statics[0x64DF750] = MEMSET_SENTINEL

    def memcpy_hook(mach):
        mach.memory.copy(mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX])
        mach.regs[x.RAX] = mach.regs[x.RDI]

    def memcmp_hook(mach):
        a = mach.memory.bytes_at(mach.regs[x.RDI], mach.regs[x.RDX])
        b = mach.memory.bytes_at(mach.regs[x.RSI], mach.regs[x.RDX])
        mach.regs[x.RAX] = 0 if a == b else (0xFFFFFFFF if a < b else 1)

    def memset_hook(mach):
        mach.memory.put_bytes(
            mach.regs[x.RDI], bytes([mach.regs[x.RSI] & 0xFF]) * mach.regs[x.RDX]
        )
        mach.regs[x.RAX] = mach.regs[x.RDI]

    m.slots[MEMCPY_SENTINEL] = memcpy_hook
    m.slots[MEMCMP_SENTINEL] = memcmp_hook
    m.slots[MEMSET_SENTINEL] = memset_hook
    return m


# ---- 1. 0x46a0eb0 scaled_precompile_divisor_selector ---------------------------------

def _run_scaled(img, rel, addr: bytes, patches=None) -> str:
    m = _make_machine(img, rel, patches=patches)
    _reset(m)
    p = _alloc(m, 32)
    m.memory.put_bytes(p, addr)
    m.run(0x46A0EB0, {x.RDI: p})
    rax, rdx = m.regs[x.RAX], m.regs[x.RDX]
    return "none" if rax == 0 else f"div:{rdx}"


def _scaled_cases() -> list[tuple[str, bytes]]:
    cases: list[tuple[str, bytes]] = []
    for last in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x11, 0xFF):
        a = bytearray(20)
        a[19] = last
        cases.append((f"std_0x{last:02x}", bytes(a)))
    # Single non-zero byte in every upper byte position 0..18 with last=0x01
    for pos in range(19):
        a = bytearray(20)
        a[pos] = 0x01
        a[19] = 0x01
        cases.append((f"dirty_byte_{pos}", bytes(a)))
    # Read precompile 0x0809 must not match
    a = bytearray(20)
    a[18] = 0x08
    a[19] = 0x09
    cases.append(("read_0x0809", bytes(a)))
    return cases


# ---- 2. 0x38e3b40 l1_block_number_precompile_0809 ------------------------------------

def _run_l1_block_number(img, rel, in_len: int, gas_limit: int, blk: int, patches=None) -> str:
    m = _make_machine(img, rel, patches=patches)
    _reset(m)
    out_p = _alloc(m, 64)
    ctx_p = _alloc(m, 64)
    inner_p = _alloc(m, 64)
    m.memory.write(inner_p + 0x28, 8, blk)
    m.memory.write(ctx_p + 0x30, 8, inner_p)
    inp_p = _alloc(m, max(in_len, 16))
    m.run(0x38E3B40, {x.RDI: out_p, x.RSI: ctx_p, x.RDX: inp_p, x.RCX: in_len, x.R8: gas_limit})
    w0 = m.memory.read(out_p, 8)
    w1 = m.memory.read(out_p + 8, 8)
    w2 = m.memory.read(out_p + 16, 8)
    w4 = m.memory.read(out_p + 32, 8)
    if w0 == 0 and w1 == 0x8000000000000001:
        return "oog"
    raw = m.memory.bytes_at(w1, w2)
    return f"ok:{w4}:{raw.hex()}"


def _l1_block_cases() -> list[tuple[str, int, int, int]]:
    return [
        ("empty_exact", 0, 2056, 0),
        ("empty_ok_42", 0, 2056, 42),
        ("empty_ok_extra", 0, 5000, 0x0123456789ABCDEF),
        ("empty_ok_max", 0, 2056, (1 << 64) - 1),
        ("empty_oog_total_minus1", 0, 2055, 42),
        ("empty_oog_preflight_exact", 0, 1000, 42),
        ("empty_oog_preflight_minus1", 0, 999, 42),
        ("empty_oog_zero", 0, 0, 42),
        ("len1_exact", 1, 2089, 1),
        ("len1_oog_total", 1, 2088, 1),
        ("len1_oog_preflight", 1, 1032, 1),
        ("len32_exact", 32, 1000 + 33 * 64, 100),
        ("len32_oog_total", 32, 1000 + 33 * 64 - 1, 100),
        ("len32_oog_preflight", 32, 1000 + 33 * 32 - 1, 100),
        ("len64_exact", 64, 1000 + 33 * 96, 123456),
        ("len100_exact", 100, 1000 + 33 * 132, 999999),
        ("len100_oog_total", 100, 1000 + 33 * 132 - 1, 999999),
        ("len512_exact", 512, 1000 + 33 * 544, 777),
        ("len1024_exact", 1024, 1000 + 33 * 1056, 888),
        ("len1999_exact", 1999, 1000 + 33 * 2031, 1999),
        ("len1999_oog_total", 1999, 1000 + 33 * 2031 - 1, 1999),
        ("len2000_exact", 2000, 1000 + 33 * 2032, 2000),
        ("len2000_exact_maxblk", 2000, 1000 + 33 * 2032, (1 << 64) - 1),
        ("len2000_oog_total", 2000, 1000 + 33 * 2032 - 1, 2000),
        ("len2000_oog_preflight", 2000, 1000 + 33 * 2000 - 1, 2000),
        ("len2001_rejected_huge_gas", 2001, 10**12, 2001),
        ("len2048_rejected_huge_gas", 2048, 10**12, 2048),
        ("len10000_rejected_huge_gas", 10000, 10**12, 10000),
    ]


# ---- 3. 0x38be030 read_precompile_dispatcher (calling real 0x38e3b40) ----------------

def _run_read_dispatch(
    img, rel, addr: bytes, disabled_addr: bytes | None, gas_limit: int, blk: int, patches=None
) -> str:
    m = _make_machine(img, rel, real={0x38E3B40}, patches=patches)
    for idx in range(21):
        vt = 0x646E4E0 + idx * 0x20
        cb = rel.get(vt + 0x18)
        if cb and cb != 0x38E3B40:
            def mk_cb(cva):
                def fn(mach):
                    outp = mach.regs[x.RDI]
                    mach.memory.write(outp, 8, 0xCAFE000000000000 | cva)
                    mach.memory.write(outp + 8, 8, 0)
                    mach.regs[x.RAX] = outp
                return fn
            m.slots[cb] = mk_cb(cb)

    _reset(m)
    out_p = _alloc(m, 64)
    ctx_p = _alloc(m, 64)
    inner_p = _alloc(m, 64)
    set_p = _alloc(m, 32)
    m.memory.write(inner_p + 0x28, 8, blk)
    m.memory.write(ctx_p + 0x30, 8, inner_p)
    m.memory.write(ctx_p + 0x38, 8, set_p)
    if disabled_addr is None:
        m.memory.write(set_p, 8, 0)
        m.memory.write(set_p + 8, 8, 0)
    else:
        node_p = _alloc(m, 0x100)
        m.memory.put_bytes(node_p + 0x08, disabled_addr)
        m.memory.write(node_p + 0xE6, 2, 1)  # len = 1 leaf
        m.memory.write(set_p, 8, node_p)
        m.memory.write(set_p + 8, 8, 0)  # height = 0

    addr_p = _alloc(m, 32)
    m.memory.put_bytes(addr_p, addr)
    inp_p = _alloc(m, 16)
    m.run(0x38BE030, {x.RDI: out_p, x.RSI: ctx_p, x.RDX: addr_p, x.RCX: inp_p, x.R8: 0, x.R9: gas_limit})
    hit = m.memory.read(out_p, 8)
    if hit == 0:
        return "miss"
    w0 = m.memory.read(out_p + 8, 8)
    w1 = m.memory.read(out_p + 16, 8)
    w2 = m.memory.read(out_p + 24, 8)
    w4 = m.memory.read(out_p + 40, 8)
    if w0 == 0 and w1 == 0x8000000000000001:
        return "oog"
    if (w0 >> 48) == 0xCAFE:
        return f"cb:{hex(w0 & 0xFFFFFFFFFFFF)}"
    raw = m.memory.bytes_at(w1, w2)
    return f"ok:{w4}:{raw.hex()}"


def _rp_addr(suffix: int) -> bytes:
    a = bytearray(20)
    a[18] = (suffix >> 8) & 0xFF
    a[19] = suffix & 0xFF
    return bytes(a)


def _read_dispatch_cases() -> list[tuple[str, bytes, bytes | None, int, int]]:
    cases: list[tuple[str, bytes, bytes | None, int, int]] = []
    # All 21 registered read precompiles enabled
    for s in range(0x0800, 0x0815):
        cases.append((f"enabled_0x{s:04x}", _rp_addr(s), None, 5000, 777))
    # 0x0809 OOG via dispatcher
    cases.append(("enabled_0x0809_oog", _rp_addr(0x0809), None, 2055, 777))
    # Disabled read precompiles -> OOG without consulting callback
    for s in (0x0800, 0x0809, 0x0811, 0x0812, 0x0814):
        a = _rp_addr(s)
        cases.append((f"disabled_0x{s:04x}", a, a, 5000, 777))
    # Enabled 0x0809 when another address (0x0811) is disabled
    cases.append(("enabled_0x0809_other_disabled", _rp_addr(0x0809), _rp_addr(0x0811), 5000, 999))
    # Unknown addresses -> miss (even if present in disabled set)
    for name, a, dis in [
        ("unknown_0x07ff", _rp_addr(0x07FF), None),
        ("unknown_0x0815", _rp_addr(0x0815), None),
        ("unknown_0x0815_in_disabled", _rp_addr(0x0815), _rp_addr(0x0815)),
        ("unknown_0x0900", _rp_addr(0x0900), None),
        ("unknown_dirty_high", bytes([1]) + _rp_addr(0x0809)[1:], None),
    ]:
        cases.append((name, a, dis, 5000, 777))
    return cases


# ---- 4 & 5. 0x3897560 (Received) and 0x3897340 (Transfer) ----------------------------

def _run_deposit_log(img, rel, va: int, topics: list[bytes], data_bytes: bytes, patches=None) -> str:
    m = _make_machine(img, rel, real={0x38F9750}, patches=patches)
    _reset(m)
    out_p = _alloc(m, 0x80)
    t_p = _alloc(m, max(len(topics) * 32, 32))
    for i, t in enumerate(topics):
        m.memory.put_bytes(t_p + i * 32, t)
    d_p = _alloc(m, max(len(data_bytes), 16))
    if data_bytes:
        m.memory.put_bytes(d_p, data_bytes)
    m.run(va, {x.RDI: out_p, x.RSI: t_p, x.RDX: len(topics), x.RCX: d_p, x.R8: len(data_bytes)})
    tag = m.memory.read(out_p, 1)
    if tag == 0x0C:
        amt_limbs = [m.memory.read(out_p + 8 + i * 8, 8) for i in range(4)]
        amt_be = b"".join(struct.pack(">Q", amt_limbs[3 - i]) for i in range(4))
        u1 = m.memory.bytes_at(out_p + 0x28, 20).hex()
        if va == 0x3897340:
            u2 = m.memory.bytes_at(out_p + 0x3C, 20).hex()
            return f"ok:{u1}:{u2}:{amt_be.hex()}"
        return f"ok:{u1}:{amt_be.hex()}"
    return f"err:{tag}"


def _topic_addr(pad: int, fill: int) -> bytes:
    return bytes([pad] * 12 + [fill] * 20)


def _flip_byte(b: bytes, pos: int) -> bytes:
    ba = bytearray(b)
    ba[pos] ^= 1
    return bytes(ba)


def _received_cases() -> list[tuple[str, list[bytes], bytes]]:
    t1 = _topic_addr(0x00, 0x11)
    t1_dirty = _topic_addr(0xEE, 0x22)
    t_zero = bytes(32)
    t_max = bytes([0xFF] * 32)
    w_zero = bytes(32)
    w_one = bytes(31) + bytes([1])
    w_max = bytes([0xFF] * 32)
    w_pat = bytes(range(32))
    w_long = bytes(range(48))
    return [
        ("ok_zero_pad_zero_amt", [RECV_TOPIC, t1], w_zero),
        ("ok_zero_pad_one_amt", [RECV_TOPIC, t1], w_one),
        ("ok_dirty_pad_max_amt", [RECV_TOPIC, t1_dirty], w_max),
        ("ok_zero_addr_pat", [RECV_TOPIC, t_zero], w_pat),
        ("ok_max_addr_long_data", [RECV_TOPIC, t_max], w_long),
        ("ok_exact_32_seq", [RECV_TOPIC, _topic_addr(0xAB, 0xCD)], bytes(range(10, 42))),
        ("ok_33_bytes_extra_ignored", [RECV_TOPIC, t1], w_pat + b"\xff"),
        ("ok_64_bytes_extra_ignored", [RECV_TOPIC, t1], w_pat + bytes([0xAA] * 32)),
        ("err_topics_0", [], w_zero),
        ("err_topics_1", [RECV_TOPIC], w_zero),
        ("err_topics_3", [RECV_TOPIC, t1, t1], w_zero),
        ("err_topics_4", [RECV_TOPIC, t1, t1, t1], w_zero),
        ("err_topics_0_short_data", [], b""),
        ("err_sig_wrong_transfer", [XFER_TOPIC, t1], w_zero),
        ("err_sig_zero", [w_zero, t1], w_zero),
        ("err_sig_flip_b0", [_flip_byte(RECV_TOPIC, 0), t1], w_zero),
        ("err_sig_flip_b15", [_flip_byte(RECV_TOPIC, 15), t1], w_zero),
        ("err_sig_flip_b16", [_flip_byte(RECV_TOPIC, 16), t1], w_zero),
        ("err_sig_flip_b31", [_flip_byte(RECV_TOPIC, 31), t1], w_zero),
        ("err_sig_before_short", [XFER_TOPIC, t1], b"\x00" * 5),
        ("err_short_0", [RECV_TOPIC, t1], b""),
        ("err_short_1", [RECV_TOPIC, t1], b"\x01"),
        ("err_short_16", [RECV_TOPIC, t1], bytes(16)),
        ("err_short_31", [RECV_TOPIC, t1], bytes(31)),
    ]


def _transfer_cases() -> list[tuple[str, list[bytes], bytes]]:
    u1 = _topic_addr(0x00, 0x11)
    u2 = _topic_addr(0x00, 0x22)
    u1_dirty = _topic_addr(0xEE, 0xAA)
    u2_dirty = _topic_addr(0xDD, 0xBB)
    w_zero = bytes(32)
    w_one = bytes(31) + bytes([1])
    w_max = bytes([0xFF] * 32)
    w_pat = bytes(range(32))
    w_long = bytes(range(48))
    return [
        ("ok_basic_zero", [XFER_TOPIC, u1, u2], w_zero),
        ("ok_basic_one", [XFER_TOPIC, u1, u2], w_one),
        ("ok_dirty_pads_max", [XFER_TOPIC, u1_dirty, u2_dirty], w_max),
        ("ok_same_addr_pat", [XFER_TOPIC, u1, u1], w_pat),
        ("ok_long_data_48", [XFER_TOPIC, u1, u2], w_long),
        ("ok_zero_to_max", [XFER_TOPIC, bytes(32), bytes([0xFF] * 32)], w_pat),
        ("ok_33_bytes", [XFER_TOPIC, u1, u2], w_pat + b"\x99"),
        ("ok_64_bytes", [XFER_TOPIC, u1_dirty, u2], w_pat + bytes([0x55] * 32)),
        ("err_topics_0", [], w_zero),
        ("err_topics_1", [XFER_TOPIC], w_zero),
        ("err_topics_2", [XFER_TOPIC, u1], w_zero),
        ("err_topics_4", [XFER_TOPIC, u1, u2, u2], w_zero),
        ("err_topics_2_bad_sig_short", [RECV_TOPIC, u1], b""),
        ("err_sig_wrong_received", [RECV_TOPIC, u1, u2], w_zero),
        ("err_sig_zero", [w_zero, u1, u2], w_zero),
        ("err_sig_flip_b0", [_flip_byte(XFER_TOPIC, 0), u1, u2], w_zero),
        ("err_sig_flip_b15", [_flip_byte(XFER_TOPIC, 15), u1, u2], w_zero),
        ("err_sig_flip_b16", [_flip_byte(XFER_TOPIC, 16), u1, u2], w_zero),
        ("err_sig_flip_b31", [_flip_byte(XFER_TOPIC, 31), u1, u2], w_zero),
        ("err_sig_before_short", [RECV_TOPIC, u1, u2], bytes(10)),
        ("err_short_0", [XFER_TOPIC, u1, u2], b""),
        ("err_short_1", [XFER_TOPIC, u1, u2], b"\x01"),
        ("err_short_16", [XFER_TOPIC, u1, u2], bytes(16)),
        ("err_short_31", [XFER_TOPIC, u1, u2], bytes(31)),
    ]


# ---- 6. 0x5be2560 + 0x5be0720 + 0x2b93030 (mode-13 gas & admission) ------------------

def _run_mode13(
    img,
    rel,
    zeros: int,
    nonzeros: int,
    is_create: int,
    access_addrs: int,
    access_slots: int,
    auth_items: int,
    gas_limit: int,
    disable_floor: int,
    patches=None,
) -> str:
    m = _make_machine(img, rel, real={0x5BE0720}, patches=patches)
    _reset(m)
    m.run(0x5BE2560, {x.RDI: 13})
    gp_p = m.regs[x.RAX]
    gp_ptr_p = _alloc(m, 16)
    m.memory.write(gp_ptr_p, 8, gp_p)

    cd = b"\x00" * zeros + b"\x01" * nonzeros
    cd_p = _alloc(m, max(len(cd), 16))
    if cd:
        m.memory.put_bytes(cd_p, cd)

    # First run 0x5be0720 directly to capture (initial, floor)
    res_p = _alloc(m, 64)
    m.run(
        0x5BE0720,
        {
            x.RDI: res_p,
            x.RSI: gp_ptr_p,
            x.RDX: cd_p,
            x.RCX: len(cd),
            x.R8: is_create,
            x.R9: access_addrs,
        },
        stack=(access_slots, auth_items),
    )
    initial = m.memory.read(res_p, 8)
    floor = m.memory.read(res_p + 24, 8)

    # Next run 0x2b93030 (calling real 0x5be0720 natively) for admission tag!
    tx_p = _alloc(m, 0x200)
    m.memory.put_bytes(tx_p, bytes(0x200))
    m.memory.write(tx_p + 0x38, 8, cd_p)
    m.memory.write(tx_p + 0x40, 8, len(cd))
    m.memory.write(tx_p + 0xD0, 8, auth_items)
    m.memory.write(tx_p + 0xD8, 8, gas_limit)
    m.memory.write(tx_p + 0xFC, 1, 0 if is_create else 1)
    if access_addrs > 0:
        m.memory.write(tx_p + 0x111, 1, 1)
        al_p = _alloc(m, access_addrs * 0x30)
        m.memory.put_bytes(al_p, bytes(access_addrs * 0x30))
        # Put all access_slots into entry 0's +0x10 count field
        m.memory.write(al_p + 0x10, 8, access_slots)
        m.memory.write(tx_p + 0x98, 8, al_p)
        m.memory.write(tx_p + 0xA0, 8, access_addrs)
    out_adm = _alloc(m, 64)
    m.run(
        0x2B93030,
        {
            x.RDI: out_adm,
            x.RSI: tx_p,
            x.RDX: 13,
            x.RCX: gp_ptr_p,
            x.R8: disable_floor,
            x.R9: 0,
        },
        stack=(10**12,),
    )
    tag = m.memory.read(out_adm, 8)
    return f"{initial}:{floor}:{tag}"


def _mode13_cases() -> list[tuple[str, int, int, int, int, int, int, int, int]]:
    # (name, zeros, nonzeros, is_create, acc_a, acc_s, auth, gas_limit, disable_floor)
    return [
        ("empty_call_exact", 0, 0, 0, 0, 0, 0, 21000, 0),
        ("empty_call_minus1", 0, 0, 0, 0, 0, 0, 20999, 0),
        ("empty_call_zero", 0, 0, 0, 0, 0, 0, 0, 0),
        ("empty_create_exact", 0, 0, 1, 0, 0, 0, 53000, 0),
        ("empty_create_minus1", 0, 0, 1, 0, 0, 0, 52999, 0),
        ("z10_call_exact_floor", 10, 0, 0, 0, 0, 0, 21100, 0),
        ("z10_call_floor_minus1", 10, 0, 0, 0, 0, 0, 21099, 0),
        ("z10_call_floor_disabled_ok", 10, 0, 0, 0, 0, 0, 21040, 1),
        ("z10_call_floor_disabled_init_fail", 10, 0, 0, 0, 0, 0, 21039, 1),
        ("nz10_call_exact_floor", 0, 10, 0, 0, 0, 0, 21400, 0),
        ("nz10_call_floor_minus1", 0, 10, 0, 0, 0, 0, 21399, 0),
        ("nz10_call_init_minus1", 0, 10, 0, 0, 0, 0, 21159, 0),
        ("nz10_call_floor_disabled_ok", 0, 10, 0, 0, 0, 0, 21160, 1),
        ("nz100_call_exact_floor", 0, 100, 0, 0, 0, 0, 25000, 0),
        ("nz100_call_floor_minus1", 0, 100, 0, 0, 0, 0, 24999, 0),
        ("nz100_call_init_exact_floor_disabled", 0, 100, 0, 0, 0, 0, 22600, 1),
        ("nz100_call_init_minus1_floor_disabled", 0, 100, 0, 0, 0, 0, 22599, 1),
        ("mix_2z_3nz_call_ok", 2, 3, 0, 0, 0, 0, 21140, 0),
        ("mix_2z_3nz_call_floor_fail", 2, 3, 0, 0, 0, 0, 21139, 0),
        ("mix_2z_3nz_call_init_fail", 2, 3, 0, 0, 0, 0, 21055, 0),
        ("create_len1_word1_ok", 0, 1, 1, 0, 0, 0, 53018, 0),
        ("create_len1_word1_fail", 0, 1, 1, 0, 0, 0, 53017, 0),
        ("create_len31_word1_ok", 31, 0, 1, 0, 0, 0, 53126, 0),
        ("create_len32_word1_ok", 32, 0, 1, 0, 0, 0, 53130, 0),
        ("create_len33_word2_ok", 33, 0, 1, 0, 0, 0, 53136, 0),
        ("create_len33_word2_fail", 33, 0, 1, 0, 0, 0, 53135, 0),
        ("create_len64_word2_ok", 32, 32, 1, 0, 0, 0, 53644, 0),
        ("create_len65_word3_ok", 32, 33, 1, 0, 0, 0, 53662, 0),
        ("al_1addr_0slot_ok", 0, 0, 0, 1, 0, 0, 23400, 0),
        ("al_1addr_0slot_fail", 0, 0, 0, 1, 0, 0, 23399, 0),
        ("al_1addr_1slot_ok", 0, 0, 0, 1, 1, 0, 25300, 0),
        ("al_1addr_1slot_fail", 0, 0, 0, 1, 1, 0, 25299, 0),
        ("al_2addr_3slot_ok", 0, 0, 0, 2, 3, 0, 31500, 0),
        ("al_2addr_3slot_fail", 0, 0, 0, 2, 3, 0, 31499, 0),
        ("al_5addr_10slot_ok", 4, 8, 0, 5, 10, 0, 52144, 0),
        ("al_5addr_10slot_fail", 4, 8, 0, 5, 10, 0, 52143, 0),
        ("auth1_ok", 0, 0, 0, 0, 0, 1, 46000, 0),
        ("auth1_fail", 0, 0, 0, 0, 0, 1, 45999, 0),
        ("auth3_ok", 0, 0, 0, 0, 0, 3, 96000, 0),
        ("auth3_fail", 0, 0, 0, 0, 0, 3, 95999, 0),
        ("full_mix_create_al_auth_ok", 2, 3, 1, 2, 3, 1, 88558, 0),
        ("full_mix_create_al_auth_fail", 2, 3, 1, 2, 3, 1, 88557, 0),
        ("floor_gt_init_with_al_ok", 0, 500, 0, 1, 1, 0, 41000, 0),
        ("floor_gt_init_with_al_floor_fail", 0, 500, 0, 1, 1, 0, 40999, 0),
        ("floor_gt_init_with_al_disabled_ok", 0, 500, 0, 1, 1, 0, 33300, 1),
        ("floor_gt_init_with_al_disabled_fail", 0, 500, 0, 1, 1, 0, 33299, 1),
        ("large_zero_payload_ok", 256, 0, 0, 0, 0, 0, 23560, 0),
        ("large_zero_payload_floor_fail", 256, 0, 0, 0, 0, 0, 23559, 0),
    ]


# ---- 7. 0x36a08b0 BOLE reserve utilization (calling real __udivti3 0x63efec0) --------

def _run_bole_util(img, rel, a: int, ia: int, b: int, ib: int, patches=None) -> str:
    m = _make_machine(img, rel, real={0x63EFEC0}, patches=patches)
    _reset(m)
    rec_p = _alloc(m, 0xC0)
    out_p = _alloc(m, 32)
    m.memory.put_bytes(rec_p, bytes(0xC0))
    m.memory.write(rec_p + 0x40, 8, a)
    m.memory.write(rec_p + 0x58, 8, ia)
    m.memory.write(rec_p + 0x60, 8, b)
    m.memory.write(rec_p + 0x78, 8, ib)
    m.run(0x36A08B0, {x.RDI: out_p, x.RSI: rec_p})
    tag = m.memory.read(out_p, 1)
    val = m.memory.read(out_p + 8, 8)
    if tag == 0:
        return f"ok:{val}"
    err_code = m.memory.read(out_p + 1, 1)
    return f"err:{err_code}"


def _bole_util_cases() -> list[tuple[str, int, int, int, int]]:
    e14 = 10**14
    return [
        ("zero_zero", 0, e14, 0, e14),
        ("zero_over_100", 0, e14, 100, e14),
        ("half_exact", 50, e14, 100, e14),
        ("full_exact", 100, e14, 100, e14),
        ("over_100_clamped", 150, e14, 100, e14),
        ("one_third", 1, e14, 3, e14),
        ("two_thirds", 2, e14, 3, e14),
        ("half_index_ratio", 50, 2 * e14, 100, e14),
        ("quarter_index_ratio", 25, e14, 50, 2 * e14),
        ("ceil_borrowed_nonzero_rem", 1, 1, 10, e14),
        ("borrowed_nonzero_supplied_zero", 10, e14, 0, e14),
        ("small_indices_zero_supplied", 0, 1, 1, 1),
        ("large_balanced", 10**12, e14, 2 * 10**12, e14),
        ("near_100pct", 999999, e14, 1000000, e14),
        ("overflow_borrowed_hi", (1 << 63), e14, 100, e14),
        ("overflow_supplied_hi", 10, e14, (1 << 63), e14),
    ]


def generate_rows(img, rel) -> list[dict]:
    rows: list[dict] = []

    for name, addr in _scaled_cases():
        out = _run_scaled(img, rel, addr)
        rows.append({"family": "scaled_precompile", "fde": "0x46a0eb0", "case": name, "input": addr.hex(), "output": out})

    for name, in_len, gas, blk in _l1_block_cases():
        out = _run_l1_block_number(img, rel, in_len, gas, blk)
        rows.append({"family": "l1_block_number", "fde": "0x38e3b40", "case": name, "input": f"{in_len},{gas},{blk}", "output": out})

    for name, addr, dis, gas, blk in _read_dispatch_cases():
        out = _run_read_dispatch(img, rel, addr, dis, gas, blk)
        dis_s = dis.hex() if dis is not None else "-"
        rows.append({"family": "read_dispatch", "fde": "0x38be030", "case": name, "input": f"{addr.hex()},{dis_s},{gas},{blk}", "output": out})

    for name, topics, data in _received_cases():
        out = _run_deposit_log(img, rel, 0x3897560, topics, data)
        inp = ";".join(t.hex() for t in topics) + "|" + data.hex()
        rows.append({"family": "decode_received", "fde": "0x3897560", "case": name, "input": inp, "output": out})

    for name, topics, data in _transfer_cases():
        out = _run_deposit_log(img, rel, 0x3897340, topics, data)
        inp = ";".join(t.hex() for t in topics) + "|" + data.hex()
        rows.append({"family": "decode_transfer", "fde": "0x3897340", "case": name, "input": inp, "output": out})

    for name, z, nz, cr, aa, as_, au, gl, df in _mode13_cases():
        out = _run_mode13(img, rel, z, nz, cr, aa, as_, au, gl, df)
        rows.append({"family": "mode13_gas", "fde": "0x5be2560+0x5be0720+0x2b93030", "case": name, "input": f"{z},{nz},{cr},{aa},{as_},{au},{gl},{df}", "output": out})

    for name, a, ia, b, ib in _bole_util_cases():
        out = _run_bole_util(img, rel, a, ia, b, ib)
        rows.append({"family": "bole_utilization", "fde": "0x36a08b0", "case": name, "input": f"{a},{ia},{b},{ib}", "output": out})

    return rows


def run_byte_patch_controls(img, rel) -> list[str]:
    """Patch 1 instruction byte inside each emulated #115 FDE and confirm output diverges."""
    passed: list[str] = []

    def patch_byte(va: int) -> dict[int, int]:
        off = img.offset(va)
        return {va: img.blob[off] ^ 0x01}

    # NC1: 0x46a0eb3: xor $0x01000000, %rax (imm byte at 0x46a0eb8 is 0x01)
    a01 = bytes(19) + b"\x01"
    if _run_scaled(img, rel, a01) == _run_scaled(img, rel, a01, patches=patch_byte(0x46A0EB8)):
        raise AssertionError("NC1 scaled_precompile patch did not change output")
    passed.append("NC1_patch_0x46a0eb8_scaled_precompile")

    # NC2: 0x38e3b4e: cmp $0x7d0, %rcx (imm high byte at 0x38e3b52 is 0x07 -> 0x06 = 1744)
    if _run_l1_block_number(img, rel, 2000, 1000 + 33 * 2032, 42) == _run_l1_block_number(
        img, rel, 2000, 1000 + 33 * 2032, 42, patches=patch_byte(0x38E3B52)
    ):
        raise AssertionError("NC2 l1_block_number patch did not change output")
    passed.append("NC2_patch_0x38e3b52_l1_block_number")

    # NC3: 0x38be044: xor $0x00080000, %rax (imm byte at 0x38be047 is 0x08)
    a0800 = _rp_addr(0x0800)
    if _run_read_dispatch(img, rel, a0800, None, 5000, 777) == _run_read_dispatch(
        img, rel, a0800, None, 5000, 777, patches=patch_byte(0x38BE047)
    ):
        raise AssertionError("NC3 read_dispatch patch did not change output")
    passed.append("NC3_patch_0x38be047_read_dispatch")

    # NC4: 0x389756e: cmp $0x2, %rdx (imm byte at 0x3897571 is 0x02)
    t_recv = [RECV_TOPIC, _topic_addr(0, 0x11)]
    if _run_deposit_log(img, rel, 0x3897560, t_recv, bytes(32)) == _run_deposit_log(
        img, rel, 0x3897560, t_recv, bytes(32), patches=patch_byte(0x3897571)
    ):
        raise AssertionError("NC4 decode_received patch did not change output")
    passed.append("NC4_patch_0x3897571_decode_received")

    # NC5: 0x389734e: cmp $0x3, %rdx (imm byte at 0x3897351 is 0x03)
    t_xfer = [XFER_TOPIC, _topic_addr(0, 0x11), _topic_addr(0, 0x22)]
    if _run_deposit_log(img, rel, 0x3897340, t_xfer, bytes(32)) == _run_deposit_log(
        img, rel, 0x3897340, t_xfer, bytes(32), patches=patch_byte(0x3897351)
    ):
        raise AssertionError("NC5 decode_transfer patch did not change output")
    passed.append("NC5_patch_0x3897351_decode_transfer")

    # NC6: 0x5be2578: mov $0x7d00, %r15d (imm byte at 0x5be257a is 0x00)
    if _run_mode13(img, rel, 0, 0, 1, 0, 0, 0, 53000, 0) == _run_mode13(
        img, rel, 0, 0, 1, 0, 0, 0, 53000, 0, patches=patch_byte(0x5BE257A)
    ):
        raise AssertionError("NC6 mode13_create patch did not change output")
    passed.append("NC6_patch_0x5be257a_mode13_create")

    # NC7: 0x2b93116: movq $0x3, (%rbx) (imm byte at 0x2b93119 is 0x03)
    if _run_mode13(img, rel, 0, 0, 0, 0, 0, 0, 20999, 0) == _run_mode13(
        img, rel, 0, 0, 0, 0, 0, 0, 20999, 0, patches=patch_byte(0x2B93119)
    ):
        raise AssertionError("NC7 mode13_admit patch did not change output")
    passed.append("NC7_patch_0x2b93119_mode13_admit")

    # NC8: 0x36a09b7: cmovb %rax, %r14 (opcode byte at 0x36a09b9 is 0x42 -> 0x43 cmovae)
    e14 = 10**14
    if _run_bole_util(img, rel, 50, e14, 100, e14) == _run_bole_util(
        img, rel, 50, e14, 100, e14, patches=patch_byte(0x36A09B9)
    ):
        raise AssertionError("NC8 bole_utilization patch did not change output")
    passed.append("NC8_patch_0x36a09b9_bole_utilization")

    return passed


def _serialize_tsv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["family", "fde", "case", "input", "output"], delimiter="\t", lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--vectors", type=Path, default=VECTORS_PATH)
    args = ap.parse_args()

    img = x.load_image()
    rel = img.relative()
    rows = generate_rows(img, rel)
    tsv_text = _serialize_tsv(rows)

    if args.generate:
        VECTORS_PATH.write_text(tsv_text)
        by_family: dict[str, int] = {}
        for r in rows:
            by_family[r["family"]] = by_family.get(r["family"], 0) + 1
        summary = {
            "schema_version": 1,
            "packet": "RE-011-node115-evm-behavior-emulation",
            "component": "evm",
            "target_sha256": TARGET_SHA256,
            "total_vectors": len(rows),
            "emulated_fdes": [
                "0x46a0eb0",
                "0x38e3b40",
                "0x38be030",
                "0x3897560",
                "0x3897340",
                "0x5be2560",
                "0x5be0720",
                "0x2b93030",
                "0x36a08b0",
            ],
            "native_helper_callees": ["0x38f9750", "0x63efec0"],
            "vectors_by_family": by_family,
            "vectors_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
            "byte_patch_controls": 8,
        }
        SUMMARY_PATH.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        print(f"Generated {len(rows)} live emulated #115 evm vectors into {VECTORS_PATH.name}")
        return

    committed = args.vectors.read_text()
    if committed != tsv_text:
        raise ValueError(f"Live #115 emulation output differs from {args.vectors}")

    controls = run_byte_patch_controls(img, rel) if args.self_test else []
    print(
        f"OK: {len(rows)} emulated #115 evm vectors match across 9 FDEs "
        f"(+ 2 native callees; {len(controls)}/8 byte-patch controls rejected)"
    )


if __name__ == "__main__":
    main()
