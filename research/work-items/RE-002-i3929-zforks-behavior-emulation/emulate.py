#!/usr/bin/env python3
"""RE-002 #3929: Live x86_115.py differential emulation of 3 open node #115 z_forks functions.

Static only — the pinned #115 ELF is read and interpreted by tools/x86_115.py; never executed.
Covers:
  1. z_forks/reth-rpc-server-types (0x5bda990..0x5bdaabd, 301 B): rpc_err() + real #115
     const_hex::encode_prefixed (0x5bdb900) + serde_json::value::to_raw_value (0x5bda010) +
     serde_json string serializer (0x5bdad70) + "serializing String can't fail" panic (0x64bee70).
  2. z_forks/reth-ethereum-forks (0x5bd51a0..0x5bd5668, 1,224 B): ChainHardforks::insert() +
     all 25 EthereumHardfork enum names (0x64be9c8 / 0x940c50) + real #115 dedup/BTreeMap callees
     (0x5bcf360, 0x5bd18f0, 0x5bd4ea0, 0x5bc3e50, 0x5bc61d0, 0x5bc5930, 0x5bcf0e0, 0x144dcd0).
  3. z_forks/reth-rpc-eth-types (0x2355610..0x23558f1, 737 B): fee_history.rs:34:28 gas-used and
     effective-priority-fee collector across tx types 0..4, 128-bit fee arithmetic, and underflow panic.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, RAX, RCX, RDI, RDX, R8, RSI, load_image, Machine,
)

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS_PATH = HERE / "vectors.tsv"

RPC_ERR_VA = 0x5BDA990
CHAIN_HARDFORKS_INSERT_VA = 0x5BD51A0
FEE_HISTORY_COLLECT_VA = 0x2355610

EXPECTED_HARDFORKS = [
    "Frontier", "Homestead", "Dao", "Tangerine", "SpuriousDragon",
    "Byzantium", "Constantinople", "Petersburg", "Istanbul", "MuirGlacier",
    "Berlin", "London", "ArrowGlacier", "GrayGlacier", "Paris",
    "Shanghai", "Cancun", "Prague", "Osaka",
    "Bpo1", "Bpo2", "Bpo3", "Bpo4", "Bpo5", "Amsterdam",
]


class TrappedPanic(Exception):
    def __init__(self, tag: str, args: tuple[int, ...]):
        super().__init__(f"{tag}:{args}")
        self.tag = tag
        self.args_tuple = args


def make_machine(img, rel, real_callees=(), patches=None):
    m = Machine(img, patches=patches)
    m.real = set(m.real) | set(real_callees)
    mem = m.memory
    for k, v in rel.items():
        mem.statics[k] = v
    bump = [HEAP_BASE + 0x20000]
    alloc_sizes = {}

    def alloc_sz(sz: int) -> int:
        sz = max(1, (sz + 15) & ~15)
        p = bump[0]
        bump[0] += sz
        mem.put_bytes(p, bytes(sz))
        alloc_sizes[p] = sz
        return p

    def h_malloc(mm):
        mm.regs[RAX] = alloc_sz(mm.regs[RDI])

    def h_realloc(mm):
        old, sz = mm.regs[RDI], mm.regs[RSI]
        p = alloc_sz(sz)
        if old:
            mem.put_bytes(p, mem.bytes_at(old, min(sz, alloc_sizes.get(old, sz))))
        mm.regs[RAX] = p

    def h_free(mm):
        pass

    def h_memmove(mm):
        if mm.regs[RDX]:
            mem.put_bytes(mm.regs[RDI], mem.bytes_at(mm.regs[RSI], mm.regs[RDX]))
        mm.regs[RAX] = mm.regs[RDI]

    def h_memcmp(mm):
        a = mem.bytes_at(mm.regs[RDI], mm.regs[RDX])
        b = mem.bytes_at(mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = (0 if a == b else (-1 if a < b else 1)) & 0xFFFFFFFFFFFFFFFF

    def h_panic(tag: str):
        def _h(mm):
            raise TrappedPanic(tag, (mm.regs[RDI], mm.regs[RSI], mm.regs[RDX], mm.regs[RCX], mm.regs[R8]))
        return _h

    for va, fn in [
        (0x64DF480, h_malloc), (0x64DF588, h_realloc), (0x64DF4A0, h_free),
        (0x64DF568, h_memmove), (0x64DF508, h_memmove),
        (0x64DFB50, h_memcmp), (0x64DF9F8, h_memcmp),
        (0x64DF6A0, h_panic("unwrap_failed")),
        (0x64DF6C0, h_panic("index_oob")),
        (0x64DF490, h_panic("oom")),
        (0x64DF498, h_panic("capacity_overflow")),
        (0x64DF848, h_panic("sub_overflow")),
        (0x64DF6F8, h_panic("sub_overflow")),
        (0x64DF718, h_panic("add_overflow")),
        (0x64DF6E8, h_panic("panic_const")),
    ]:
        mem.statics[va] = va
        m.slots[va] = fn
        t = rel.get(va, 0)
        if t:
            m.slots[t] = fn
            m.calls[t] = fn

    # Deterministic cpuid cache (SSSE3 bit 0x200 = 0 -> exercises pure scalar path)
    cpuid_cell = HEAP_BASE + 0x100
    mem.write(cpuid_cell, 8, 1)
    mem.statics[0x64DFA60] = cpuid_cell
    return m, mem, alloc_sz


def verify_hardfork_table(img, rel) -> list[str]:
    names = []
    for i in range(len(EXPECTED_HARDFORKS)):
        ptr = rel[0x64BE9C8 + 8 * i]
        length = struct.unpack("<Q", img.blob[img.offset(0x940C50 + 8 * i):img.offset(0x940C50 + 8 * i) + 8])[0]
        names.append(img.blob[img.offset(ptr):img.offset(ptr) + length].decode("utf-8"))
    if names != EXPECTED_HARDFORKS:
        raise AssertionError(f"hardfork table mismatch: {names}")
    return names


def run_rpc_err_vectors(img, rel, patches=None) -> list[tuple[str, str, str, str]]:
    cases = [
        ("none_neg32000", -32000, None, False),
        ("none_neg32602", -32602, None, False),
        ("none_zero", 0, None, False),
        ("empty_bytes", -32000, b"", False),
        ("one_byte_00", 3, b"\x00", False),
        ("one_byte_0f", 3, b"\x0f", False),
        ("one_byte_ff", 3, b"\xff", False),
        ("four_bytes_deadbeef", -32000, bytes.fromhex("deadbeef"), False),
        ("revert_selector_and_word", 3, bytes.fromhex("08c379a0" + "00" * 28 + "00000020"), False),
        ("odd_len_17", -32603, bytes(range(17)), False),
        ("all_hex_nibbles", -32000, bytes.fromhex("0123456789abcdef"), False),
        ("panic_on_serialize_err", -32000, b"\xaa", True),
    ]
    rows = []
    for name, code, data, force_err in cases:
        real = [0x5BDB900, 0x5BDAD70] if force_err else [0x5BDB900, 0x5BDA010, 0x5BDAD70]
        m, mem, _ = make_machine(img, rel, real_callees=real, patches=patches)
        captured = {}

        def capture_err_obj(mm):
            raw_ptr, raw_len = mm.regs[RCX], mm.regs[R8]
            raw_s = mem.bytes_at(raw_ptr, raw_len).decode("utf-8") if raw_ptr else "-"
            c_i32 = mm.regs[RSI] & 0xFFFFFFFF
            if c_i32 >= 0x80000000:
                c_i32 -= 0x100000000
            captured["out"] = f"ok:{c_i32}:{raw_s}"

        m.calls[0x5BDBDD0] = capture_err_obj
        if force_err:
            def fail_raw(mm):
                # Write Err (discriminant 0 at +0, dummy err ptr at +8)
                mem.write(mm.regs[RDI], 8, 0)
                mem.write(mm.regs[RDI] + 8, 8, 0x1234)
            m.calls[0x5BDA010] = fail_raw

        out = HEAP_BASE + 0x1000
        msg_buf = HEAP_BASE + 0x1100
        msg = b"err"
        mem.put_bytes(msg_buf, msg)
        msg_str = HEAP_BASE + 0x1200
        mem.put_bytes(msg_str, struct.pack("<QQQ", len(msg), msg_buf, len(msg)))
        if data is None:
            d_ptr, d_len = 0, 0
        else:
            d_ptr = HEAP_BASE + 0x1300
            if data:
                mem.put_bytes(d_ptr, data)
            d_len = len(data)
        try:
            m.run(RPC_ERR_VA, {RDI: out, RSI: code & 0xFFFFFFFF, RDX: msg_str, RCX: d_ptr, R8: d_len})
            got = captured["out"]
        except TrappedPanic as tp:
            # Verify msg string + Location VA on unwrap_failed
            msg_va, msg_len, _, _, loc_va = tp.args_tuple
            txt = mem.bytes_at(msg_va, msg_len).decode("utf-8", "replace")
            got = f"panic:{tp.tag}:{txt}@{loc_va:#x}"

        # Independent Python oracle
        if force_err:
            want = "panic:unwrap_failed:serializing String can't fail@0x64bee70"
        elif data is None:
            want = f"ok:{code}:-"
        else:
            want = f"ok:{code}:\"0x{data.hex()}\""
        if patches is None and got != want:
            raise AssertionError(f"rpc_err {name}: got={got!r} want={want!r}")
        inp = f"code={code},data={data.hex() if data is not None else 'None'},force_err={int(force_err)}"
        rows.append(("reth-rpc-server-types", name, inp, got))
    return rows


def encode_fork_cond(kind: str, val: int = 0, act: int = 0, fblk=None, td: int = 0) -> bytes:
    if kind == "Block":
        return struct.pack("<QQ40x", 2, val)
    if kind == "Timestamp":
        return struct.pack("<QQ40x", 4, val)
    if kind == "Never":
        return struct.pack("<Q48x", 5)
    if kind == "TTD":
        tag = 1 if fblk is not None else 0
        limbs = [(td >> (64 * i)) & ((1 << 64) - 1) for i in range(4)]
        return struct.pack("<QQQQQQQ", tag, fblk or 0, act, *limbs)
    raise ValueError(kind)


def cond_sort_key(spec):
    kind = spec[0]
    if kind == "Block":
        return (0, spec[1])
    if kind == "TTD":
        _, act, fblk, td = spec
        return (1, act, 1 if fblk is not None else 0, fblk or 0, td)
    if kind == "Timestamp":
        return (2, spec[1])
    if kind == "Never":
        return (3,)
    raise ValueError(kind)


def run_hardforks_vectors(img, rel, patches=None) -> list[tuple[str, str, str, str]]:
    vtable_name = rel[0x64BE970 + 0x30]
    real = [0x5BCF360, 0x5BD18F0, 0x5BD4EA0, 0x5BCF0E0, 0x5BC3E50, 0x5BC61D0, 0x5BC5930, vtable_name]

    scenarios = [
        ("cross_variant_order", [
            (24, ("Never",)),
            (16, ("Timestamp", 1710338135)),
            (14, ("TTD", 15537393, 15537394, 58750000000000000000000)),
            (11, ("Block", 12965000)),
            (0,  ("Block", 0)),
            (17, ("Timestamp", 1746612311)),
        ]),
        ("block_boundaries", [
            (5, ("Block", (1 << 64) - 1)),
            (1, ("Block", 1)),
            (0, ("Block", 0)),
            (3, ("Block", 1150000)),
            (2, ("Block", 1150000)),  # equal block -> stable append after earlier equal
        ]),
        ("ttd_act_block_tiebreak", [
            (14, ("TTD", 200, None, 10)),
            (13, ("TTD", 100, None, 99999)),
            (12, ("TTD", 150, 151, 5)),
        ]),
        ("ttd_fork_block_none_vs_some", [
            (14, ("TTD", 100, 500, 10)),
            (13, ("TTD", 100, None, 999)),
            (12, ("TTD", 100, 200, 50)),
        ]),
        ("ttd_u256_all_4_limbs", [
            (13, ("TTD", 100, 200, (1 << 192) + 0)),
            (14, ("TTD", 100, 200, (1 << 192) + 2)),
            (15, ("TTD", 100, 200, (1 << 192) + 1)),
            (11, ("TTD", 100, 200, (1 << 128) + (1 << 64) - 1)),
            (12, ("TTD", 100, 200, (1 << 128) + (1 << 64))),
            (9,  ("TTD", 100, 200, (1 << 64) - 1)),
            (10, ("TTD", 100, 200, (1 << 64))),
        ]),
        ("timestamp_boundaries", [
            (18, ("Timestamp", (1 << 64) - 1)),
            (15, ("Timestamp", 0)),
            (17, ("Timestamp", 1746612311)),
            (16, ("Timestamp", 1710338135)),
        ]),
        ("dedup_replace_and_resort", [
            (16, ("Timestamp", 1710338135)),
            (17, ("Timestamp", 1746612311)),
            (0,  ("Block", 0)),
            (16, ("Block", 10)),          # Cancun moves from Timestamp to Block!
            (17, ("Timestamp", 100)),     # Prague updated to earlier Timestamp
            (0,  ("Never",)),             # Frontier moves from Block to Never!
        ]),
    ]

    rows = []
    for sname, ops in scenarios:
        m, mem, alloc_sz = make_machine(img, rel, real_callees=real, patches=patches)
        ch = HEAP_BASE + 0x4000
        vec_buf = alloc_sz(32 * 0x48)
        mem.put_bytes(ch, struct.pack("<QQQQQQ", 32, vec_buf, 0, 0, 0, 0))
        cond_addr = HEAP_BASE + 0x5000
        model: list[tuple[int, tuple]] = []

        for step_idx, (fid, spec) in enumerate(ops):
            if spec[0] == "Block":
                raw_c = encode_fork_cond("Block", val=spec[1])
            elif spec[0] == "Timestamp":
                raw_c = encode_fork_cond("Timestamp", val=spec[1])
            elif spec[0] == "Never":
                raw_c = encode_fork_cond("Never")
            else:
                raw_c = encode_fork_cond("TTD", act=spec[1], fblk=spec[2], td=spec[3])
            mem.put_bytes(cond_addr, raw_c)
            m.run(CHAIN_HARDFORKS_INSERT_VA, {RDI: ch, RSI: fid, RDX: cond_addr})

            # Independent Python oracle
            model = [x for x in model if x[0] != fid]
            pos = 0
            k_new = cond_sort_key(spec)
            while pos < len(model) and cond_sort_key(model[pos][1]) <= k_new:
                pos += 1
            model.insert(pos, (fid, spec))

            _, ptr, length = struct.unpack("<QQQ", mem.bytes_at(ch, 24))
            got_items = []
            for i in range(length):
                elem = mem.bytes_at(ptr + 0x48 * i, 0x48)
                f_id = mem.bytes_at(struct.unpack("<Q", elem[0:8])[0], 1)[0]
                tag = struct.unpack("<Q", elem[0x10:0x18])[0]
                got_items.append(f"{EXPECTED_HARDFORKS[f_id]}:{tag}")
            got = ",".join(got_items)
            want_items = []
            for mf, ms in model:
                t = (1 if ms[2] is not None else 0) if ms[0] == "TTD" else {"Block": 2, "Timestamp": 4, "Never": 5}[ms[0]]
                want_items.append(f"{EXPECTED_HARDFORKS[mf]}:{t}")
            want = ",".join(want_items)
            if patches is None and got != want:
                raise AssertionError(f"hardforks {sname} step {step_idx}: got={got} want={want}")
            rows.append(("reth-ethereum-forks", f"{sname}_{step_idx}", f"insert({EXPECTED_HARDFORKS[fid]},{spec[0]})", got))
    return rows


def run_fee_history_vectors(img, rel, patches=None) -> list[tuple[str, str, str, str]]:
    # Each case: (name, base_fee, start_idx, prev_cum_gas, txs[(tx_type, gas_price_or_max_fee, max_tip)], cum_gases)
    big = (1 << 70)
    cases = [
        ("empty_range", 100, 0, 0, [], []),
        ("legacy_above_base", 300, 0, 0, [(0, 500, 0)], [21000]),
        ("legacy_below_base_clamps_zero", 300, 0, 0, [(0, 299, 0)], [21000]),
        ("legacy_equal_base", 300, 0, 0, [(0, 300, 0)], [21000]),
        ("eip2930_type1", 300, 0, 0, [(1, 750, 0)], [25000]),
        ("eip1559_tip_capped_by_max_tip", 300, 0, 0, [(2, 800, 150)], [42000]),
        ("eip1559_tip_capped_by_diff", 300, 0, 0, [(2, 400, 250)], [42000]),
        ("eip1559_below_base_clamps_zero", 300, 0, 0, [(2, 200, 150)], [42000]),
        ("eip4844_and_7702", 500, 0, 0, [(3, 900, 100), (4, 650, 200)], [30000, 95000]),
        ("u128_high_bits_fees", 1000, 0, 0, [(0, big + 1500, 0), (2, big + 2000, big + 500)], [21000, 50000]),
        ("nonzero_start_and_prev_cum", 100, 1, 21000, [(0, 999, 0), (2, 500, 75), (1, 250, 0)], [21000, 63000, 100000]),
        ("cum_gas_underflow_panics", 100, 0, 50000, [(0, 500, 0)], [21000]),
    ]
    rows = []
    for name, base_fee, start_idx, prev_cum, txs, cum_gases in cases:
        m, mem, _ = make_machine(img, rel, patches=patches)
        n = len(txs)
        tx_buf = HEAP_BASE + 0x2000
        rc_buf = HEAP_BASE + 0x3000
        if n:
            mem.put_bytes(tx_buf, bytes(0x150 * n))
            mem.put_bytes(rc_buf, bytes(0x28 * n))
        for i, ((tt, fee, tip), cg) in enumerate(zip(txs, cum_gases)):
            base = tx_buf + 0x150 * i
            mem.put_bytes(base + 0x00, struct.pack("<QQ", tt, 0))
            if tt == 0:
                mem.put_bytes(base + 0x40, struct.pack("<QQ", fee & ((1 << 64) - 1), fee >> 64))
            else:
                mem.put_bytes(base + 0x50, struct.pack("<QQ", fee & ((1 << 64) - 1), fee >> 64))
                mem.put_bytes(base + 0x60, struct.pack("<QQ", tip & ((1 << 64) - 1), tip >> 64))
            mem.write(rc_buf + 0x28 * i + 0x18, 8, cg)
        bf_addr = HEAP_BASE + 0x3800
        mem.write(bf_addr, 8, base_fee)
        arg_addr = HEAP_BASE + 0x3900
        mem.put_bytes(arg_addr, struct.pack("<QQQQQQQQ", tx_buf, 0, rc_buf, 0, start_idx, n, bf_addr, prev_cum))
        out_addr = HEAP_BASE + 0x3A00
        mem.put_bytes(out_addr, bytes(24))

        try:
            m.run(FEE_HISTORY_COLLECT_VA, {RDI: out_addr, RSI: arg_addr})
            _, ptr, length = struct.unpack("<QQQ", mem.bytes_at(out_addr, 24))
            got_pairs = []
            for i in range(length):
                lo, hi, gas = struct.unpack("<QQQ", mem.bytes_at(ptr + 0x20 * i, 24))
                got_pairs.append(f"{lo + (hi << 64)}/{gas}")
            got = "ok:" + (",".join(got_pairs) or "-")
        except TrappedPanic as tp:
            got = f"panic:{tp.tag}@{tp.args_tuple[0]:#x}"

        # Independent Python oracle
        want_pairs = []
        pc = prev_cum
        underflow = False
        for i in range(start_idx, n):
            tt, fee, tip = txs[i]
            cg = cum_gases[i]
            if cg < pc:
                underflow = True
                break
            gas = cg - pc
            pc = cg
            if fee < base_fee:
                eff = 0
            elif tt < 2:
                eff = fee - base_fee
            else:
                eff = min(fee - base_fee, tip)
            want_pairs.append(f"{eff}/{gas}")
        want = "panic:sub_overflow@0x642d118" if underflow else "ok:" + (",".join(want_pairs) or "-")
        if patches is None and got != want:
            raise AssertionError(f"fee_history {name}: got={got!r} want={want!r}")
        rows.append(("reth-rpc-eth-types", name, f"base={base_fee},start={start_idx},n={n}", got))
    return rows


# 8 single-byte/short binary mutation controls: each MUST alter the derived vector table.
CONTROLS = [
    ("rpc_err_0x_prefix", 0x5BDB947, "3078", "3079", "rpc"),
    ("rpc_err_raw_branch", 0x5BDA9DC, "74", "75", "rpc"),
    ("hardforks_block_tag", 0x5BD5264, "02", "03", "hf"),
    ("hardforks_ttd_act_cmp", 0x5BD530A, "0f97", "0f92", "hf"),
    ("hardforks_ttd_u256_cmp", 0x5BD5357, "0f92", "0f97", "hf"),
    ("hardforks_ts_cmp", 0x5BD53A8, "77", "72", "hf"),
    ("fee_history_below_base", 0x23556B3, "72", "73", "fh"),
    ("fee_history_min_tip", 0x23556DC, "0f42", "0f47", "fh"),
]


def run_all(img, rel, patches=None, subset=None):
    rows = []
    if subset in (None, "rpc"):
        rows.extend(run_rpc_err_vectors(img, rel, patches))
    if subset in (None, "hf"):
        rows.extend(run_hardforks_vectors(img, rel, patches))
    if subset in (None, "fh"):
        rows.extend(run_fee_history_vectors(img, rel, patches))
    return rows


def format_tsv(rows) -> str:
    lines = ["fork\tcase\tinput\toutput"]
    for r in rows:
        lines.append("\t".join(r))
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    img = load_image()
    rel = img.relative()
    names = verify_hardfork_table(img, rel)
    rows = run_all(img, rel)
    text = format_tsv(rows)
    if args.write:
        VECTORS_PATH.write_text(text, encoding="utf-8")
    elif VECTORS_PATH.read_text(encoding="utf-8") != text:
        raise SystemExit("vectors.tsv differs from live #115 emulation")

    if args.self_test:
        for cname, va, old_hex, new_hex, subset in CONTROLS:
            old_b, new_b = bytes.fromhex(old_hex), bytes.fromhex(new_hex)
            off = img.offset(va)
            actual = img.blob[off:off + len(old_b)]
            if actual != old_b:
                raise AssertionError(f"control {cname} at {va:#x}: got {actual.hex()} want {old_b.hex()}")
            patch_map = {va + i: b for i, b in enumerate(new_b)}
            base_sub = [r for r in rows if (subset == "rpc" and r[0] == "reth-rpc-server-types")
                        or (subset == "hf" and r[0] == "reth-ethereum-forks")
                        or (subset == "fh" and r[0] == "reth-rpc-eth-types")]
            try:
                patched_sub = run_all(img, rel, patches=patch_map, subset=subset)
            except Exception:
                patched_sub = None
            if patched_sub == base_sub:
                raise AssertionError(f"control {cname} had no effect!")
        print(
            f"OK: {len(rows)} emulated #115 z_forks vectors match across 3 forks "
            f"({len(names)}/25 EthereumHardfork names verified; {len(CONTROLS)}/{len(CONTROLS)} "
            f"binary-mutation controls changed output)"
        )
    else:
        print(f"OK: {len(rows)} emulated #115 z_forks vectors match ({len(names)}/25 EthereumHardfork names)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
