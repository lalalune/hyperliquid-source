#!/usr/bin/env python3
"""RE-009 node #115: emulated #115 machine-code differential vectors for abci.

Executes pinned node #115 machine code inside the shared offline interpreter tools/x86_115.py
(the binary is never executed; its bytes are read as data after the SHA-256 check in x86_115):

  A. lt_hash_blake3_expand (0x36c6100 -> real #115 blake3 0x160b3a0/0x160b0e0/0x160ab60/0x1609f60):
     End-to-end #115 BLAKE3 2,048-byte XOF expansion across empty, 1B, 63B, 64B block, 65B, 128B,
     512B, 1023B, and ABCI canonical preimage payloads -> exact 2,048-byte XOF digest SHA-256 +
     first/last 16 bytes.
  B. lt_hash_serialize (0x36c5b50):
     Named-key ([ser+0xb]==1 -> 'n_elements', 'n_bytes', 'hash') vs positional ([ser+0xb]==0)
     MessagePack serialization of LtHash (n_elements, n_bytes, 2048-byte hash) + error propagation
     at every serializer stage.
  C. tracker_watermark_1 (0x27604d0) & tracker_watermark_2 (0x27605d0) (hash_signature_tracker.rs):
     Running unsigned max watermark [tracker+0x80], seal marker [tracker+0x90] when height==seal_target,
     and saturating prune cutoff height.saturating_sub(50_000) (0xc350) across boundary heights.
  D. engine_end_root_slow_1 (0x5a07ec0) (engine.rs):
     Post-block root cadence: magic multiplier height % 10_000 == 0, hardfork equality/underflow
     ([S+0x10e8]==1, [S+0x10f0]), mode == 2 fast-exit returning None (0x8000000000000000),
     and periodic cadence [S+0x39c8] across both 32-bit fast-div and 64-bit slow-div (> 2^32) heights.
  E. engine_evm_maintenance (0x4d98c40) (engine.rs):
     Daily EVM checkpoint tar (flag != 0) vs prune_lowest_evm_checkpoints (flag == 0, keep = 100 / 0x64)
     + exact .rodata error-message propagation on failure.
  F. state_zip_exact_slices (0x5618890, 0x5618990) (state.rs:340:21):
     Exact length-equality assertion (assert_eq!(lhs.len(), rhs.len())) with panic Location 0x64aa260
     on mismatch and min(lhs, rhs) delegation on match.
  G. state_restore_unwrap (0x564a680) (state.rs:102:40):
     Result discriminant (al & 1) unwrap guard returning Ok or panicking with Location 0x64767d8
     and 'called Result::unwrap() on an Err value' (0x92a732).
  H. state_loader_l123 (0x3c13520) (state.rs:123:37):
     Checkpoint loader tag == 1 Ok handoff vs tag != 1 fallback/error slot 0x64e73a0.
  I. state_restore_l76_82 (0x3c12800) (state.rs:76..82):
     Persisted checkpoint height [S+0x28] == requested height validation (match vs mismatch branch).
  J. abci_hash_live (0x2bb37c0) & state_exec_l460_live (0x22ec9b0) (abci_hash.rs & state.rs:460:78):
     State height [r15+0x28] -> encode tag 1 -> computed ABCI hash emission, and action status 0x1a2 (418) gate.
  K. state_hash_l193_live (0x26a2810) (state.rs:193..195):
     Serializer options dword 0x01000400 (named-key byte +11 = 1) and Duration -> f64 seconds
     (nanos / 1_000_000_000.0 + secs) with +Inf guard.

    python3 research/work-items/RE-009-node115-abci-behavior-emulation/emulate.py          # verify
    python3 research/work-items/RE-009-node115-abci-behavior-emulation/emulate.py --write  # regenerate
"""
from __future__ import annotations

import argparse
import hashlib
import math
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"
HEADER = "suite\tcase\toutcome\tprimary\tdetail"

VA_LT_HASH_BLAKE3 = 0x36C6100
VA_LT_HASH_SER = 0x36C5B50
VA_TRACKER_WM_1 = 0x27604D0
VA_TRACKER_WM_2 = 0x27605D0
VA_ENGINE_END_ROOT = 0x5A07EC0
VA_ENGINE_EVM_MAINT = 0x4D98C40
VA_ZIP_EXACT_1 = 0x5618890
VA_ZIP_EXACT_2 = 0x5618990
VA_STATE_UNWRAP = 0x564A680
VA_STATE_LOADER = 0x3C13520
VA_STATE_RESTORE_H = 0x3C12800
VA_ABCI_HASH_LIVE = 0x2BB37C0
VA_STATE_EXEC_460 = 0x22EC9B0
VA_STATE_HASH_L193 = 0x26A2810


def _bind_slot(m: X.Machine, slot_va: int, hook, sid: int) -> int:
    target = 0xF0000000 + sid * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook
    return target


def _make_base_machine(img: X.Image, rel: dict[int, int]) -> X.Machine:
    m = X.Machine(img)
    m.regs = [X.POISON] * 16
    for reg in X.CALLEE_SAVED:
        m.regs[reg] = 0x1111111111111100 + reg
    m.regs[X.RSP] = X.STACK_TOP - 0x100
    for sl, ad in rel.items():
        m.memory.statics[sl] = ad
    return m


# ---------------------------------------------------------------------------
# A. Real end-to-end #115 BLAKE3 2,048-byte XOF expansion (0x36c6100)
# ---------------------------------------------------------------------------
def run_lt_hash_blake3(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    all_fdes = frozenset(img.fde_ends.keys())
    cases: list[tuple[str, bytes]] = [
        ("empty", b""),
        ("one_byte_00", b"\x00"),
        ("one_byte_01", b"\x01"),
        ("one_byte_ff", b"\xff"),
        ("ascii_abc", b"abc"),
        ("abci_tag", b"hyperliquid-abci-115"),
        ("len_32", bytes(range(32))),
        ("len_63", bytes((i * 7 + 3) & 0xFF for i in range(63))),
        ("len_64_block", bytes((i * 11 + 5) & 0xFF for i in range(64))),
        ("len_65", bytes((i * 13 + 1) & 0xFF for i in range(65))),
        ("len_127", bytes((i * 19 + 2) & 0xFF for i in range(127))),
        ("len_128", bytes((i * 17 + 9) & 0xFF for i in range(128))),
        ("len_256", bytes((i * 23 + 7) & 0xFF for i in range(256))),
        ("len_512", bytes((i * 29 + 4) & 0xFF for i in range(512))),
        ("len_1023", bytes((i * 31 + 2) & 0xFF for i in range(1023))),
        ("abci_state_root_preimage", b"\x92\xa9abci_hash\xcd\x01\xa2" + bytes(range(32))),
        ("lt_hash_account_entry", b"\x93\xc4\x14" + bytes(range(20)) + b"\xcf\x00\x00\x00\x00\x00\x01\x86\xa0\x01"),
        ("lt_hash_storage_slot", b"\x92\xc4\x20" + bytes(range(32)) + b"\xc4\x20" + bytes(reversed(range(32)))),
    ]
    for name, payload in cases:
        m = _make_base_machine(img, rel)
        m.real = all_fdes

        def h_plat(m):
            m.regs[X.RAX] = 0  # Platform::Portable -> executes #115 portable BLAKE3 in hl-node

        def h_memset(m):
            dst, val, n = m.regs[X.RDI], m.regs[X.RSI] & 0xFF, m.regs[X.RDX]
            m.memory.put_bytes(dst, bytes([val]) * n)
            m.regs[X.RAX] = dst

        def h_memcpy(m):
            dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
            m.regs[X.RAX] = dst

        def h_dealloc(m):
            pass

        _bind_slot(m, 0x64DF488, h_plat, 1)
        _bind_slot(m, 0x64DF750, h_memset, 2)
        _bind_slot(m, 0x64DF508, h_memcpy, 3)
        _bind_slot(m, 0x64DF4A0, h_dealloc, 4)

        msg_va = X.HEAP_BASE + 0x200
        vec_va = X.HEAP_BASE + 0x100
        out_va = X.HEAP_BASE + 0x2000
        m.memory.put_bytes(msg_va, payload)
        m.memory.put_bytes(vec_va, struct.pack("<QQQ", 0, msg_va, len(payload)))
        m.run(VA_LT_HASH_BLAKE3, {X.RDI: out_va, X.RSI: vec_va})
        out = m.memory.bytes_at(out_va, 0x800)
        sha = hashlib.sha256(out).hexdigest()
        detail = f"len={len(payload)};head={out[:16].hex()};tail={out[-16:].hex()}"
        rows.append(("lt_hash_blake3_xof", name, "ok", sha, detail))
    return rows


# ---------------------------------------------------------------------------
# B. LtHash MessagePack serializer (0x36c5b50)
# ---------------------------------------------------------------------------
def run_lt_hash_serialize(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    configs = [
        ("named_ok_zero", 1, 0, 0, None),
        ("named_ok_vals", 1, 42, 1337, None),
        ("named_ok_max", 1, (1 << 63) - 1, (1 << 64) - 1, None),
        ("positional_ok_zero", 0, 0, 0, None),
        ("positional_ok_vals", 0, 1000, 65536, None),
        ("positional_ok_max", 0, (1 << 63) - 1, (1 << 64) - 1, None),
        ("named_err_struct_hdr", 1, 1, 2, "hdr"),
        ("named_err_key_n_elements", 1, 1, 2, "str:0"),
        ("named_err_val_n_elements", 1, 1, 2, "u64:0"),
        ("named_err_key_n_bytes", 1, 1, 2, "str:1"),
        ("named_err_val_n_bytes", 1, 1, 2, "u64:1"),
        ("named_err_key_hash", 1, 1, 2, "str:2"),
        ("named_err_bytes_hash", 1, 1, 2, "bytes"),
        ("positional_err_struct_hdr", 0, 1, 2, "hdr"),
        ("positional_err_val_0", 0, 1, 2, "u64:0"),
        ("positional_err_val_1", 0, 1, 2, "u64:1"),
        ("positional_err_bytes", 0, 1, 2, "bytes"),
    ]
    for name, is_named, n_elems, n_bytes, fail_at in configs:
        m = _make_base_machine(img, rel)
        events: list[str] = []
        str_idx = [0]
        u64_idx = [0]

        def h_write_map_hdr(m):
            out_va, _ser, nfields = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            events.append(f"map_hdr:{nfields}")
            if fail_at == "hdr":
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 1, 0xE1, 0))
            else:
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 2, 0, 0))

        def h_write_arr_hdr(m):
            out_va, _ser, nfields = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            events.append(f"arr_hdr:{nfields}")
            if fail_at == "hdr":
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 1, 0xE1, 0))
            else:
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 2, 0, 0))

        def h_write_str(m):
            _ser, ptr, ln = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            s = m.memory.bytes_at(ptr, ln).decode("ascii")
            idx = str_idx[0]
            str_idx[0] += 1
            events.append(f"k:{s}")
            if fail_at == f"str:{idx}":
                m.regs[X.RAX] = 1
                m.regs[X.RDX] = 0xE2 + idx
                m.keep_rdx = True
            else:
                m.regs[X.RAX] = 2

        def h_write_u64(m):
            out_va, _ser, val = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            idx = u64_idx[0]
            u64_idx[0] += 1
            events.append(f"u:{val}")
            if fail_at == f"u64:{idx}":
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 1, 0xE5 + idx, 0))
            else:
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 2, 0, 0))

        def h_write_bytes(m):
            out_va, _ser, ptr, ln = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX], m.regs[X.RCX]
            b = m.memory.bytes_at(ptr, ln)
            events.append(f"b:{ln}:{b[0]:02x}{b[-1]:02x}")
            if fail_at == "bytes":
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 0, 0xE9, 0))
            else:
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 4, 0, 0))

        m.calls[0x3D4F6D0] = h_write_map_hdr
        m.calls[0x3D50270] = h_write_arr_hdr
        m.calls[0x41C6110] = h_write_str
        m.calls[0x3D517E0] = h_write_u64
        m.calls[0x4199E30] = h_write_bytes

        ret_va = X.HEAP_BASE + 0x100
        lthash_va = X.HEAP_BASE + 0x1000
        ser_va = X.HEAP_BASE + 0x2000
        buf = bytearray(0x810)
        buf[0] = 0xAB
        buf[0x7FF] = 0xCD
        struct.pack_into("<QQ", buf, 0x800, n_elems, n_bytes)
        m.memory.put_bytes(lthash_va, bytes(buf))
        ser = bytearray(0x20)
        ser[0x0B] = is_named
        m.memory.put_bytes(ser_va, bytes(ser))
        m.memory.put_bytes(ret_va, bytes(0x20))

        m.run(VA_LT_HASH_SER, {X.RDI: ret_va, X.RSI: lthash_va, X.RDX: ser_va})
        w0, w1, _w2 = struct.unpack("<QQQ", m.memory.bytes_at(ret_va, 24))
        outcome = "ok" if fail_at is None else "err"
        rows.append(("lt_hash_serialize", name, outcome, f"tag={w0},w1={w1}", ",".join(events)))
    return rows


# ---------------------------------------------------------------------------
# C. HashSignatureTracker watermark / seal / prune (0x27604d0 & 0x27605d0)
# ---------------------------------------------------------------------------
def run_tracker_watermark(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    scenarios = [
        (0, 0, 100),
        (0, 1, 1),
        (100, 50, 100),
        (100, 100, 100),
        (100, 49_999, 50_000),
        (100, 50_000, 50_000),
        (100, 50_001, 50_000),
        (60_000, 55_000, 55_000),
        (60_000, 100_000, 999_999),
        (0, (1 << 64) - 1, (1 << 64) - 1),
        (10, (1 << 64) - 1, 0),
        ((1 << 64) - 1, 50_000, 50_000),
    ]
    for copy_name, fn_va in (("wm1_27604d0", VA_TRACKER_WM_1), ("wm2_27605d0", VA_TRACKER_WM_2)):
        for init_wm, height, seal_target in scenarios:
            m = _make_base_machine(img, rel)
            m.memory.statics[0x64F01D8] = 0
            captured = {}

            def h_record_map(m):
                out_va = m.regs[X.RDI]
                captured["rec_h"] = m.regs[X.RDX]
                captured["rec_loc"] = m.regs[X.R8]
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 0, 8, 0))

            def h_prune(m):
                out_va = m.regs[X.RDI]
                captured["prune_cutoff"] = m.regs[X.RDX]
                captured["prune_arg"] = m.regs[X.RCX]
                captured["prune_flag"] = m.regs[X.R8]
                captured["prune_loc"] = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RSP] + 8, 8))[0]
                m.memory.put_bytes(out_va, struct.pack("<QQQ", 0, 8, 0))

            m.calls[0x2DAF740] = h_record_map
            m.calls[0x28AC490] = h_prune
            m.calls[0x28ACED0] = h_prune
            _bind_slot(m, 0x64DF4A0, lambda m: None, 1)

            tracker_va = X.HEAP_BASE + 0x100
            ctx_va = X.HEAP_BASE + 0x400
            arg3_va = X.HEAP_BASE + 0x600
            tbuf = bytearray(0x100)
            struct.pack_into("<Q", tbuf, 0x80, init_wm)
            struct.pack_into("<H", tbuf, 0x90, 0)
            m.memory.put_bytes(tracker_va, bytes(tbuf))
            cbuf = bytearray(0x100)
            struct.pack_into("<Q", cbuf, 0x10, seal_target)
            m.memory.put_bytes(ctx_va, bytes(cbuf))

            m.run(fn_va, {X.RDI: tracker_va, X.RSI: height, X.RDX: arg3_va, X.RCX: ctx_va})
            new_wm = struct.unpack("<Q", m.memory.bytes_at(tracker_va + 0x80, 8))[0]
            seal_word = struct.unpack("<H", m.memory.bytes_at(tracker_va + 0x90, 2))[0]
            case_id = f"{copy_name}_wm{init_wm}_h{height}_s{seal_target}"
            primary = f"wm={new_wm},seal={seal_word},cutoff={captured['prune_cutoff']}"
            detail = f"rec_loc={hex(captured['rec_loc'])},prune_loc={hex(captured['prune_loc'])}"
            rows.append(("tracker_watermark", case_id, "ok", primary, detail))
    return rows


# ---------------------------------------------------------------------------
# D. Engine end-of-block root cadence (0x5a07ec0)
# ---------------------------------------------------------------------------
def run_engine_end_root(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    cases = [
        ("mode2_bypass_10000", 2, 10_000, 0, 0, 100),
        ("mode2_bypass_hf", 2, 500, 1, 500, 100),
        ("mode2_bypass_regular", 2, 123, 0, 0, 100),
        ("mod10k_0", 0, 0, 0, 0, 7),
        ("mod10k_10000", 0, 10_000, 0, 0, 7),
        ("mod10k_20000", 0, 20_000, 0, 0, 7),
        ("mod10k_9999_skip", 0, 9_999, 0, 0, 7),
        ("mod10k_10001_skip", 0, 10_001, 0, 0, 7),
        ("mod10k_big64_hit", 0, 10_000 * 500_000, 0, 0, 7),
        ("mod10k_big64_miss", 0, 10_000 * 500_000 + 1, 0, 0, 7),
        ("hf_exact_hit", 0, 1234, 1, 1234, 7),
        ("hf_future_skip", 0, 1233, 1, 1234, 7),
        ("hf_past_underflow", 0, 1235, 1, 1234, 7),
        ("hf_and_mod10k_hit", 0, 10_000, 1, 10_000, 7),
        ("periodic_32_hit", 0, 700, 0, 0, 100),
        ("periodic_32_miss", 0, 701, 0, 0, 100),
        ("periodic_64_hit", 0, 8_589_934_500, 0, 0, 100),
        ("periodic_64_miss", 0, 8_589_934_501, 0, 0, 100),
        ("periodic_1_always", 0, 42, 0, 0, 1),
    ]
    for name, mode, height, hf_present, hf_height, cadence in cases:
        m = _make_base_machine(img, rel)
        log = []

        def h_compute_hash(m):
            log.append("compute_hash")
            m.memory.put_bytes(m.regs[X.RDI], bytes([0x5A]) * 32)

        def h_record_hash(m):
            log.append(f"record_hash:{m.regs[X.RSI]}")

        def h_save_ckpt(m):
            ptr, ln = m.regs[X.RDX], m.regs[X.RCX]
            tag = m.memory.bytes_at(ptr, ln).decode("ascii", "replace")
            log.append(f"save_ckpt:{tag}")
            raise X.Halt("CAPTURED_SAVE_CKPT")

        m.calls[0x548DAD0] = h_compute_hash
        m.calls[0x5A03FA0] = h_record_hash
        m.calls[0x5485A60] = h_save_ckpt

        ret_va = X.HEAP_BASE + 0x100
        eng_va = X.HEAP_BASE + 0x1000
        state_va = X.HEAP_BASE + 0x4000
        ebuf = bytearray(0x600)
        struct.pack_into("<I", ebuf, 0x0, mode)
        struct.pack_into("<Q", ebuf, 0x450, state_va)
        m.memory.put_bytes(eng_va, bytes(ebuf))

        sbuf = bytearray(0x4000)
        struct.pack_into("<Q", sbuf, 0x28, height)
        struct.pack_into("<I", sbuf, 0x10E8, hf_present)
        struct.pack_into("<Q", sbuf, 0x10F0, hf_height)
        struct.pack_into("<Q", sbuf, 0x39C8, cadence)
        m.memory.put_bytes(state_va, bytes(sbuf))
        m.memory.put_bytes(ret_va, bytes(0x40))

        outcome = "ok"
        try:
            m.regs[X.RDI] = ret_va
            m.regs[X.RSI] = eng_va
            m.push(X.RETURN_SENTINEL)
            pc = VA_ENGINE_END_ROOT
            for _ in range(5000):
                if pc == X.RETURN_SENTINEL:
                    break
                if pc == 0x5A08351:
                    log.append("no_checkpoint")
                    break
                if pc in (0x5A08563, 0x5A0857C):
                    outcome = "panic"
                    log.append("hf_underflow_panic")
                    break
                row = X.decode(m.read_code, pc)
                pc = m.step(row)
        except X.Halt as exc:
            if str(exc) != "CAPTURED_SAVE_CKPT":
                raise
        except X.Panicked:
            outcome = "panic"

        if mode == 2:
            ret_tag = struct.unpack("<Q", m.memory.bytes_at(ret_va, 8))[0]
            log.append(f"mode2_ret={hex(ret_tag)}")
        rows.append(("engine_end_root", name, outcome, ",".join(log), f"h={height},cad={cadence}"))
    return rows


# ---------------------------------------------------------------------------
# E. Engine EVM checkpoint maintenance dispatch (0x4d98c40)
# ---------------------------------------------------------------------------
def run_engine_evm_maintenance(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    cases = [
        ("prune_ok", 0, False),
        ("prune_err", 0, True),
        ("tar_ok", 1, False),
        ("tar_err", 1, True),
        ("tar_flag_255_ok", 255, False),
        ("tar_flag_255_err", 255, True),
    ]
    for name, flag, is_err in cases:
        m = _make_base_machine(img, rel)
        events = []

        def h_now(m):
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQ", 1700000000, 0))

        def h_to_date(m):
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<I", 20261217))

        def h_prev_day(m):
            events.append(f"prev_day(day={m.regs[X.RDI]},delta={m.regs[X.RSI] & 0xFFFFFFFF:#x})")
            m.regs[X.RAX] = 20261216

        def h_tar_slot(m):
            out_va, date_arg = m.regs[X.RDI], m.regs[X.RDX] & 0xFFFFFFFF
            events.append(f"tar_evm_checkpoints(date={date_arg})")
            # 0x4d98cb3: xor eax,eax; cmp rax,[rsp+0x58]; jno 0x4d98df6 -> 0x8000000000000000 triggers OF=1 (Err)!
            if is_err:
                m.memory.put_bytes(out_va, struct.pack("<QQ", 0x8000000000000000, 0xBEEF))
            else:
                m.memory.put_bytes(out_va, struct.pack("<QQ", 0, 0))

        def h_prune_slot(m):
            keep = m.regs[X.RSI] & 0xFFFFFFFF
            events.append(f"prune_lowest_evm_checkpoints(keep={keep})")
            m.regs[X.RAX] = 0xBEEF if is_err else 0

        _bind_slot(m, 0x64E0990, h_now, 1)
        _bind_slot(m, 0x64E0AB8, h_to_date, 2)
        _bind_slot(m, 0x64E0AA0, h_prev_day, 3)
        _bind_slot(m, 0x64E9540, h_tar_slot, 4)
        _bind_slot(m, 0x64E9548, h_prune_slot, 5)
        _bind_slot(m, 0x64DF4A0, lambda m: None, 6)

        ctx_va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(ctx_va, bytes(0x100))
        m.regs[X.RDI] = ctx_va
        m.regs[X.RSI] = flag
        m.push(X.RETURN_SENTINEL)
        pc = VA_ENGINE_EVM_MAINT
        for _ in range(500):
            if pc == X.RETURN_SENTINEL:
                break
            if pc == 0x4D98CFA:
                events.append("err_lit:tar_evm_checkpoints_failed")
                break
            if pc == 0x4D98D9F:
                events.append("err_lit:prune_lowest_evm_checkpoints_failed")
                break
            if pc in (0x4D98DF6, 0x4D98E91):
                events.append("ok_return")
                break
            row = X.decode(m.read_code, pc)
            pc = m.step(row)
        rows.append(("engine_evm_maintenance", name, "err" if is_err else "ok", ",".join(events), f"flag={flag}"))
    return rows


# ---------------------------------------------------------------------------
# F. state_zip_exact_slices (0x5618890 & 0x5618990)
# ---------------------------------------------------------------------------
def run_state_zip_exact(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    pairs = [
        (0, 0),
        (1, 1),
        (5, 5),
        (100, 100),
        (0, 1),
        (1, 0),
        (3, 5),
        (100, 99),
    ]
    for copy_name, fn_va, del_va in (
        ("zip1_5618890", VA_ZIP_EXACT_1, 0x564BC00),
        ("zip2_5618990", VA_ZIP_EXACT_2, 0x564B740),
    ):
        for l_len, r_len in pairs:
            m = _make_base_machine(img, rel)
            captured = {}

            def h_delegate(m):
                captured["delegated_n"] = m.regs[X.RSI]

            def h_assert_failed(m):
                captured["panic_kind"] = m.regs[X.RDI]
                captured["panic_lhs"] = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RSI], 8))[0]
                captured["panic_rhs"] = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RDX], 8))[0]
                captured["panic_loc"] = m.regs[X.R9]
                raise X.Panicked("assert_eq_len")

            m.calls[del_va] = h_delegate
            _bind_slot(m, 0x64DFA18, h_assert_failed, 1)

            ret_va = X.HEAP_BASE + 0x100
            rsi_outer = X.HEAP_BASE + 0x200
            rsi_inner = X.HEAP_BASE + 0x280
            rdx_arg = X.HEAP_BASE + 0x300
            r15_vec = X.HEAP_BASE + 0x400

            m.memory.put_bytes(rsi_inner, struct.pack("<Q", 0xCAFE))
            m.memory.put_bytes(rsi_outer, struct.pack("<Q", rsi_inner))
            m.memory.put_bytes(r15_vec, struct.pack("<QQQ", l_len, X.HEAP_BASE + 0x5000, l_len))
            m.memory.put_bytes(rdx_arg, struct.pack("<QQQQ", r15_vec, r_len, X.HEAP_BASE + 0x6000, r_len))
            m.memory.put_bytes(ret_va, bytes(0x20))

            outcome = "ok"
            try:
                m.run(fn_va, {X.RDI: ret_va, X.RSI: rsi_outer, X.RDX: rdx_arg})
            except X.Panicked:
                outcome = "panic"

            if outcome == "ok":
                primary = f"min_len={captured['delegated_n']}"
                detail = f"l={l_len},r={r_len}"
            else:
                primary = f"assert_eq({captured['panic_lhs']},{captured['panic_rhs']})"
                detail = f"loc={hex(captured['panic_loc'])}"
            rows.append(("state_zip_exact_slices", f"{copy_name}_{l_len}_{r_len}", outcome, primary, detail))
    return rows


# ---------------------------------------------------------------------------
# G. state_restore_unwrap (0x564a680)
# ---------------------------------------------------------------------------
def run_state_restore_unwrap(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    for name, res_tag, payload in (
        ("ok_zero", 0, 0),
        ("ok_ptr", 0, 0x12345678),
        ("ok_even_tag_2", 2, 0x9999),
        ("err_tag_1", 1, 0xBAD1),
        ("err_tag_3", 3, 0xBAD3),
    ):
        m = _make_base_machine(img, rel)
        captured = {}

        def h_load(m):
            captured["loc"] = m.regs[X.RDX]
            m.regs[X.RAX] = res_tag
            m.regs[X.RDX] = payload
            m.keep_rdx = True

        def h_unwrap_failed(m):
            ptr, ln = m.regs[X.RDI], m.regs[X.RSI]
            captured["msg"] = m.memory.bytes_at(ptr, ln).decode("ascii")
            captured["panic_loc"] = m.regs[X.R8]
            raise X.Panicked("unwrap_failed")

        m.calls[0x422E410] = h_load
        m.regs[X.RDI] = X.HEAP_BASE + 0x100
        m.regs[X.RSI] = X.HEAP_BASE + 0x200
        m.push(X.RETURN_SENTINEL)
        pc = VA_STATE_UNWRAP
        outcome = "ok"
        for _ in range(200):
            if pc == X.RETURN_SENTINEL:
                break
            row = X.decode(m.read_code, pc)
            if row.op == "calli":
                try:
                    h_unwrap_failed(m)
                except X.Panicked:
                    outcome = "panic"
                    break
            pc = m.step(row)
        if outcome == "ok":
            primary = f"loc={hex(captured['loc'])},ret_al={m.regs[X.RAX] & 0xFF}"
            detail = f"payload={hex(payload)}"
        else:
            primary = f"unwrap_panic:{captured.get('msg', '')}"
            detail = f"loc={hex(captured['loc'])}"
        rows.append(("state_restore_unwrap", name, outcome, primary, detail))
    return rows


# ---------------------------------------------------------------------------
# H. state_loader_l123 (0x3c13520)
# ---------------------------------------------------------------------------
def run_state_loader(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    for name, tag, payload in (
        ("tag_1_ok", 1, 0xAABBCCDD),
        ("tag_1_zero", 1, 0),
        ("tag_0_fallback", 0, 0x1111),
        ("tag_2_fallback", 2, 0x2222),
        ("tag_255_fallback", 255, 0x3333),
        ("tag_max_fallback", (1 << 64) - 1, 0x4444),
    ):
        m = _make_base_machine(img, rel)
        captured = {}

        def h_load(m):
            captured["loc"] = m.regs[X.RDX]
            m.regs[X.RAX] = tag
            m.regs[X.RDX] = payload
            m.keep_rdx = True

        def h_drop_1(m):
            captured["dropped_ok"] = True

        def h_fallback(m):
            captured["fallback_in"] = m.regs[X.RDI]
            m.regs[X.RAX] = 0xEE000000 | (tag & 0xFFFF)

        m.calls[0x422E410] = h_load
        m.calls[0x3932230] = h_drop_1
        _bind_slot(m, 0x64DF4A0, lambda m: None, 1)
        _bind_slot(m, 0x64E73A0, h_fallback, 2)

        rdx_va = X.HEAP_BASE + 0x100
        rcx_va = X.HEAP_BASE + 0x200
        m.memory.put_bytes(rdx_va, bytes(0x40))
        m.memory.put_bytes(rcx_va, bytes(0x60))
        m.run(VA_STATE_LOADER, {X.RDI: X.HEAP_BASE + 0x300, X.RSI: X.HEAP_BASE + 0x400, X.RDX: rdx_va, X.RCX: rcx_va})
        out_tag = m.regs[X.RAX]
        out_val = m.regs[X.RDX]
        outcome = "ok" if out_tag == 1 else "fallback"
        rows.append(("state_loader_l123", name, outcome, f"out_tag={out_tag},out_val={hex(out_val)}", f"loc={hex(captured['loc'])}"))
    return rows


# ---------------------------------------------------------------------------
# I. state_restore_l76_82 persisted height == requested guard (0x3c12800)
# ---------------------------------------------------------------------------
def run_state_restore_height(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    for persisted, requested in (
        (0, 0),
        (1, 1),
        (10_000, 10_000),
        (1_234_567, 1_234_567),
        ((1 << 64) - 1, (1 << 64) - 1),
        (0, 1),
        (10_000, 10_001),
        (10_001, 10_000),
        (999, 0),
    ):
        m = _make_base_machine(img, rel)
        state_va = X.HEAP_BASE + 0x2000
        sbuf = bytearray(0x80)
        struct.pack_into("<Q", sbuf, 0x28, persisted)
        m.memory.put_bytes(state_va, bytes(sbuf))

        m.regs[X.R12] = state_va
        m.regs[X.R15] = requested
        pc = 0x3C128CA
        outcome = "match"
        seen_obs = None
        for _ in range(15):
            row = X.decode(m.read_code, pc)
            if pc == 0x3C128D4:
                seen_obs = m.regs[X.RAX]
            pc = m.step(row)
            if pc == 0x3C12A16:
                outcome = "mismatch_branch"
                break
            if pc == 0x3C128E2:
                outcome = "match"
                break
        rows.append(
            ("state_restore_height", f"p{persisted}_r{requested}", outcome, f"obs={seen_obs},req={requested}", "offset=+0x28")
        )
    return rows


# ---------------------------------------------------------------------------
# J. abci_hash_live (0x2bb37c0) & state_exec_l460_live (0x22ec9b0)
# ---------------------------------------------------------------------------
def run_abci_hash_and_exec_gate(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    for height in (0, 1, 10_000, 999_999, (1 << 63) - 1):
        m = _make_base_machine(img, rel)
        captured = {}

        def h_clock(m):
            m.regs[X.RAX] = 100
            m.regs[X.RDX] = 0
            m.keep_rdx = True

        def h_encode(m):
            captured["encode_tag"] = m.regs[X.RDX]
            m.memory.put_bytes(m.regs[X.RDI], bytes([0x33]) * 32)

        def h_hash_slot(m):
            captured["hashed"] = True

        def h_dur_none(m):
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 1, 0, 0))
        def h_record_loc(m):
            captured["loc"] = m.regs[X.RDX]
        m.calls[0x5C842E0] = h_clock
        m.calls[0x5C84210] = h_dur_none
        m.calls[0x26A21B0] = h_encode
        _bind_slot(m, 0x64E7820, h_hash_slot, 1)
        _bind_slot(m, 0x64E1010, h_record_loc, 2)
        _bind_slot(m, 0x64E0990, lambda m: m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQ", 0, 0)), 3)

        out_va = X.HEAP_BASE + 0x100
        state_va = X.HEAP_BASE + 0x200
        sbuf = bytearray(0x80)
        struct.pack_into("<Q", sbuf, 0x28, height)
        m.memory.put_bytes(state_va, bytes(sbuf))
        m.regs[X.RDI] = out_va
        m.regs[X.RSI] = state_va
        m.regs[X.RDX] = X.HEAP_BASE + 0x300
        m.regs[X.RCX] = X.HEAP_BASE + 0x400
        m.push(X.RETURN_SENTINEL)
        pc = VA_ABCI_HASH_LIVE
        for _ in range(300):
            if pc == X.RETURN_SENTINEL:
                break
            if pc == 0x2BB38B7:
                row = X.decode(m.read_code, pc)
                pc = m.step(row)
                captured["read_height"] = m.regs[X.RAX]
                continue
            if pc == 0x2BB38E9:
                captured["emit_call"] = True
                break
            row = X.decode(m.read_code, pc)
            if row.op == "call" and row.target not in m.calls:
                m.regs[X.RAX] = 0
                pc = row.next
                continue
            if row.op == "calli" and m.get(row.a, 8) not in m.slots:
                m.regs[X.RAX] = 0
                pc = row.next
                continue
            pc = m.step(row)
        rows.append(
            (
                "abci_hash_live",
                f"h_{height}",
                "ok",
                f"tag={captured['encode_tag']},h={captured.get('read_height')},emit={captured.get('emit_call', False)}",
                f"hashed={captured.get('hashed', False)}",
            )
        )

    for code in (0x0, 0x1, 0x1A1, 0x1A2, 0x1A3, 0xFFFF):
        m = _make_base_machine(img, rel)
        arg_va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(arg_va, struct.pack("<H", code) + bytes(0x50))
        m.regs[X.RDI] = X.HEAP_BASE + 0x200
        m.regs[X.RSI] = X.HEAP_BASE + 0x300
        m.regs[X.RDX] = X.HEAP_BASE + 0x400
        m.regs[X.RCX] = arg_va
        m.regs[X.R8] = X.HEAP_BASE + 0x500
        m.push(X.RETURN_SENTINEL)
        pc = VA_STATE_EXEC_460
        branch = "unknown"
        for _ in range(30):
            row = X.decode(m.read_code, pc)
            pc = m.step(row)
            if pc == 0x22EC9D4:
                branch = "success_0x1a2"
                break
            if pc == 0x22ECA89:
                branch = "non_0x1a2"
                break
        rows.append(("state_exec_0x1a2_gate", f"code_{hex(code)}", branch, f"code={code}", "cmp_0x1a2"))
    return rows


# ---------------------------------------------------------------------------
# K. state_hash_l193_live (0x26a2810): serializer options + elapsed f64 math
# ---------------------------------------------------------------------------
def run_state_elapsed_and_options(img: X.Image, rel: dict[int, int]) -> list[tuple]:
    rows = []
    # K1: verify serializer options dword 0x01000400 initialized at 0x26a2881
    m = _make_base_machine(img, rel)
    m.calls[0x5C842E0] = lambda m: (m.regs.__setitem__(X.RAX, 10), m.regs.__setitem__(X.RDX, 0))
    state_va = X.HEAP_BASE + 0x200
    m.memory.put_bytes(state_va, struct.pack("<QQQQQQ", 0, 0, 0, 0, 0, 424242))
    m.regs[X.RDI] = X.HEAP_BASE + 0x100
    m.regs[X.RSI] = state_va
    m.regs[X.RDX] = X.HEAP_BASE + 0x300
    m.regs[X.RCX] = X.HEAP_BASE + 0x400
    m.push(X.RETURN_SENTINEL)
    pc = VA_STATE_HASH_L193
    for _ in range(40):
        row = X.decode(m.read_code, pc)
        pc = m.step(row)
        if pc == 0x26A2889:
            break
    opts_dword = struct.unpack("<I", m.memory.bytes_at(m.regs[X.RSP] + 0x18, 4))[0]
    vec_cap, vec_ptr, vec_len = struct.unpack("<QQQ", m.memory.bytes_at(m.regs[X.RSP] + 0x78, 24))
    height_saved = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RSP] + 0xD0, 8))[0]
    rows.append(
        (
            "state_serialize_opts",
            "l193_init",
            "ok",
            f"opts={hex(opts_dword)},named={(opts_dword >> 24) & 1},cap={vec_cap},ptr={vec_ptr},len={vec_len}",
            f"height={height_saved}",
        )
    )

    # K2: execute exact #115 nanos/1e9 + secs + +Inf guard (0x26a2979..0x26a299c)
    for name, secs_f, nanos_f, expect_fallback in (
        ("zero", 0.0, 0.0, False),
        ("half_sec", 0.0, 500_000_000.0, False),
        ("one_ns", 0.0, 1.0, False),
        ("one_and_quarter", 1.0, 250_000_000.0, False),
        ("ten_secs", 10.0, 0.0, False),
        ("max_u32_secs", float(0xFFFFFFFF), 999_999_999.0, False),
        ("large_u64_secs", 1_000_000_000.0, 123_456_789.0, False),
        ("pos_inf_guarded", float("inf"), 0.0, True),
    ):
        m = _make_base_machine(img, rel)
        sp = m.regs[X.RSP]
        m.xmm[0] = 0  # fallback 0.0 if equal to +Inf
        m.xmm[1] = struct.unpack("<Q", struct.pack("<d", nanos_f))[0]
        m.xmm[3] = struct.unpack("<Q", struct.pack("<d", secs_f))[0]
        pc = 0x26A2979
        for _ in range(20):
            if pc == 0x26A299C:
                break
            row = X.decode(m.read_code, pc)
            pc = m.step(row)
        val_bits = struct.unpack("<Q", m.memory.bytes_at(sp + 0xE0, 8))[0]
        val_f64 = struct.unpack("<d", struct.pack("<Q", val_bits))[0]
        expected = 0.0 if expect_fallback else (secs_f + nanos_f / 1_000_000_000.0)
        assert math.isclose(val_f64, expected, rel_tol=0.0, abs_tol=0.0), (name, val_f64, expected)
        rows.append(
            ("state_elapsed_f64", name, "guarded" if expect_fallback else "ok", f"bits={val_bits:016x}", f"f64={val_f64:.9f}")
        )
    return rows


def generate_all() -> list[tuple]:
    raw = X.BINARY.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if actual != X.SHA256:
        raise X.EvidenceError(f"node115 sha256 mismatch: {actual}")
    img = X.Image(raw)
    rel = {sl: ad for sl, k, ad, _ in img.relocations() if k == 8}

    rows: list[tuple] = []
    rows.extend(run_lt_hash_blake3(img, rel))
    rows.extend(run_lt_hash_serialize(img, rel))
    rows.extend(run_tracker_watermark(img, rel))
    rows.extend(run_engine_end_root(img, rel))
    rows.extend(run_engine_evm_maintenance(img, rel))
    rows.extend(run_state_zip_exact(img, rel))
    rows.extend(run_state_restore_unwrap(img, rel))
    rows.extend(run_state_loader(img, rel))
    rows.extend(run_state_restore_height(img, rel))
    rows.extend(run_abci_hash_and_exec_gate(img, rel))
    rows.extend(run_state_elapsed_and_options(img, rel))
    return rows


def format_tsv(rows: list[tuple]) -> str:
    return HEADER + "\n" + "\n".join("\t".join(r) for r in rows) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    rows = generate_all()
    text = format_tsv(rows)
    if args.write:
        OUT.write_text(text)
    committed = OUT.read_text()
    if committed != text:
        raise X.EvidenceError("vectors.tsv drift against live #115 emulation")
    suites: dict[str, int] = {}
    for r in rows:
        suites[r[0]] = suites.get(r[0], 0) + 1
    summary = ", ".join(f"{k}={v}" for k, v in suites.items())
    print(f"OK: {len(rows)} emulated #115 abci vectors match ({summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
