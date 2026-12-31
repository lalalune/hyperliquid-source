#!/usr/bin/env python3
"""RE-011 #3922: offline x86-64 differential emulation of node #115 evm-rpc core routines.

Interprets real code from artifacts/node/115/hl-node (SHA-256 a6e2897c...5301) using the
unmodified shared interpreter tools/x86_115.py (zero native execution, zero network):

  1. gas_price       : 0x143e6d0 (calc_next_block_base_fee, 558 B) +
                       0x2a5371a..0x2a5376b (eth_gasPrice lane tag/floor) +
                       0x2a4bfba..0x2a4c00b (eth_bigBlockGasPrice lane tag/floor)
  2. block_num_text  : 0x143e0e0 (BlockNumberOrTag::from_str, 581 B) +
                       0x141cc40 (str::to_lowercase scalar path < 16 B)
  3. raw_hex_decode  : 0x167afd0 (const_hex::decode_inner, 657 B) +
                       0x167a940 (const_hex invalid-byte finder, 114 B)
  4. block_table_key : 0x26990d0 (BlockTable::key, 241 B) +
                       0x2697f20 (prefix copy, 224 B) + 0x231fef0 (slice::concat, 392 B)
  5. rpc_network_ids : 0x4354530/40/50/60 -> 0x4345010 (chain_id = selector + 989) +
                       0x46f3eb0 (ChainSpec 4-cell accessor) +
                       0x2d013b9..0x2d013cf (eth_chainId) +
                       0x2cffb6e..0x2cffb92 -> 0x167fea0 (net_version decimal formatter)
  6. param_sequence  : 0x2d0fff0 (ParamSequence::next::<bool>, 795 B) +
                       0x2d10f30 (error_from_string, 218 B) + 0x25fa840 (trim_start, 382 B)

Usage:
    python3 -B research/work-items/RE-011-node115-evm-rpc-behavior-emulation/emulate.py [--write] [--self-test]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "artifacts/node/115/hl-node"
VECTORS_PATH = PACKET / "vectors.tsv"
RECORDS_PATH = PACKET / "records.json"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

FDES = {
    "calc_next_block_base_fee": (0x143E6D0, 0x143E8FE),
    "eth_gasPrice_helper": (0x2A53630, 0x2A53BD7),
    "eth_bigBlockGasPrice_helper": (0x2A4BED0, 0x2A4C477),
    "block_number_from_str": (0x143E0E0, 0x143E325),
    "str_to_lowercase": (0x141CC40, 0x141D8E1),
    "const_hex_decode_inner": (0x167AFD0, 0x167B261),
    "const_hex_error_finder": (0x167A940, 0x167A9B2),
    "block_table_key": (0x26990D0, 0x26991C1),
    "block_table_prefix": (0x2697F20, 0x2698000),
    "slice_concat": (0x231FEF0, 0x2320078),
    "chain_spec_accessor": (0x46F3EB0, 0x46F3FBE),
    "chain_spec_constructor": (0x4345010, 0x4345473),
    "eth_chainId_callback": (0x2D01390, 0x2D01516),
    "net_version_callback": (0x2CFFB40, 0x2CFFD4C),
    "u64_decimal_format": (0x167FEA0, 0x167FF90),
    "param_seq_next_bool": (0x2D0FFF0, 0x2D1030B),
    "param_seq_err_string": (0x2D10F30, 0x2D1100A),
    "str_trim_start": (0x25FA840, 0x25FA9BE),
}

RET_SENTINEL = 0x7FFF_F000_0000
FRAME = x.STACK_TOP - 0x4000
HEAP = x.HEAP_BASE
ALLOC = HEAP + 0x80000

MALLOC = 0x6355830
FREE = 0x635DE30
ALLOC_ERROR = 0x141E251
ADD_OVERFLOW = 0x1681DA0
UDIVTI3 = 0x63EFEC0
TO_LOWERCASE = 0x141CC40
FMT_FORMAT = 0x141E3A0
MEMCPY_SLOT = 0x64DF508
CPUID_FLAG_SLOT = 0x64DFA60
CPUID_INIT_SLOT = 0x64DFA68
CPUID_CELL = HEAP + 0x100
CELLS = (0x64FDA40, 0x64FDA50, 0x64FDA60, 0x64FDA70)
THUNKS = (0x4354530, 0x4354550, 0x4354560, 0x4354540)  # Local(0)=7, Sandbox(1)=8, Testnet(2)=9, Mainnet(3)=10
CHAIN_NAMES = ("Local", "Sandbox", "Testnet", "Mainnet")


class PanicTrap(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Emu:
    def __init__(self, image: x.Image, patches: dict[int, bytes] | None = None):
        self.image = image
        flat = {}
        for va, val in (patches or {}).items():
            if isinstance(val, (bytes, bytearray)):
                for idx, b in enumerate(val):
                    flat[va + idx] = b
            else:
                flat[va] = val
        self.m = x.Machine(image, flat)
        rel = image.relative()
        got = image.named[".got"]
        self.m.memory.statics.update(
            {s: v for s, v in rel.items() if got["address"] <= s < got["address"] + got["size"]}
        )
        self.memcpy_mark = 0xFEED_0100
        self.m.memory.statics[MEMCPY_SLOT] = self.memcpy_mark
        self.m.memory.statics[CPUID_FLAG_SLOT] = CPUID_CELL

        self.bump = ALLOC
        self.allocs: dict[int, int] = {}
        self.last_rpc_err: dict | None = None
        self.bool_decoder_mode = "auto"

        self.hooks = {
            MALLOC: self._malloc,
            FREE: self._free,
            self.memcpy_mark: self._memcpy,
            UDIVTI3: self._udivti3,
            ADD_OVERFLOW: self._panic("add_overflow"),
            ALLOC_ERROR: self._panic("alloc_error"),
            rel[0x64DF848]: self._panic("sub_overflow"),
            rel[0x64DF870]: self._panic("mul_overflow"),
            rel[0x64DF878]: self._panic("div_by_zero"),
            rel[0x64DF620]: self._panic("slice_oob"),
            rel[0x64DF670]: self._panic("str_slice_oob"),
            0x1D6B530: self._bool_decoder,
            0x25CD880: self._error_object_new,
            FMT_FORMAT: self._fmt_unexpected,
            0x2D10D80: self._error_from_json_err,
            TO_LOWERCASE: self._to_lowercase_dispatch,
        }
        self.m.slots = dict(self.hooks)
        self.m.calls = dict(self.hooks)
        hooked = frozenset(self.hooks)

        class Native:
            def __contains__(self, va: int) -> bool:
                return va not in hooked

        self.m.real = Native()

    def _panic(self, reason: str):
        def h(_m):
            raise PanicTrap(reason)
        return h

    def _alloc(self, size: int) -> int:
        ptr = self.bump
        self.bump += max(16, (size + 15) & ~15)
        self.allocs[ptr] = size
        return ptr

    def _malloc(self, m):
        size = m.regs[x.RDI]
        m.regs[x.RAX] = self._alloc(size)

    def _free(self, m):
        ptr = m.regs[x.RDI]
        self.allocs.pop(ptr, None)

    def _memcpy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[x.RAX] = dst

    def _udivti3(self, m):
        lo_n, hi_n, lo_d, hi_d = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX]
        num = (hi_n << 64) | lo_n
        den = (hi_d << 64) | lo_d
        if den == 0:
            raise PanicTrap("div_by_zero")
        q = num // den
        m.regs[x.RAX] = q & ((1 << 64) - 1)
        m.regs[x.RDX] = (q >> 64) & ((1 << 64) - 1)
        m.keep_rdx = True

    def _to_lowercase_dispatch(self, m):
        """Run real #115 target 0x141cc40 for len < 16 (scalar loop); fold in Python for >= 16."""
        out_ptr, src_ptr, src_len = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if src_len < 16:
            # Execute real target code of 0x141cc40 directly!
            ret_va = RET_SENTINEL + 0x100
            m.regs[x.RSP] -= 8
            m.memory.write(m.regs[x.RSP], 8, ret_va)
            pc = TO_LOWERCASE
            steps = 0
            while pc != ret_va:
                steps += 1
                if steps > 50_000:
                    raise x.Halt("to_lowercase step limit")
                row = m.cache.get(pc)
                if row is None:
                    row = x.decode(m.read_code, pc)
                    m.cache[pc] = row
                m.seen.add(pc)
                pc = m.step(row)
            return
        raw = m.memory.bytes_at(src_ptr, src_len).decode("utf-8").lower().encode("utf-8")
        if raw:
            buf = self._alloc(len(raw))
            m.memory.put_bytes(buf, raw)
            cap = len(raw)
        else:
            buf, cap = 1, 0
        m.memory.write(out_ptr + 0, 8, cap)
        m.memory.write(out_ptr + 8, 8, buf)
        m.memory.write(out_ptr + 16, 8, len(raw))
        m.regs[x.RAX] = out_ptr

    def _bool_decoder(self, m):
        """Minimal JSON bool value decoder modeling 0x1d6b530 for ParamSequence::next::<bool>."""
        out_ptr = m.regs[x.RDI]
        de_ptr = m.regs[x.RSI]
        slice_ptr = m.memory.read(de_ptr + 0x18, 8)
        slice_len = m.memory.read(de_ptr + 0x20, 8)
        raw = m.memory.bytes_at(slice_ptr, slice_len)
        # Skip leading ASCII whitespace
        pos = 0
        while pos < len(raw) and raw[pos] in (0x20, 0x09, 0x0A, 0x0D):
            pos += 1
        rest = raw[pos:]
        if rest.startswith(b"true"):
            m.memory.write(out_ptr + 0, 1, 0)  # Ok(Some)
            m.memory.write(out_ptr + 1, 1, 1)  # true
            m.memory.write(de_ptr + 0x50, 8, pos + 4)
        elif rest.startswith(b"false"):
            m.memory.write(out_ptr + 0, 1, 0)  # Ok(Some)
            m.memory.write(out_ptr + 1, 1, 0)  # false
            m.memory.write(de_ptr + 0x50, 8, pos + 5)
        elif rest.startswith(b"null"):
            m.memory.write(out_ptr + 0, 1, 2)  # Ok(None) -> "No more params"
            m.memory.write(de_ptr + 0x50, 8, pos + 4)
        else:
            m.memory.write(out_ptr + 0, 1, 1)  # Err(serde_json::Error)
            m.memory.write(out_ptr + 8, 8, 0xCAFE_BEEF)

    def _fmt_unexpected(self, m):
        """Model alloc::fmt::format for unexpected-byte error in 0x2d0fff0."""
        out_ptr = m.regs[x.RDI]
        args_ptr = m.regs[x.RDX]
        str_ref = m.memory.read(args_ptr, 8)
        s_ptr = m.memory.read(str_ref, 8)
        s_len = m.memory.read(str_ref + 8, 8)
        snippet = m.memory.bytes_at(s_ptr, s_len).decode("utf-8", errors="replace")
        msg = f"Invalid params: {snippet}".encode()
        buf = self._alloc(len(msg))
        m.memory.put_bytes(buf, msg)
        m.memory.write(out_ptr + 0, 8, len(msg))
        m.memory.write(out_ptr + 8, 8, buf)
        m.memory.write(out_ptr + 16, 8, len(msg))

    def _error_object_new(self, m):
        """Capture exact (code, msg, data) passed by real 0x2d10f30 to 0x25cd880."""
        out_ptr = m.regs[x.RDI]
        code = m.regs[x.RSI] & 0xFFFFFFFF
        if code >= 0x80000000:
            code -= 0x100000000
        msg_ptr = m.regs[x.RDX]
        msg_len = m.regs[x.RCX]
        data_vec = m.regs[x.R8]
        d_ptr = m.memory.read(data_vec + 8, 8)
        d_len = m.memory.read(data_vec + 16, 8)
        self.last_rpc_err = {
            "code": code,
            "message": m.memory.bytes_at(msg_ptr, msg_len).decode("utf-8"),
            "data": m.memory.bytes_at(d_ptr, d_len).decode("utf-8"),
        }
        # Tag 0..2 != 3 and != 4 so 0x2d0fff0 returns Err(ErrorObject)
        m.memory.write(out_ptr, 8, 1)
        m.memory.write(out_ptr + 8, 8, code & ((1 << 64) - 1))

    def _error_from_json_err(self, m):
        out_ptr = m.regs[x.RDI]
        self.last_rpc_err = {
            "code": -32602,
            "message": "Invalid params",
            "data": "json_decode_error",
        }
        m.memory.write(out_ptr, 8, 1)
        m.memory.write(out_ptr + 8, 8, (-32602) & ((1 << 64) - 1))

    def reset(self):
        self.m.memory.reset(x.HEAP_SIZE)
        self.m.regs = [0] * 16
        self.m.xmm = [0] * 16
        self.m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.m.regs[x.RSP] = FRAME
        self.bump = ALLOC
        self.allocs = {}
        self.last_rpc_err = None
        # CPUID flag = 1 (bit 15 clear -> scalar decode path in 0x167afd0)
        self.m.memory.write(CPUID_CELL, 8, 1)

    def run_to(self, start: int, stop: int, limit: int = 200_000) -> int:
        pc, steps = start, 0
        while pc != stop:
            steps += 1
            if steps > limit:
                raise x.Halt(f"step limit at {pc:#x}")
            row = self.m.cache.get(pc)
            if row is None:
                row = x.decode(self.m.read_code, pc)
                self.m.cache[pc] = row
            self.m.seen.add(pc)
            pc = self.m.step(row)
        return steps

    def call_fn(self, start: int, limit: int = 200_000) -> int:
        self.m.regs[x.RSP] -= 8
        self.m.memory.write(self.m.regs[x.RSP], 8, RET_SENTINEL)
        return self.run_to(start, RET_SENTINEL, limit)


def run_all(image: x.Image, patches: dict[int, bytes] | None = None) -> tuple[list[dict], dict[str, int]]:
    emu = Emu(image, patches)
    rows: list[dict] = []

    # ------------------------------------------------------------------
    # 1. gas_price: 0x143e6d0 + 0x2a5371a..0x2a5376b + 0x2a4bfba..0x2a4c00b
    # ------------------------------------------------------------------
    gas_cases = [
        ("ordinary", 0, 0, 0, 0),
        ("big", 0, 0, 0, 0),
        ("ordinary", 1, 6, 12, 250_000_000),
        ("ordinary", 1, 12, 12, 250_000_000),
        ("ordinary", 1, 0, 12, 250_000_000),
        ("ordinary", 1, 0, 12, 100_000_001),
        ("ordinary", 1, 9, 17, 200_000_000),
        ("ordinary", 1, 1, 1, 300_000_000),
        ("ordinary", 1, 1, 1, 50_000_000),
        ("ordinary", 1, 80_000_001, 160_000_000, 200_000_000),
        ("ordinary", 1, 0, (1 << 64) - 1, (1 << 64) - 1),
        ("ordinary", 1, 2, 2, (1 << 64) - 1),  # checked-add overflow
        ("ordinary", 1, 100, 200, 99_999_999),  # floor clamp
        ("ordinary", 1, 0, 100, 10_000_000),    # drop + floor clamp
        ("ordinary", 1, 3_000_000, 3_000_000, 1_000_000_000),
        ("ordinary", 1, 1_500_000, 3_000_000, 1_000_000_000),
        ("ordinary", 1, 0, 3_000_000, 1_000_000_000),
        ("big", 1, 30_000_000, 30_000_000, 500_000_000),
        ("big", 1, 15_000_000, 30_000_000, 500_000_000),
        ("big", 1, 0, 30_000_000, 500_000_000),
        ("big", 1, 2, 2, (1 << 64) - 1),
        ("big", 1, 15_000_001, 30_000_000, 100_000_000),
        ("big", 1, 0, 30_000_000, 100_000_000),
        ("ordinary", 1, 10, 20, 0),
        ("ordinary", 1, 20, 20, 0),
        ("ordinary", 1, 0, 0, 150_000_000),
    ]
    for lane, present, used, limit, fee in gas_cases:
        emu.reset()
        ctx = HEAP + 0x1000
        st = HEAP + 0x4000
        emu.m.regs[x.RBX] = ctx
        emu.m.memory.write(ctx + 0xB00, 8, st)
        if lane == "ordinary":
            tag_off, fee_off, lim_off, used_off = 0x3B40, 0x3B48, 0x3D68, 0x3D70
            start, stop = 0x2A5371A, 0x2A5376B
        else:
            tag_off, fee_off, lim_off, used_off = 0x3EF0, 0x3EF8, 0x4118, 0x4120
            start, stop = 0x2A4BFBA, 0x2A4C00B
        emu.m.memory.write(st + tag_off, 4, present)
        emu.m.memory.write(st + fee_off, 8, fee)
        emu.m.memory.write(st + lim_off, 8, limit)
        emu.m.memory.write(st + used_off, 8, used)
        try:
            emu.run_to(start, stop)
            out = f"ok:{emu.m.regs[x.R13]}"
        except PanicTrap as pt:
            out = f"panic:{pt.reason}"
        rows.append({
            "subsystem": "gas_price",
            "entry": hex(start),
            "input": f"{lane},{present},{used},{limit},{fee}",
            "output": out,
        })

    # ------------------------------------------------------------------
    # 2. block_number_text: 0x143e0e0 (+ real 0x141cc40 for len < 16)
    # ------------------------------------------------------------------
    bnum_cases = [
        "latest", "finalized", "safe", "earliest", "pending",
        "LATEST", "Finalized", "SAFE", "Earliest", "PENDING",
        "LaTeSt", "latest ", " safe", "pendinh", "", "0", "1", "123",
        "0x", "0X", "0x+", "0x-", "0X+", "0X-", "0x+_", "0xg", "0XG",
        "0x0", "0X0", "0x1", "0X1", "0x2a", "0X2a", "0X2A",
        "0x+1", "0X+a", "0x+0", "0x-1", "0x00000000000000a",
        "0X0000000000000A", "0x0000000000000000", "0xffffffffffffffff",
        "0XFFFFFFFFFFFFFFFF", "0x0000ffffffffffffffff",
        "0x10000000000000000", "0X10000000000000000",
        "0x1000000000000000g", "0x10000000000000000g",
        "0x000000000000000000000000000000000000000000000000000000000000002a",
    ]
    for s in bnum_cases:
        emu.reset()
        out_slot = HEAP + 0x1000
        in_buf = HEAP + 0x2000
        raw_s = s.encode("utf-8")
        if raw_s:
            emu.m.memory.put_bytes(in_buf, raw_s)
        emu.m.regs[x.RDI] = out_slot
        emu.m.regs[x.RSI] = in_buf
        emu.m.regs[x.RDX] = len(raw_s)
        emu.call_fn(0x143E0E0)
        outer = emu.m.memory.read(out_slot, 8)
        if outer == 8:
            mode = emu.m.memory.read(out_slot + 8, 8)
            val = emu.m.memory.read(out_slot + 16, 8)
            out = f"ok:{mode}:{val}" if mode == 5 else f"ok:{mode}:none"
        elif outer == 7:
            out = "err:unrecognized"
        elif outer == 5:
            kind = emu.m.memory.read(out_slot + 8, 1)
            out = f"err:{ {0: 'empty', 1: 'invalid_digit', 2: 'overflow'}.get(kind, str(kind)) }"
        else:
            out = f"unknown:{outer}"
        rows.append({
            "subsystem": "block_number_text",
            "entry": "0x143e0e0",
            "input": s,
            "output": out,
        })

    # ------------------------------------------------------------------
    # 3. raw_hex_decoder: 0x167afd0 + 0x167a940
    # ------------------------------------------------------------------
    hex_cases = [
        "", "0x", "0", "0x0", "abc", "0x123", "0X", "0X00", "0Xdead",
        "00", "0x00", "ff", "0xff", "0xFF", "0x01", "0x10", "0xdead",
        "0xDeAdBeEf", "0123456789abcd", "0x0123456789ab", "CAFEBABE",
        "0xzz", "zz", "0x0g", "0xg0", "0x00g0", "0x000g", "0x0000/0",
        "0x0000:0", "0x0000@0", "0x0000G0", "0x0000`0", "0x0000 0",
        "123456789abcde", "0x123456789abc", "0x00000000000z",
    ]
    for s in hex_cases:
        emu.reset()
        out_slot = HEAP + 0x1000
        in_buf = HEAP + 0x2000
        raw_s = s.encode("utf-8")
        if raw_s:
            emu.m.memory.put_bytes(in_buf, raw_s)
        emu.m.regs[x.RDI] = out_slot
        emu.m.regs[x.RSI] = in_buf
        emu.m.regs[x.RDX] = len(raw_s)
        emu.call_fn(0x167AFD0)
        tag = emu.m.memory.read(out_slot, 8)
        if tag == 0x8000_0000_0000_0000:
            ekind = emu.m.memory.read(out_slot + 8, 4)
            if ekind == 1:
                out = "err:odd_length"
            elif ekind == 0:
                ch = emu.m.memory.read(out_slot + 12, 4)
                idx = emu.m.memory.read(out_slot + 16, 8)
                out = f"err:invalid_byte:{idx}:{ch}"
            else:
                out = f"err:other:{ekind}"
        else:
            ptr = emu.m.memory.read(out_slot + 8, 8)
            length = emu.m.memory.read(out_slot + 16, 8)
            data = emu.m.memory.bytes_at(ptr, length) if length else b""
            out = f"ok:{data.hex()}"
        rows.append({
            "subsystem": "raw_hex_decoder",
            "entry": "0x167afd0",
            "input": s,
            "output": out,
        })

    # ------------------------------------------------------------------
    # 4. block_table_key: 0x26990d0 -> 0x2697f20 -> 0x231fef0
    # ------------------------------------------------------------------
    key_prefixes = ["", "Es", "EvmBlock", "SystemTxsByBlock"]
    key_heights = [0, 1, 0xFF, 0x100, 0x0102030405060708, (1 << 64) - 1]
    for pref in key_prefixes:
        for h in key_heights:
            emu.reset()
            out_slot = HEAP + 0x1000
            tbl_slot = HEAP + 0x2000
            str_buf = HEAP + 0x3000
            pb = pref.encode("utf-8")
            if pb:
                emu.m.memory.put_bytes(str_buf, pb)
            # Table struct: [rsi+8]=ptr, [rsi+16]=len (matches 0x2697f2b..0x2697f37)
            emu.m.memory.write(tbl_slot + 0, 8, len(pb))
            emu.m.memory.write(tbl_slot + 8, 8, str_buf if pb else 1)
            emu.m.memory.write(tbl_slot + 16, 8, len(pb))
            emu.m.regs[x.RDI] = out_slot
            emu.m.regs[x.RSI] = tbl_slot
            emu.m.regs[x.RDX] = h
            emu.call_fn(0x26990D0)
            ptr = emu.m.memory.read(out_slot + 8, 8)
            length = emu.m.memory.read(out_slot + 16, 8)
            out_bytes = emu.m.memory.bytes_at(ptr, length)
            rows.append({
                "subsystem": "block_table_key",
                "entry": "0x26990d0",
                "input": f"{pref},{h}",
                "output": out_bytes.hex(),
            })

    # ------------------------------------------------------------------
    # 5. rpc_network_ids: thunks -> 0x4345010 -> 0x46f3eb0 -> 0x2d01390 & 0x2cffb40 -> 0x167fea0
    # ------------------------------------------------------------------
    for sel in range(4):
        emu.reset()
        # Step 5a: run thunk (0x4354530/50/60/40) -> 0x4345010..0x4345057 (computes chain_id in rbx!)
        emu.run_to(THUNKS[sel], 0x4345057)
        chain_id = emu.m.regs[x.RBX]

        # Step 5b: populate lazy cell CELLS[sel] as initialized (state=2, Arc ptr -> spec with chain_id at +0x388)
        emu.reset()
        arc_ptr = HEAP + 0x10000
        emu.m.memory.write(arc_ptr + 0x388, 8, chain_id)
        emu.m.memory.statics[CELLS[sel] + 0] = arc_ptr
        emu.m.memory.statics[CELLS[sel] + 8] = 0

        # Step 5c: run eth_chainId callback slice 0x2d013b9..0x2d013cf (calls real 0x46f3eb0!)
        srv = HEAP + 0x2000
        emu.m.memory.write(srv + 0x3F8, 4, sel)
        emu.m.regs[x.RAX] = srv
        emu.run_to(0x2D013B9, 0x2D013CF)
        got_chain_id = emu.m.regs[x.RBX]

        # Step 5d: run net_version callback slice 0x2cffb6e..0x2cffb92 (calls real 0x46f3eb0 AND real 0x167fea0!)
        srv2 = HEAP + 0x3000
        emu.m.memory.write(srv2 + 0x10, 1, sel)
        emu.m.regs[x.RAX] = srv2
        emu.run_to(0x2CFFB6E, 0x2CFFB92)
        dec_ptr, dec_len = emu.m.regs[x.RAX], emu.m.regs[x.RDX]
        dec_str = emu.m.memory.bytes_at(dec_ptr, dec_len).decode("utf-8")

        rows.append({
            "subsystem": "rpc_network_ids",
            "entry": "0x46f3eb0+0x2d01390+0x2cffb40",
            "input": f"{sel},{CHAIN_NAMES[sel]}",
            "output": f"chain_id={got_chain_id},hex={got_chain_id:#x},net_version={dec_str}",
        })

    # ------------------------------------------------------------------
    # 6. param_sequence: 0x2d0fff0 -> 0x2d10f30 & 0x25fa840
    # ------------------------------------------------------------------
    param_cases = [
        "[true]",
        "[false]",
        "[true, false]",
        "[false,   true]",
        "[ true , false ]",
        "[]",
        "",
        "[null]",
        "[123]",
        "{}",
        "true",
        "[,true]",
        "[true,]",
        "[true,false,true]",
    ]
    for seq_text in param_cases:
        emu.reset()
        seq_struct = HEAP + 0x1000
        out_slot = HEAP + 0x2000
        txt_buf = HEAP + 0x3000
        raw_b = seq_text.encode("utf-8")
        if raw_b:
            emu.m.memory.put_bytes(txt_buf, raw_b)
        emu.m.memory.write(seq_struct + 0, 8, txt_buf if raw_b else 1)
        emu.m.memory.write(seq_struct + 8, 8, len(raw_b))
        # Read up to 3 steps from the same live ParamSequence state
        results = []
        for _ in range(3):
            emu.last_rpc_err = None
            emu.m.regs[x.RDI] = out_slot
            emu.m.regs[x.RSI] = seq_struct
            emu.call_fn(0x2D0FFF0)
            tag = emu.m.memory.read(out_slot, 8)
            rem_ptr = emu.m.memory.read(seq_struct, 8)
            rem_len = emu.m.memory.read(seq_struct + 8, 8)
            rem = emu.m.memory.bytes_at(rem_ptr, rem_len).decode("utf-8") if rem_len else ""
            if tag == 3:
                val = emu.m.memory.read(out_slot + 8, 1)
                results.append(f"ok:{bool(val)}:rem={rem}")
            else:
                e = emu.last_rpc_err or {"code": 0, "message": "?", "data": "?"}
                results.append(f"err:{e['code']}:{e['message']}:{e['data']}:rem={rem}")
        rows.append({
            "subsystem": "param_sequence",
            "entry": "0x2d0fff0",
            "input": seq_text,
            "output": " | ".join(results),
        })

    # Coverage count across all executed instructions
    cov = {}
    for name, (lo, hi) in FDES.items():
        cov[name] = sum(1 for va in emu.m.seen if lo <= va < hi)
    return rows, cov


def run_mutation_controls(image: x.Image, baseline_rows: list[dict]) -> list[str]:
    """Patch live #115 bytes in every subsystem and verify baseline vectors break."""
    controls = [
        ("gas_price_floor_patch", {0x2A53763: struct.pack("<I", 200_000_000)}),
        ("gas_price_big_floor_patch", {0x2A4C003: struct.pack("<I", 200_000_000)}),
        ("block_number_safe_tag_patch", {0x143E124: struct.pack("<I", 9)}),
        ("raw_hex_prefix_x_patch", {0x167AFFD: bytes([0x58])}),  # 'X' instead of 'x'
        ("block_table_key_bswap_nop", {0x26990FC: b"\x90\x90\x90"}),
        ("chain_id_addend_patch", {0x434503E: struct.pack("<I", 0x3DC)}),  # +990 instead of +989
        ("param_seq_err_code_patch", {0x2D10FAB: struct.pack("<I", 0xFFFF80A7)}),  # -32601
        ("param_seq_comma_check_patch", {0x2D1002C: bytes([0x3B])}),  # ';' instead of ','
    ]
    passed = []
    for name, patch in controls:
        mut_rows, _ = run_all(image, patch)
        if mut_rows == baseline_rows:
            raise AssertionError(f"mutation control {name} failed to alter output")
        passed.append(name)
    return passed


def format_tsv(rows: list[dict]) -> str:
    lines = ["subsystem\tentry\tinput\toutput"]
    for r in rows:
        lines.append(f"{r['subsystem']}\t{r['entry']}\t{r['input']}\t{r['output']}")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    raw = BINARY.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != SHA256:
        raise SystemExit(f"target sha256 mismatch: {actual_sha}")

    # Verify every FDE extent against .eh_frame
    _, fde_rows, _ = fde_extents(raw)
    fde_map = {r["start"]: r["end"] for r in fde_rows if r["section"] == ".text"}
    for name, (lo, hi) in FDES.items():
        if fde_map.get(lo) != hi:
            raise SystemExit(f"FDE extent mismatch for {name}: expected {lo:#x}..{hi:#x}, got {fde_map.get(lo)}")

    image = x.Image(raw)
    rows, cov = run_all(image)
    tsv = format_tsv(rows)
    controls = run_mutation_controls(image, rows)

    by_sub: dict[str, int] = {}
    for r in rows:
        by_sub[r["subsystem"]] = by_sub.get(r["subsystem"], 0) + 1

    rec = {
        "schema_version": 1,
        "work_item": PACKET.name,
        "component": "evm-rpc",
        "issue": 3922,
        "target_binary": {"path": "artifacts/node/115/hl-node", "sha256": SHA256},
        "total_vectors": len(rows),
        "vectors_by_subsystem": by_sub,
        "fdes_verified": {k: [hex(lo), hex(hi), hi - lo] for k, (lo, hi) in FDES.items()},
        "executed_instruction_counts": cov,
        "mutation_controls": controls,
        "vectors_tsv_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }

    if args.write:
        VECTORS_PATH.write_text(tsv)
        RECORDS_PATH.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n")

    if not args.write or args.self_test:
        committed_tsv = VECTORS_PATH.read_text()
        committed_rec = json.loads(RECORDS_PATH.read_text())
        if committed_tsv != tsv:
            raise SystemExit("vectors.tsv drift against live #115 emulation")
        if committed_rec["vectors_tsv_sha256"] != rec["vectors_tsv_sha256"]:
            raise SystemExit("records.json vectors_tsv_sha256 drift")

    print(
        f"OK: {len(rows)} emulated #115 evm-rpc vectors match across "
        f"{len(FDES)} FDEs / {len(by_sub)} subsystems, controls={len(controls)}/8 rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
