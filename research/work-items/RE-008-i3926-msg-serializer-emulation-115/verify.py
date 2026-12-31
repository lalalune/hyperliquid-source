#!/usr/bin/env python3
"""RE-008 #3926: offline #115 emulation of consensus Error serializer 0x5a758f0 (5,904 B).

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is NEVER executed; it is read purely as ELF data and
interpreted via `tools/x86_115.py`.

Direct inspection and native x86-64 emulation prove that `0x5a758f0..0x5a77000`
(listed in issue #3926 under the shorthand "`Msg` serializer 0x5a758f0") is
`<consensus::Error as serde::Serialize>::serialize` instantiated for
`serde_json::value::ser::Serializer` (`preserve_order`, `IndexMap<String, Value>`),
covering all 46 variants (`0..=45`) of the consensus `Error` enum.

Usage:
    python3 -Bu research/work-items/RE-008-i3926-msg-serializer-emulation-115/verify.py --check
    python3 -Bu research/work-items/RE-008-i3926-msg-serializer-emulation-115/verify.py --write
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

if not __debug__:
    raise SystemExit("verify.py refuses to run under python -O (assertions disabled)")

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

VECTORS_PATH = HERE / "vectors.jsonl"
CRATE_DIR = ROOT / "src" / "node115-consensus"
RUST_TEST_NAME = "msg_serializer_emulation_115"

# Primary target and every executed/referenced .eh_frame FDE half-open extent [start, end).
TARGET_VA = 0x5A758F0
JUMP_TABLE_VA = 0x9397F8
VARIANT_COUNT = 46

FDES: dict[int, tuple[int, str]] = {
    # Primary target
    0x5A758F0: (0x5A77000, "<consensus::Error as Serialize>::serialize::<serde_json::value::Serializer>"),
    # 8 executed SerializeStructVariant::serialize_field instances
    0x4FEAA00: (0x4FEABE1, "SerializeStructVariant::serialize_field::<H256>"),
    0x4FEADE0: (0x4FEAFB5, "SerializeStructVariant::serialize_field::<H160>"),
    0x4FEAFC0: (0x4FEB15A, "SerializeStructVariant::serialize_field::<String>"),
    0x4FEB340: (0x4FEB4FE, "SerializeStructVariant::serialize_field::<NodeIp>"),
    0x4FEB500: (0x4FEB627, "SerializeStructVariant::serialize_field::<Round>"),
    0x4FEB630: (0x4FEB757, "SerializeStructVariant::serialize_field::<usize>"),
    0x4FEB760: (0x4FEB93D, "SerializeStructVariant::serialize_field::<Option<NodeIp>>"),
    0x4FEB940: (0x4FEBAEA, "SerializeStructVariant::serialize_field::<Hardfork>"),
    # 7 executed Serializer::serialize_newtype_variant instances
    0x51041F0: (0x510451C, "Serializer::serialize_newtype_variant::<H160>"),
    0x5104C10: (0x5104F51, "Serializer::serialize_newtype_variant::<H256_tx>"),
    0x51051B0: (0x51054F1, "Serializer::serialize_newtype_variant::<H256_block>"),
    0x5105500: (0x510572B, "Serializer::serialize_newtype_variant::<usize>"),
    0x5105BD0: (0x5105DFB, "Serializer::serialize_newtype_variant::<Round>"),
    0x51064F0: (0x5106735, "Serializer::serialize_newtype_variant::<Ipv4Addr>"),
    0x5106740: (0x51069D8, "Serializer::serialize_newtype_variant::<String>"),
    # 11 executed formatting / nested-struct / finish / TLS helpers
    0x4E1C070: (0x4E1C13C, "impl_serde::serialize::serialize_raw"),
    0x2EABB50: (0x2EABCDE, "impl_serde::serialize::to_hex"),
    0x50A2410: (0x50A2556, "<Ipv4Addr as Serialize>::serialize"),
    0x50A3340: (0x50A3462, "serde_core::ser::impls::format_u8"),
    0x4D522C0: (0x4D52422, "<Hardfork as Serialize>::serialize"),
    0x5110F70: (0x511112A, "SerializeMap::serialize_field::<u64> (Hardfork.version)"),
    0x5113050: (0x511320A, "SerializeMap::serialize_field::<Round> (Hardfork.round)"),
    0x5C55A00: (0x5C55AB0, "SerializeMap::end"),
    0x5C55230: (0x5C55417, "SerializeStructVariant::end"),
    0x5C558A0: (0x5C559F6, "Serializer::serialize_struct (Hardfork)"),
    0x5C55420: (0x5C5545C, "std::thread::local RandomState seed accessor"),
    # 8 audited container/drop runtime boundary FDEs
    0x5A517F0: (0x5A518D2, "drop_in_place::<SerializeStructVariant>"),
    0x4EF0F40: (0x4EF16E5, "IndexMap::<String, Value>::insert_full"),
    0x50F0750: (0x50F08F1, "drop_in_place::<serde_json::Value>"),
    0x5C5E3B0: (0x5C5EA20, "IndexMap::<String, Value>::insert_full (end copy)"),
    0x5C59840: (0x5C599C6, "hashbrown key hasher"),
    0x5C5A3F0: (0x5C5A535, "hashbrown::RawTable::with_capacity"),
    0x5C55530: (0x5C55751, "drop_in_place::<Option<Value>>"),
    0x5B4F6A0: (0x5B4F774, "drop_in_place::<Vec<Bucket>>"),
}

# Verified R_X86_64_RELATIVE GOT/data slots touched by the emulated call graph.
RELATIVE_SLOTS: dict[int, int] = {
    0x64DF480: 0x6355830,  # _rjem_malloc
    0x64DF498: 0x141E264,  # handle_alloc_error
    0x64DF4A0: 0x635DE30,  # _rjem_sdallocx
    0x64DF4C0: 0x1680CAB,  # panic_in_cleanup
    0x64E09A8: 0x5C9D1C0,  # thread::local::LocalKey panic
    0x64E4D08: 0x2EABB50,  # impl_serde::serialize::to_hex
    0x64E6440: 0x5C558A0,  # Serializer::serialize_struct
    0x64E6448: 0x5C55A00,  # SerializeMap::end
    0x64EB9F0: 0x5C55230,  # SerializeStructVariant::end
    0x64C2328: 0x450150,   # empty hashbrown RawTable control pointer
    0x64A1F18: 0x450150,   # empty hashbrown RawTable control pointer
}

MEMCPY_SLOT = 0x64DF508
MEMCPY_MARK = x.MARK_BASE + 0x500
TLS_PANIC_LOC_SLOT = 0x64C2540
TLS_PANIC_LOC_EXPECTED = ("library/std/src/thread/local.rs", 479, 25)

# Functions executed natively from the #115 ELF bytes (27 FDEs total).
EXECUTED_FUNCS = frozenset({
    0x5A758F0,
    0x4FEAA00, 0x4FEADE0, 0x4FEAFC0, 0x4FEB340,
    0x4FEB500, 0x4FEB630, 0x4FEB760, 0x4FEB940,
    0x51041F0, 0x5104C10, 0x51051B0, 0x5105500,
    0x5105BD0, 0x51064F0, 0x5106740,
    0x4E1C070, 0x2EABB50, 0x50A2410, 0x50A3340,
    0x4D522C0, 0x5110F70, 0x5113050,
    0x5C55A00, 0x5C55230, 0x5C558A0, 0x5C55420,
})

# Niche-tagged Result<serde_json::Value, Error> / Option<Value> discriminants in #115.
VAL_NULL = 0x8000000000000000
VAL_BOOL = 0x8000000000000001
VAL_NUMBER = 0x8000000000000002
VAL_STRING = 0x8000000000000003
VAL_ARRAY = 0x8000000000000004
VAL_ERR_OR_NONE = 0x8000000000000005

BUCKET_SIZE = 0x68  # 24B String key + 72B Value + 8B u64 hash
VALUE_SIZE = 0x48   # 72B serde_json::Value (preserve_order)

# Exact audited fs:-prefixed TLS RandomState seed instructions inside the executed callees.
# Every other 0x64 opcode is rejected with Halt.
FS_INSNS: dict[bytes, tuple[str, int]] = {
    b"\x64\x41\x80\x7f\x10\x00":             ("fs_cmp_r15_10_0", 6),
    b"\x64\x41\x0f\x10\x07":                 ("fs_movups_xmm0_r15", 5),
    b"\x64\x41\x0f\x10\x17":                 ("fs_movups_xmm2_r15", 5),
    b"\x64\x49\xff\x07":                     ("fs_inc_qword_r15", 4),
    b"\x64\x49\x8b\x3f":                     ("fs_mov_rdi_r15", 4),
    b"\x64\x49\x8b\x77\x08":                 ("fs_mov_rsi_r15_8", 5),
    b"\x64\x49\x89\x07":                     ("fs_mov_r15_rax", 4),
    b"\x64\x48\x8b\x04\x25\x00\x00\x00\x00": ("fs_mov_rax_fs0", 9),
    b"\x64\x80\x79\x10\x00":                 ("fs_cmp_rcx_10_0", 5),
}

TLS_BASE = x.HEAP_BASE + 0x1000
IN_ADDR = x.HEAP_BASE + 0x2000
OUT_ADDR = x.HEAP_BASE + 0x2400
ARENA_START = x.HEAP_BASE + 0x3000


def require(condition: bool, message: str) -> None:
    if type(condition) is not bool:
        raise ValueError("requirement condition must be exact bool")
    if type(message) is not str:
        raise ValueError("requirement message must be exact str")
    if not condition:
        raise ValueError(message)


def self_test_require() -> None:
    for bad_cond in (1, 0, "yes", None, [True]):
        raised = False
        try:
            require(bad_cond, "msg")  # type: ignore[arg-type]
        except ValueError as exc:
            raised = "exact bool" in str(exc)
        require(raised, f"require() must reject non-bool condition {bad_cond!r}")
    for bad_msg in (123, None, b"msg"):
        raised = False
        try:
            require(True, bad_msg)  # type: ignore[arg-type]
        except ValueError as exc:
            raised = "exact str" in str(exc)
        require(raised, f"require() must reject non-str message {bad_msg!r}")
    require(True, "exact bool true passes")
    failed = False
    try:
        require(False, "expected failure")
    except ValueError as exc:
        failed = str(exc) == "expected failure"
    require(failed, "require(False, ...) must raise ValueError with exact message")


class AllocErrorSignal(Exception):
    def __init__(self, align: int, size: int):
        super().__init__(f"handle_alloc_error(align={align}, size={size})")
        self.align = align
        self.size = size


class TlsPanicSignal(Exception):
    def __init__(self, loc_va: int):
        super().__init__(f"tls_panic(loc={loc_va:#x})")
        self.loc_va = loc_va


class FsMachine(x.Machine):
    """Subclass of x86_115.Machine handling only the 9 audited fs: TLS seed forms."""

    def __init__(self, image: x.Image, patches: dict[int, int] | None = None):
        super().__init__(image, patches=patches)
        self.tls_base = TLS_BASE
        self.fs_hits: set[int] = set()

    def _decode_at(self, pc: int) -> x.Insn:
        raw = bytes(self.read_code(pc, 16))
        if raw[0] == 0x64:
            for pattern, (op_name, length) in FS_INSNS.items():
                if raw.startswith(pattern):
                    return x.Insn(pc, length, op_name)
            raise x.Halt(f"unaudited fs: instruction at {pc:#x}: {raw[:8].hex()}")
        return x.decode(self.read_code, pc)

    def run(self, entry: int, args: dict[int, int], stack: tuple[int, ...] = ()) -> int:
        self.regs = [x.POISON] * 16
        for reg in x.CALLEE_SAVED:
            self.regs[reg] = 0x1111111111111100 + reg
        for reg, value in args.items():
            self.regs[reg] = value
        self.regs[x.RSP] = x.STACK_TOP - 0x100
        for value in reversed(stack):
            self.push(value)
        self.push(x.RETURN_SENTINEL)
        saved = {reg: self.regs[reg] for reg in x.CALLEE_SAVED}
        top = self.regs[x.RSP]
        pc = entry
        limit = self.step_limit
        cache = self.cache
        while pc != x.RETURN_SENTINEL:
            limit -= 1
            if limit < 0:
                raise x.Halt("step limit")
            row = cache.get(pc)
            if row is None:
                row = self._decode_at(pc)
                cache[pc] = row
            self.seen.add(pc)
            self.steps += 1
            if row.op.startswith("fs_"):
                pc = self._step_fs(row)
            else:
                pc = self.step(row)
        if self.regs[x.RSP] != top + 8:
            raise x.Halt("unbalanced stack")
        for reg, value in saved.items():
            if self.regs[reg] != value:
                raise x.Halt("callee-saved register changed")
        return self.regs[x.RAX]

    def _fs_addr(self, reg_idx: int, disp: int = 0) -> int:
        return (self.tls_base + self.regs[reg_idx] + disp) & x.MASK[8]

    def _step_fs(self, row: x.Insn) -> int:
        self.fs_hits.add(row.va)
        op = row.op
        if op == "fs_cmp_r15_10_0":
            val = self.memory.read(self._fs_addr(x.R15, 0x10), 1)
            self.add_sub(val, 0, 0, 1, True)
        elif op == "fs_cmp_rcx_10_0":
            val = self.memory.read(self._fs_addr(x.RCX, 0x10), 1)
            self.add_sub(val, 0, 0, 1, True)
        elif op == "fs_movups_xmm0_r15":
            self.xmm[0] = int.from_bytes(self.memory.bytes_at(self._fs_addr(x.R15), 16), "little")
        elif op == "fs_movups_xmm2_r15":
            self.xmm[2] = int.from_bytes(self.memory.bytes_at(self._fs_addr(x.R15), 16), "little")
        elif op == "fs_inc_qword_r15":
            addr = self._fs_addr(x.R15)
            carry = self.cf
            carry_unsup = "cf" in self.unsupported_flags
            val = self.add_sub(self.memory.read(addr, 8), 1, 0, 8, False)
            self.cf = carry
            if carry_unsup:
                self.unsupported_flags.add("cf")
            self.memory.write(addr, 8, val)
        elif op == "fs_mov_rdi_r15":
            self.regs[x.RDI] = self.memory.read(self._fs_addr(x.R15), 8)
        elif op == "fs_mov_rsi_r15_8":
            self.regs[x.RSI] = self.memory.read(self._fs_addr(x.R15, 0x8), 8)
        elif op == "fs_mov_r15_rax":
            self.memory.write(self._fs_addr(x.R15), 8, self.regs[x.RAX])
        elif op == "fs_mov_rax_fs0":
            self.regs[x.RAX] = self.tls_base
        else:
            raise x.Halt(f"unknown fs op {op} at {row.va:#x}")
        return row.next


def build_machine(
    image: x.Image,
    patches: dict[int, int] | None = None,
    *,
    fail_malloc_after: int | None = None,
    tls_null: bool = False,
    fail_field_va: int | None = None,
) -> tuple[FsMachine, dict[str, object]]:
    """Construct a configured FsMachine executing all 27 #115 serializer FDEs."""
    mach = FsMachine(image, patches=patches)
    mach.memory.reset(0x20000)
    relative = image.relative()

    # Bind verified RELATIVE slots + synthetic memcpy slot mark.
    for slot, target in RELATIVE_SLOTS.items():
        require(relative.get(slot) == target, f"RELATIVE slot {slot:#x} mismatch")
        mach.memory.statics[slot] = target
    mach.memory.statics[MEMCPY_SLOT] = MEMCPY_MARK

    # Initialize the 16-byte thread-local RandomState seed + initialized byte at fs:[-0x450].
    seed_addr = TLS_BASE - 0x450
    mach.memory.write(seed_addr + 0x00, 8, 0x0123456789ABCDEF)
    mach.memory.write(seed_addr + 0x08, 8, 0xFEDCBA9876543210)
    mach.memory.write(seed_addr + 0x10, 1, 1)

    state: dict[str, object] = {
        "arena": ARENA_START,
        "malloc_count": 0,
        "frees": [],
        "field_calls": [],
        "dropped_sv": 0,
    }

    def alloc(size: int, align: int = 16) -> int:
        cur = int(state["arena"])  # type: ignore[arg-type]
        aligned = (cur + align - 1) & ~(align - 1)
        nxt = aligned + max(size, 1)
        require(nxt < x.HEAP_BASE + x.HEAP_SIZE, "emulator heap exhausted")
        state["arena"] = nxt
        return aligned

    def stub_malloc(m: x.Machine) -> None:
        sz = m.regs[x.RDI]
        cnt = int(state["malloc_count"])  # type: ignore[arg-type]
        state["malloc_count"] = cnt + 1
        if fail_malloc_after is not None and cnt >= fail_malloc_after:
            m.regs[x.RAX] = 0
            return
        m.regs[x.RAX] = alloc(sz, 16)

    def stub_sdallocx(m: x.Machine) -> None:
        ptr = m.regs[x.RDI]
        sz = m.regs[x.RSI]
        frees: list[tuple[int, int]] = state["frees"]  # type: ignore[assignment]
        frees.append((ptr, sz))

    def stub_memcpy(m: x.Machine) -> None:
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.copy(dst, src, n)
        m.regs[x.RAX] = dst

    def stub_handle_alloc_error(m: x.Machine) -> None:
        raise AllocErrorSignal(m.regs[x.RDI], m.regs[x.RSI])

    def stub_tls_panic(m: x.Machine) -> None:
        raise TlsPanicSignal(m.regs[x.RDI])

    def insert_into_indexmap(
        m: x.Machine, out_ptr: int, map_ptr: int, key_ptr: int, val_ptr: int, key_hash: int
    ) -> None:
        cap = m.memory.read(map_ptr + 0x00, 8)
        entries_ptr = m.memory.read(map_ptr + 0x08, 8)
        length = m.memory.read(map_ptr + 0x10, 8)

        key_bytes_struct = m.memory.bytes_at(key_ptr, 24)
        new_k_ptr = struct.unpack_from("<Q", key_bytes_struct, 8)[0]
        new_k_len = struct.unpack_from("<Q", key_bytes_struct, 16)[0]
        new_k = m.memory.bytes_at(new_k_ptr, new_k_len) if new_k_len else b""
        val_bytes = m.memory.bytes_at(val_ptr, VALUE_SIZE)

        # Preserve exact IndexMap::insert_full replacement semantics if key already exists.
        for idx in range(length):
            b_addr = entries_ptr + idx * BUCKET_SIZE
            ex_ptr = m.memory.read(b_addr + 0x08, 8)
            ex_len = m.memory.read(b_addr + 0x10, 8)
            ex_k = m.memory.bytes_at(ex_ptr, ex_len) if ex_len else b""
            if ex_k == new_k:
                old_val = m.memory.bytes_at(b_addr + 0x18, VALUE_SIZE)
                m.memory.put_bytes(b_addr + 0x18, val_bytes)
                m.memory.write(out_ptr, 8, idx)
                m.memory.put_bytes(out_ptr + 8, old_val)
                m.regs[x.RAX] = out_ptr
                return

        if length == cap:
            new_cap = max(4, cap * 2)
            new_buf = alloc(new_cap * BUCKET_SIZE, 16)
            if length:
                m.memory.copy(new_buf, entries_ptr, length * BUCKET_SIZE)
            entries_ptr = new_buf
            cap = new_cap
            m.memory.write(map_ptr + 0x00, 8, cap)
            m.memory.write(map_ptr + 0x08, 8, entries_ptr)

        b_addr = entries_ptr + length * BUCKET_SIZE
        m.memory.put_bytes(b_addr + 0x00, key_bytes_struct)
        m.memory.put_bytes(b_addr + 0x18, val_bytes)
        m.memory.write(b_addr + 0x60, 8, key_hash)
        m.memory.write(map_ptr + 0x10, 8, length + 1)

        m.memory.write(out_ptr + 0x00, 8, length)
        m.memory.write(out_ptr + 0x08, 8, VAL_ERR_OR_NONE)
        m.regs[x.RAX] = out_ptr

    def stub_insert_full_4ef0f40(m: x.Machine) -> None:
        # (out: rdi, map: rsi, key: rdx, value: rcx)
        insert_into_indexmap(m, m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX], 0x55AA)

    def stub_insert_full_5c5e3b0(m: x.Machine) -> None:
        # (out: rdi, map: rsi, hash: rdx, key: rcx, value: r8)
        insert_into_indexmap(m, m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RCX], m.regs[x.R8], m.regs[x.RDX])

    def stub_hash_key_5c59840(m: x.Machine) -> None:
        # Deterministic 64-bit FNV-1a over key bytes at (rdx=ptr, rcx=len).
        ptr, length = m.regs[x.RDX], m.regs[x.RCX]
        data = m.memory.bytes_at(ptr, length) if length else b""
        h = 0xCBF29CE484222325
        for b in data:
            h = ((h ^ b) * 0x100000001B3) & x.MASK[8]
        m.regs[x.RAX] = h

    def stub_raw_table_with_capacity_5c5a3f0(m: x.Machine) -> None:
        # Initializes RawTable at rdi to empty header (ctrl=0x450150, mask=0, growth=0, items=0).
        rdi = m.regs[x.RDI]
        m.memory.write(rdi + 0x00, 8, 0x450150)
        m.memory.write(rdi + 0x08, 8, 0)
        m.memory.write(rdi + 0x10, 8, 0)
        m.memory.write(rdi + 0x18, 8, 0)
        m.regs[x.RAX] = rdi

    def stub_drop_option_value_5c55530(m: x.Machine) -> None:
        tag = m.memory.read(m.regs[x.RDI], 8)
        require(tag == VAL_ERR_OR_NONE, f"unexpected replaced value in end(): tag={tag:#x}")

    def stub_drop_value_50f0750(m: x.Machine) -> None:
        raise x.Halt("unexpected duplicate-key value drop at 0x50f0750")

    def stub_drop_entries_5b4f6a0(m: x.Machine) -> None:
        state["dropped_sv"] = int(state["dropped_sv"]) + 1  # type: ignore[arg-type]

    mach.real = set(EXECUTED_FUNCS)
    if tls_null:
        mach.real.discard(0x5C55420)
        mach.calls[0x5C55420] = lambda m: m.regs.__setitem__(x.RAX, 0)
    if fail_field_va is not None:
        mach.real.discard(fail_field_va)
        mach.real.add(0x5A517F0)
        call_counter = [0]

        def stub_failing_field(m: x.Machine) -> None:
            k_ptr, k_len = m.regs[x.RSI], m.regs[x.RDX]
            k_name = m.memory.bytes_at(k_ptr, k_len).decode()
            fcalls: list[str] = state["field_calls"]  # type: ignore[assignment]
            fcalls.append(k_name)
            call_counter[0] += 1
            m.regs[x.RAX] = 0xDEADBEEF00001234

        mach.calls[fail_field_va] = stub_failing_field

    mach.calls[0x4EF0F40] = stub_insert_full_4ef0f40
    mach.calls[0x5C5E3B0] = stub_insert_full_5c5e3b0
    mach.calls[0x5C59840] = stub_hash_key_5c59840
    mach.calls[0x5C5A3F0] = stub_raw_table_with_capacity_5c5a3f0
    mach.calls[0x5C55530] = stub_drop_option_value_5c55530
    mach.calls[0x50F0750] = stub_drop_value_50f0750
    mach.calls[0x5B4F6A0] = stub_drop_entries_5b4f6a0

    mach.slots[0x6355830] = stub_malloc
    mach.slots[0x635DE30] = stub_sdallocx
    mach.slots[MEMCPY_MARK] = stub_memcpy
    mach.slots[0x141E264] = stub_handle_alloc_error
    mach.slots[0x5C9D1C0] = stub_tls_panic
    return mach, state


def write_rust_string(mach: FsMachine, state: dict[str, object], dest_addr: int, text: str) -> None:
    raw = text.encode("utf-8")
    n = len(raw)
    if n == 0:
        mach.memory.write(dest_addr + 0x00, 8, 0)
        mach.memory.write(dest_addr + 0x08, 8, 1)
        mach.memory.write(dest_addr + 0x10, 8, 0)
        return
    cur = int(state["arena"])  # type: ignore[arg-type]
    buf = (cur + 15) & ~15
    state["arena"] = buf + n
    mach.memory.put_bytes(buf, raw)
    mach.memory.write(dest_addr + 0x00, 8, n)
    mach.memory.write(dest_addr + 0x08, 8, buf)
    mach.memory.write(dest_addr + 0x10, 8, n)


def encode_input_enum(mach: FsMachine, state: dict[str, object], vec: dict[str, object]) -> None:
    """Write the exact #115 in-memory ConsensusError layout at IN_ADDR."""
    # Fill 0x80 bytes with non-zero poison 0xCC first so reading an uninitialized offset is caught.
    mach.memory.put_bytes(IN_ADDR, b"\xcc" * 0x80)
    tag = int(vec["tag"])  # type: ignore[arg-type]
    fields: dict[str, object] = vec["fields"]  # type: ignore[assignment]
    mach.memory.write(IN_ADDR, 1, tag)

    if tag == 0:  # Hardfork { hardfork@+8, expected@+24 }
        mach.memory.write(IN_ADDR + 0x08, 8, int(fields["hardfork_version"]))  # type: ignore[arg-type]
        mach.memory.write(IN_ADDR + 0x10, 8, int(fields["hardfork_round"]))  # type: ignore[arg-type]
        mach.memory.write(IN_ADDR + 0x18, 8, int(fields["expected_version"]))  # type: ignore[arg-type]
        mach.memory.write(IN_ADDR + 0x20, 8, int(fields["expected_round"]))  # type: ignore[arg-type]
    elif tag == 3:  # BadBlockRound { block_round@+8, last_commit_round@+16 }
        mach.memory.write(IN_ADDR + 0x08, 8, int(fields["block_round"]))  # type: ignore[arg-type]
        mach.memory.write(IN_ADDR + 0x10, 8, int(fields["last_commit_round"]))  # type: ignore[arg-type]
    elif tag in (4, 24, 28, 35, 36, 37, 42):  # H256 newtypes @ +1
        h = bytes.fromhex(str(fields["hash"]))
        require(len(h) == 32, f"tag {tag} hash must be 32 bytes")
        mach.memory.put_bytes(IN_ADDR + 0x01, h)
    elif tag == 12:  # BlockTcQcRound { qc_round@+8 }
        mach.memory.write(IN_ADDR + 0x08, 8, int(fields["qc_round"]))  # type: ignore[arg-type]
    elif tag == 13:  # BadBlockProposer { proposer@+1, expected@+21 }
        p = bytes.fromhex(str(fields["proposer"]))
        ex = bytes.fromhex(str(fields["expected"]))
        require(len(p) == 20 and len(ex) == 20, "tag 13 addresses must be 20 bytes")
        mach.memory.put_bytes(IN_ADDR + 0x01, p)
        mach.memory.put_bytes(IN_ADDR + 0x15, ex)
    elif tag == 14:  # BadHeartbeatAckDestination { heartbeat_validator@+1, expected@+21 }
        hv = bytes.fromhex(str(fields["heartbeat_validator"]))
        ex = bytes.fromhex(str(fields["expected"]))
        require(len(hv) == 20 and len(ex) == 20, "tag 14 addresses must be 20 bytes")
        mach.memory.put_bytes(IN_ADDR + 0x01, hv)
        mach.memory.put_bytes(IN_ADDR + 0x15, ex)
    elif tag == 16:  # Equivocation { known_block@+8, new_block@+32 }
        write_rust_string(mach, state, IN_ADDR + 0x08, str(fields["known_block"]))
        write_rust_string(mach, state, IN_ADDR + 0x20, str(fields["new_block"]))
    elif tag in (19, 32):  # RpcPeer(String) / RpcRequest(String) @ +8
        write_rust_string(mach, state, IN_ADDR + 0x08, str(fields["message"]))
    elif tag == 22:  # ClientBlockQcRound { round@+8, expected@+16 }
        mach.memory.write(IN_ADDR + 0x08, 8, int(fields["round"]))  # type: ignore[arg-type]
        mach.memory.write(IN_ADDR + 0x10, 8, int(fields["expected"]))  # type: ignore[arg-type]
    elif tag == 23:  # ClientBlockQcHash { hash@+1, expected@+33 }
        h = bytes.fromhex(str(fields["hash"]))
        ex = bytes.fromhex(str(fields["expected"]))
        require(len(h) == 32 and len(ex) == 32, "tag 23 hashes must be 32 bytes")
        mach.memory.put_bytes(IN_ADDR + 0x01, h)
        mach.memory.put_bytes(IN_ADDR + 0x21, ex)
    elif tag == 33:  # NodeMsgDeserialize(Ipv4Addr) @ +1
        ip = bytes(int(b) for b in fields["ip"])  # type: ignore[attr-defined]
        require(len(ip) == 4, "tag 33 ip must be 4 bytes")
        mach.memory.put_bytes(IN_ADDR + 0x01, ip)
    elif tag == 34:  # ValidatorIPMismatch { validator@+1, node_ip@+21, expected_ip@+25 }
        val = bytes.fromhex(str(fields["validator"]))
        nip = bytes(int(b) for b in fields["node_ip"])  # type: ignore[attr-defined]
        require(len(val) == 20 and len(nip) == 4, "tag 34 validator/node_ip sizes")
        mach.memory.put_bytes(IN_ADDR + 0x01, val)
        mach.memory.put_bytes(IN_ADDR + 0x15, nip)
        exp_ip = fields["expected_ip"]
        if exp_ip is None:
            mach.memory.write(IN_ADDR + 0x19, 1, 0)
        else:
            eip = bytes(int(b) for b in exp_ip)  # type: ignore[attr-defined]
            require(len(eip) == 4, "tag 34 expected_ip must be 4 bytes")
            mach.memory.write(IN_ADDR + 0x19, 1, 1)
            mach.memory.put_bytes(IN_ADDR + 0x1A, eip)
    elif tag == 38:  # TxUnexpectedBroadcaster { broadcaster@+1, tx_hash@+21 }
        bc = bytes.fromhex(str(fields["broadcaster"]))
        txh = bytes.fromhex(str(fields["tx_hash"]))
        require(len(bc) == 20 and len(txh) == 32, "tag 38 sizes")
        mach.memory.put_bytes(IN_ADDR + 0x01, bc)
        mach.memory.put_bytes(IN_ADDR + 0x15, txh)
    elif tag == 39:  # AddTxDuplicateBroadcasterNonce { tx_hash@+1, existing_tx_hash@+33 }
        txh = bytes.fromhex(str(fields["tx_hash"]))
        exh = bytes.fromhex(str(fields["existing_tx_hash"]))
        require(len(txh) == 32 and len(exh) == 32, "tag 39 sizes")
        mach.memory.put_bytes(IN_ADDR + 0x01, txh)
        mach.memory.put_bytes(IN_ADDR + 0x21, exh)
    elif tag == 40:  # MissingValidatorSetRound(u64) @ +8
        mach.memory.write(IN_ADDR + 0x08, 8, int(fields["round"]))  # type: ignore[arg-type]
    elif tag == 41:  # BlockTooManyTxs(usize) @ +8
        mach.memory.write(IN_ADDR + 0x08, 8, int(fields["count"]))  # type: ignore[arg-type]
    elif tag == 43:  # TxTooLarge { n_bytes@+8, tx_hash@+16 }
        mach.memory.write(IN_ADDR + 0x08, 8, int(fields["n_bytes"]))  # type: ignore[arg-type]
        txh = bytes.fromhex(str(fields["tx_hash"]))
        require(len(txh) == 32, "tag 43 tx_hash must be 32 bytes")
        mach.memory.put_bytes(IN_ADDR + 0x10, txh)
    elif tag == 44:  # SignerNotValidator(H160) @ +1
        v = bytes.fromhex(str(fields["validator"]))
        require(len(v) == 20, "tag 44 validator must be 20 bytes")
        mach.memory.put_bytes(IN_ADDR + 0x01, v)
    elif tag == 45:  # CertifiedRoundsOutOfOrder { round@+8, certified_parent_round@+16, committed_round@+24 }
        mach.memory.write(IN_ADDR + 0x08, 8, int(fields["round"]))  # type: ignore[arg-type]
        mach.memory.write(IN_ADDR + 0x10, 8, int(fields["certified_parent_round"]))  # type: ignore[arg-type]
        mach.memory.write(IN_ADDR + 0x18, 8, int(fields["committed_round"]))  # type: ignore[arg-type]
    else:
        require(vec["kind"] == "unit", f"unexpected non-unit tag {tag}")


def decode_serde_json_value(mach: FsMachine, addr: int) -> object:
    """Decode a #115 Result<serde_json::Value, Error> directly from emulated memory."""
    word0 = mach.memory.read(addr + 0x00, 8)
    if word0 == VAL_NULL:
        return None
    if word0 == VAL_BOOL:
        return bool(mach.memory.read(addr + 0x08, 1))
    if word0 == VAL_NUMBER:
        n_tag = mach.memory.read(addr + 0x08, 8)
        require(n_tag == 0, f"expected PosInt(0) number tag, got {n_tag}")
        return mach.memory.read(addr + 0x10, 8)
    if word0 == VAL_STRING:
        ptr = mach.memory.read(addr + 0x10, 8)
        slen = mach.memory.read(addr + 0x18, 8)
        raw = mach.memory.bytes_at(ptr, slen) if slen else b""
        return raw.decode("utf-8")
    if word0 == VAL_ERR_OR_NONE:
        err_ptr = mach.memory.read(addr + 0x08, 8)
        raise x.Halt(f"serializer returned Err({err_ptr:#x})")
    require(word0 < VAL_NULL, f"unexpected serde_json::Value tag {word0:#x}")
    # Value::Object(IndexMap<String, Value>) — niche-tagged via entries.cap < 2^63.
    entries_ptr = mach.memory.read(addr + 0x08, 8)
    entries_len = mach.memory.read(addr + 0x10, 8)
    obj: list[tuple[str, object]] = []
    for idx in range(entries_len):
        b_addr = entries_ptr + idx * BUCKET_SIZE
        k_ptr = mach.memory.read(b_addr + 0x08, 8)
        k_len = mach.memory.read(b_addr + 0x10, 8)
        key = (mach.memory.bytes_at(k_ptr, k_len) if k_len else b"").decode("utf-8")
        val = decode_serde_json_value(mach, b_addr + 0x18)
        obj.append((key, val))
    return obj


def format_ordered_json(val: object) -> str:
    """Serialize decoded ordered value to compact JSON matching serde_json::to_string."""
    if val is None:
        return "null"
    if type(val) is bool:
        return "true" if val else "false"
    if type(val) is int:
        return str(val)
    if type(val) is str:
        return json.dumps(val, ensure_ascii=False, sort_keys=True)
    if type(val) is list:
        parts = [f"{json.dumps(k, ensure_ascii=False, sort_keys=True)}:{format_ordered_json(v)}" for k, v in val]
        return "{" + ",".join(parts) + "}"
    raise ValueError(f"unsupported value type {type(val).__name__}")


def emulate_vector(
    image: x.Image, vec: dict[str, object], patches: dict[int, int] | None = None
) -> tuple[str, int, set[int], set[int]]:
    mach, state = build_machine(image, patches=patches)
    encode_input_enum(mach, state, vec)
    ret = mach.run(TARGET_VA, {x.RDI: OUT_ADDR, x.RSI: IN_ADDR})
    require(ret == OUT_ADDR, f"sret RAX mismatch: {ret:#x} != {OUT_ADDR:#x}")
    decoded = decode_serde_json_value(mach, OUT_ADDR)
    return format_ordered_json(decoded), mach.steps, set(mach.seen), set(mach.fs_hits)


def h256(seed: int) -> str:
    return bytes((seed + i * 7) & 0xFF for i in range(32)).hex()


def h160(seed: int) -> str:
    return bytes((seed + i * 11) & 0xFF for i in range(20)).hex()


def build_vector_specs() -> list[dict[str, object]]:
    """Complete deterministic test corpus covering all 46 variants + edge cases."""
    u64_max = (1 << 64) - 1
    zero32 = "00" * 32
    ff32 = "ff" * 32
    zero20 = "00" * 20
    ff20 = "ff" * 20
    lead0_32 = "01" + "23456789abcdef" * 4 + "001122"  # starts with 0x0 nibble!
    lead0_20 = "0a" + "1b2c3d4e5f60718293a4b5c6d7e8f900112233"

    specs: list[dict[str, object]] = [
        # Tag 0: Hardfork { hardfork, expected }
        {"id": "V001", "tag": 0, "variant": "Hardfork", "kind": "struct",
         "fields": {"hardfork_version": 1, "hardfork_round": 2, "expected_version": 3, "expected_round": 4}},
        {"id": "V002", "tag": 0, "variant": "Hardfork", "kind": "struct",
         "fields": {"hardfork_version": 0, "hardfork_round": u64_max, "expected_version": u64_max, "expected_round": 0}},
        # Tags 1..2: unit
        {"id": "V003", "tag": 1, "variant": "SignableContentVerifySignature", "kind": "unit", "fields": {}},
        {"id": "V004", "tag": 2, "variant": "VerifyQcSignature", "kind": "unit", "fields": {}},
        # Tag 3: BadBlockRound { block_round, last_commit_round }
        {"id": "V005", "tag": 3, "variant": "BadBlockRound", "kind": "struct",
         "fields": {"block_round": 100, "last_commit_round": 99}},
        {"id": "V006", "tag": 3, "variant": "BadBlockRound", "kind": "struct",
         "fields": {"block_round": 0, "last_commit_round": u64_max}},
        # Tag 4: BlockAlreadyRegistered(BlockHash)
        {"id": "V007", "tag": 4, "variant": "BlockAlreadyRegistered", "kind": "newtype",
         "fields": {"hash": zero32}},
        {"id": "V008", "tag": 4, "variant": "BlockAlreadyRegistered", "kind": "newtype",
         "fields": {"hash": lead0_32}},
        # Tags 5..11: unit
        {"id": "V009", "tag": 5, "variant": "QcRoundBeforeHardfork", "kind": "unit", "fields": {}},
        {"id": "V010", "tag": 6, "variant": "QcGenesisInvalid", "kind": "unit", "fields": {}},
        {"id": "V011", "tag": 7, "variant": "QcNoQuorum", "kind": "unit", "fields": {}},
        {"id": "V012", "tag": 8, "variant": "TcNoQuorum", "kind": "unit", "fields": {}},
        {"id": "V013", "tag": 9, "variant": "VerifyTcSignature", "kind": "unit", "fields": {}},
        {"id": "V014", "tag": 10, "variant": "TimeoutBadQc", "kind": "unit", "fields": {}},
        {"id": "V015", "tag": 11, "variant": "TcBadQc", "kind": "unit", "fields": {}},
        # Tag 12: BlockTcQcRound { qc_round } (struct variant, NOT tuple!)
        {"id": "V016", "tag": 12, "variant": "BlockTcQcRound", "kind": "struct",
         "fields": {"qc_round": 42}},
        {"id": "V017", "tag": 12, "variant": "BlockTcQcRound", "kind": "struct",
         "fields": {"qc_round": u64_max}},
        # Tag 13: BadBlockProposer { proposer, expected }
        {"id": "V018", "tag": 13, "variant": "BadBlockProposer", "kind": "struct",
         "fields": {"proposer": lead0_20, "expected": h160(0x33)}},
        # Tag 14: BadHeartbeatAckDestination { heartbeat_validator, expected }
        {"id": "V019", "tag": 14, "variant": "BadHeartbeatAckDestination", "kind": "struct",
         "fields": {"heartbeat_validator": zero20, "expected": ff20}},
        # Tag 15: unit
        {"id": "V020", "tag": 15, "variant": "EmptyValidators", "kind": "unit", "fields": {}},
        # Tag 16: Equivocation { known_block, new_block }
        {"id": "V021", "tag": 16, "variant": "Equivocation", "kind": "struct",
         "fields": {"known_block": "", "new_block": ""}},
        {"id": "V022", "tag": 16, "variant": "Equivocation", "kind": "struct",
         "fields": {"known_block": "block \"A\"\nline\\2", "new_block": "block \tB\r\x08\x0c\x00\x1f"}},
        # Tags 17..18: unit
        {"id": "V023", "tag": 17, "variant": "RpcNotFound", "kind": "unit", "fields": {}},
        {"id": "V024", "tag": 18, "variant": "RpcNoPeerResponse", "kind": "unit", "fields": {}},
        # Tag 19: RpcPeer(String)
        {"id": "V025", "tag": 19, "variant": "RpcPeer", "kind": "newtype",
         "fields": {"message": ""}},
        {"id": "V026", "tag": 19, "variant": "RpcPeer", "kind": "newtype",
         "fields": {"message": "peer timeout: \"10.0.0.1\"\\err\n"}},
        # Tags 20..21: unit
        {"id": "V027", "tag": 20, "variant": "RpcBadResponse", "kind": "unit", "fields": {}},
        {"id": "V028", "tag": 21, "variant": "NoClientBlocks", "kind": "unit", "fields": {}},
        # Tag 22: ClientBlockQcRound { round, expected }
        {"id": "V029", "tag": 22, "variant": "ClientBlockQcRound", "kind": "struct",
         "fields": {"round": 777, "expected": 778}},
        # Tag 23: ClientBlockQcHash { hash, expected }
        {"id": "V030", "tag": 23, "variant": "ClientBlockQcHash", "kind": "struct",
         "fields": {"hash": h256(0x10), "expected": h256(0x90)}},
        # Tag 24: ClientBlockTx(H256)
        {"id": "V031", "tag": 24, "variant": "ClientBlockTx", "kind": "newtype",
         "fields": {"hash": h256(0x24)}},
        # Tags 25..27: unit
        {"id": "V032", "tag": 25, "variant": "ClientBlockTxHashes", "kind": "unit", "fields": {}},
        {"id": "V033", "tag": 26, "variant": "ClientBlockUnexpectedCommitProof", "kind": "unit", "fields": {}},
        {"id": "V034", "tag": 27, "variant": "ClientBlockMissingCommitProof", "kind": "unit", "fields": {}},
        # Tag 28: ClientBlockMissingTx(H256)
        {"id": "V035", "tag": 28, "variant": "ClientBlockMissingTx", "kind": "newtype",
         "fields": {"hash": ff32}},
        # Tags 29..31: unit
        {"id": "V036", "tag": 29, "variant": "CommitProofChildQc", "kind": "unit", "fields": {}},
        {"id": "V037", "tag": 30, "variant": "CommitProofGrandchildQc", "kind": "unit", "fields": {}},
        {"id": "V038", "tag": 31, "variant": "CommitProofConsecutive", "kind": "unit", "fields": {}},
        # Tag 32: RpcRequest(String)
        {"id": "V039", "tag": 32, "variant": "RpcRequest", "kind": "newtype",
         "fields": {"message": ""}},
        {"id": "V040", "tag": 32, "variant": "RpcRequest", "kind": "newtype",
         "fields": {"message": "bad rpc utf8: \u00e9\u2603"}},
        # Tag 33: NodeMsgDeserialize(Ipv4Addr) — bare IPv4 string, all 3 digit-width boundaries
        {"id": "V041", "tag": 33, "variant": "NodeMsgDeserialize", "kind": "newtype",
         "fields": {"ip": [0, 0, 0, 0]}},
        {"id": "V042", "tag": 33, "variant": "NodeMsgDeserialize", "kind": "newtype",
         "fields": {"ip": [9, 10, 99, 100]}},
        {"id": "V043", "tag": 33, "variant": "NodeMsgDeserialize", "kind": "newtype",
         "fields": {"ip": [10, 9, 100, 99]}},
        {"id": "V044", "tag": 33, "variant": "NodeMsgDeserialize", "kind": "newtype",
         "fields": {"ip": [255, 255, 255, 255]}},
        # Tag 34: ValidatorIPMismatch { validator, node_ip: NodeIp, expected_ip: Option<NodeIp> }
        {"id": "V045", "tag": 34, "variant": "ValidatorIPMismatch", "kind": "struct",
         "fields": {"validator": h160(0x41), "node_ip": [10, 0, 0, 1], "expected_ip": None}},
        {"id": "V046", "tag": 34, "variant": "ValidatorIPMismatch", "kind": "struct",
         "fields": {"validator": lead0_20, "node_ip": [192, 168, 9, 100], "expected_ip": [127, 0, 0, 1]}},
        {"id": "V047", "tag": 34, "variant": "ValidatorIPMismatch", "kind": "struct",
         "fields": {"validator": ff20, "node_ip": [0, 10, 99, 255], "expected_ip": [255, 100, 10, 0]}},
        # Tags 35..37: H256 newtypes
        {"id": "V048", "tag": 35, "variant": "AddTxDuplicate", "kind": "newtype",
         "fields": {"hash": h256(0x35)}},
        {"id": "V049", "tag": 36, "variant": "AddTxCommitted", "kind": "newtype",
         "fields": {"hash": h256(0x36)}},
        {"id": "V050", "tag": 37, "variant": "AddTxNotSignedAction", "kind": "newtype",
         "fields": {"hash": h256(0x37)}},
        # Tag 38: TxUnexpectedBroadcaster { tx_hash, broadcaster } (reordered in #115 memory!)
        {"id": "V051", "tag": 38, "variant": "TxUnexpectedBroadcaster", "kind": "struct",
         "fields": {"tx_hash": h256(0x51), "broadcaster": h160(0x88)}},
        {"id": "V052", "tag": 38, "variant": "TxUnexpectedBroadcaster", "kind": "struct",
         "fields": {"tx_hash": lead0_32, "broadcaster": zero20}},
        # Tag 39: AddTxDuplicateBroadcasterNonce { tx_hash, existing_tx_hash }
        {"id": "V053", "tag": 39, "variant": "AddTxDuplicateBroadcasterNonce", "kind": "struct",
         "fields": {"tx_hash": h256(0x39), "existing_tx_hash": h256(0xA9)}},
        # Tag 40: MissingValidatorSetRound(Round)
        {"id": "V054", "tag": 40, "variant": "MissingValidatorSetRound", "kind": "newtype",
         "fields": {"round": 0}},
        {"id": "V055", "tag": 40, "variant": "MissingValidatorSetRound", "kind": "newtype",
         "fields": {"round": u64_max}},
        # Tag 41: BlockTooManyTxs(usize)
        {"id": "V056", "tag": 41, "variant": "BlockTooManyTxs", "kind": "newtype",
         "fields": {"count": 0}},
        {"id": "V057", "tag": 41, "variant": "BlockTooManyTxs", "kind": "newtype",
         "fields": {"count": 10001}},
        {"id": "V058", "tag": 41, "variant": "BlockTooManyTxs", "kind": "newtype",
         "fields": {"count": u64_max}},
        # Tag 42: BlockDuplicateTx(H256)
        {"id": "V059", "tag": 42, "variant": "BlockDuplicateTx", "kind": "newtype",
         "fields": {"hash": h256(0x42)}},
        # Tag 43: TxTooLarge { tx_hash, n_bytes } (reordered in #115 memory!)
        {"id": "V060", "tag": 43, "variant": "TxTooLarge", "kind": "struct",
         "fields": {"tx_hash": h256(0x43), "n_bytes": 1048577}},
        {"id": "V061", "tag": 43, "variant": "TxTooLarge", "kind": "struct",
         "fields": {"tx_hash": zero32, "n_bytes": u64_max}},
        # Tag 44: SignerNotValidator(H160)
        {"id": "V062", "tag": 44, "variant": "SignerNotValidator", "kind": "newtype",
         "fields": {"validator": zero20}},
        {"id": "V063", "tag": 44, "variant": "SignerNotValidator", "kind": "newtype",
         "fields": {"validator": lead0_20}},
        # Tag 45: CertifiedRoundsOutOfOrder { round, certified_parent_round, committed_round }
        {"id": "V064", "tag": 45, "variant": "CertifiedRoundsOutOfOrder", "kind": "struct",
         "fields": {"round": 500, "certified_parent_round": 498, "committed_round": 499}},
        {"id": "V065", "tag": 45, "variant": "CertifiedRoundsOutOfOrder", "kind": "struct",
         "fields": {"round": 0, "certified_parent_round": 1, "committed_round": u64_max}},
    ]
    covered_tags = {int(s["tag"]) for s in specs}  # type: ignore[arg-type]
    require(covered_tags == set(range(VARIANT_COUNT)), "specs must cover all 46 tags 0..=45")
    return specs


# 12 surgical ELF mutants verified against GNU objdump before patching.
ELF_MUTANTS: list[tuple[str, int, bytes, bytes, str, str]] = [
    # (id, va, orig_bytes, patch_bytes, target_vector_id, description)
    ("E01", 0x5A7592C, bytes.fromhex("48b848617264666f726b"), bytes.fromhex("48b858617264666f726b"),
     "V001", "Hardfork variant literal 'H'->'X' at 0x5a7592c"),
    ("E02", 0x5A75F96, bytes.fromhex("4983c608"), bytes.fromhex("4983c610"),
     "V016", "BlockTcQcRound qc_round offset +0x8->+0x10 at 0x5a75f96"),
    ("E03", 0x5A76B1B, bytes.fromhex("498d4e15"), bytes.fromhex("498d4e01"),
     "V051", "TxUnexpectedBroadcaster tx_hash offset +0x15->+0x1 at 0x5a76b1b"),
    ("E04", 0x5A75A24, bytes.fromhex("498d4e10"), bytes.fromhex("498d4e08"),
     "V060", "TxTooLarge tx_hash offset +0x10->+0x8 at 0x5a75a24"),
    ("E05", 0x4FEB7D6, bytes.fromhex("803901"), bytes.fromhex("803900"),
     "V046", "Option<NodeIp> tag compare 1->0 at 0x4feb7d6"),
    ("E06", 0x4FEB3BC, bytes.fromhex("41b902000000"), bytes.fromhex("41b901000000"),
     "V045", "NodeIp 'Ip' key len 2->1 at 0x4feb3bc"),
    ("E07", 0x5A75E8A, bytes.fromhex("41b912000000"), bytes.fromhex("41b911000000"),
     "V041", "NodeMsgDeserialize variant len 0x12->0x11 at 0x5a75e8a"),
    ("E08", 0x4D52361, bytes.fromhex("ba07000000"), bytes.fromhex("ba06000000"),
     "V001", "Hardfork 'version' key len 7->6 at 0x4d52361"),
    ("E09", 0x4E1C08C, bytes.fromhex("4531c0"), bytes.fromhex("41b001"),
     "V008", "serialize_raw skip_leading_zeros false->true at 0x4e1c08c"),
    ("E10", 0x5A765D5, bytes.fromhex("66c74008756d"), bytes.fromhex("66c740087558"),
     "V011", "QcNoQuorum/TcNoQuorum tail 'um'->'uX' at 0x5a765d5"),
    ("E11", 0x50A2478, bytes.fromhex("80f909"), bytes.fromhex("80f90a"),
     "V043", "Ipv4Addr 1-digit threshold 9->10 at 0x50a2478"),
    ("E12", 0x5A7673A, bytes.fromhex("498d4e10"), bytes.fromhex("498d4e18"),
     "V064", "CertifiedRoundsOutOfOrder parent offset +0x10->+0x18 at 0x5a7673a"),
]

# 10 isolated Rust mutants applied strictly to a temporary copy of src/node115-consensus.
RUST_MUTANTS: list[tuple[str, str, str, str]] = [
    ("R01",
     '            ("version".to_owned(), ErrorJsonValue::U64(self.version)),\n'
     '            ("round".to_owned(), ErrorJsonValue::U64(self.round)),',
     '            ("round".to_owned(), ErrorJsonValue::U64(self.round)),\n'
     '            ("version".to_owned(), ErrorJsonValue::U64(self.version)),',
     "swap Hardfork field order (round before version)"),
    ("R02",
     '            Self::BlockTcQcRound { qc_round } => {\n'
     '                struct_variant("BlockTcQcRound", vec![("qc_round", ErrorJsonValue::U64(*qc_round))])\n'
     '            }',
     '            Self::BlockTcQcRound { qc_round } => {\n'
     '                newtype_variant("BlockTcQcRound", ErrorJsonValue::U64(*qc_round))\n'
     '            }',
     "regress BlockTcQcRound from struct variant to tuple/newtype variant"),
    ("R03",
     '                    ("node_ip", node_ip.to_json_value()),',
     '                    ("node_ip", ErrorJsonValue::String(match *node_ip { ConsensusNodeIp::Ip(o) => format_ipv4(o) })),',
     "regress ValidatorIPMismatch.node_ip from NodeIp wrapper to bare IPv4"),
    ("R04",
     '                            Some(ip) => ip.to_json_value(),\n'
     '                            None => ErrorJsonValue::Null,',
     '                            Some(_) => ErrorJsonValue::Null,\n'
     '                            None => ConsensusNodeIp::Ip([0, 0, 0, 0]).to_json_value(),',
     "invert ValidatorIPMismatch.expected_ip Option polarity"),
    ("R05",
     '                    ("tx_hash", hex_value(tx_hash)),\n'
     '                    ("broadcaster", hex_value(broadcaster)),',
     '                    ("broadcaster", hex_value(broadcaster)),\n'
     '                    ("tx_hash", hex_value(tx_hash)),',
     "swap TxUnexpectedBroadcaster field order to memory order"),
    ("R06",
     '                    ("tx_hash", hex_value(tx_hash)),\n'
     '                    ("n_bytes", ErrorJsonValue::U64(*n_bytes)),',
     '                    ("n_bytes", ErrorJsonValue::U64(*n_bytes)),\n'
     '                    ("tx_hash", hex_value(tx_hash)),',
     "swap TxTooLarge field order to memory order"),
    ("R07",
     'const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";',
     'const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";',
     "change lowercase hex table to uppercase"),
    ("R08",
     '    out.push_str("0x");',
     '    out.push_str("");',
     "omit 0x prefix in format_hex_prefixed"),
    ("R09",
     '            Self::QcNoQuorum => "QcNoQuorum",',
     '            Self::QcNoQuorum => "QcNoQuoruX",',
     "corrupt unit variant name QcNoQuorum"),
    ("R10",
     '                    (\n'
     '                        "certified_parent_round",\n'
     '                        ErrorJsonValue::U64(*certified_parent_round),\n'
     '                    ),\n'
     '                    ("committed_round", ErrorJsonValue::U64(*committed_round)),',
     '                    (\n'
     '                        "certified_parent_round",\n'
     '                        ErrorJsonValue::U64(*committed_round),\n'
     '                    ),\n'
     '                    ("committed_round", ErrorJsonValue::U64(*certified_parent_round)),',
     "swap certified_parent_round and committed_round values"),
]


def verify_static_facts(image: x.Image) -> None:
    print(f"binary sha256={x.SHA256} ok")

    # 1. Exact .eh_frame FDE bounds for all 35 audited functions.
    for start, (end, label) in FDES.items():
        got = image.exact_fde(start)
        require(got == (start, end), f"FDE mismatch for {start:#x}: got {got}, expected {(start, end)}")
    print(f"fdes verified={len(FDES)} primary=0x5a758f0..0x5a77000 (5904 B)")

    # 2. Primary target decodes linearly end-to-end with zero leftover bytes.
    primary_insns = x.decode_range(image, TARGET_VA, FDES[TARGET_VA][0])
    require(len(primary_insns) == 1124, f"expected 1124 insns in 0x5a758f0, got {len(primary_insns)}")

    # 3. 46-entry jump table at 0x9397f8.
    jt_off = image.offset(JUMP_TABLE_VA)
    primary_end = FDES[TARGET_VA][0]
    for tag in range(VARIANT_COUNT):
        rel = struct.unpack_from("<i", image.blob, jt_off + 4 * tag)[0]
        target = JUMP_TABLE_VA + rel
        require(TARGET_VA <= target < primary_end, f"jump table tag {tag} target {target:#x} out of FDE")
    sentinel_rel = struct.unpack_from("<i", image.blob, jt_off + 4 * VARIANT_COUNT)[0]
    sentinel_target = JUMP_TABLE_VA + sentinel_rel
    require(not (TARGET_VA <= sentinel_target < primary_end), "jump table did not terminate at index 46")
    print(f"jump_table va={JUMP_TABLE_VA:#x} entries={VARIANT_COUNT} sentinel={sentinel_target:#x} ok")

    # 4. RELATIVE slots & panic Location record.
    relative = image.relative()
    for slot, target in RELATIVE_SLOTS.items():
        require(relative.get(slot) == target, f"RELATIVE {slot:#x} expected {target:#x}, got {relative.get(slot)}")
    loc = image.location(TLS_PANIC_LOC_SLOT, relative)
    require(loc == TLS_PANIC_LOC_EXPECTED, f"Location {TLS_PANIC_LOC_SLOT:#x} mismatch: {loc}")
    print(f"relocations verified={len(RELATIVE_SLOTS)} tls_loc={loc[0]}:{loc[1]}:{loc[2]} ok")


def verify_error_and_oom_paths(image: x.Image) -> None:
    specs = build_vector_specs()
    v_hardfork = specs[0]  # Tag 0: 2 calls to 0x4feb940
    v_unit = specs[2]      # Tag 1: SignableContentVerifySignature (len 30)

    # 1. Field error propagation: 1st serialize_field fails -> Err(0x8000000000000005), 2nd skipped, drop called.
    mach, state = build_machine(image, fail_field_va=0x4FEB940)
    encode_input_enum(mach, state, v_hardfork)
    ret = mach.run(TARGET_VA, {x.RDI: OUT_ADDR, x.RSI: IN_ADDR})
    require(ret == OUT_ADDR, "error-path sret mismatch")
    require(mach.memory.read(OUT_ADDR, 8) == VAL_ERR_OR_NONE, "expected Result::Err tag 0x8000000000000005")
    require(mach.memory.read(OUT_ADDR + 8, 8) == 0xDEADBEEF00001234, "expected propagated Box<ErrorImpl> ptr")
    require(state["field_calls"] == ["hardfork"], f"expected short-circuit after 'hardfork', got {state['field_calls']}")
    require(int(state["dropped_sv"]) == 1, f"expected 1 SerializeStructVariant drop, got {state['dropped_sv']}")
    require(0x5A517F0 in mach.seen, "expected native drop_in_place::<SerializeStructVariant> (0x5a517f0) to execute")
    print("error_path field_err_short_circuit=hardfork err_tag=0x8000000000000005 drop_sv=1 native_drop=0x5a517f0 ok")

    # 2. OOM path on unit variant (tag 1, len 30 -> handle_alloc_error(align=1, size=30)).
    mach, state = build_machine(image, fail_malloc_after=0)
    encode_input_enum(mach, state, v_unit)
    oom_hit = None
    try:
        mach.run(TARGET_VA, {x.RDI: OUT_ADDR, x.RSI: IN_ADDR})
    except AllocErrorSignal as sig:
        oom_hit = (sig.align, sig.size)
    require(oom_hit == (1, 30), f"expected OOM (1, 30) on tag 1, got {oom_hit}")
    print("error_path oom_unit_tag1=handle_alloc_error(1,30) ok")

    # 3. TLS-null panic path on struct variant (tag 0 -> [0x64e09a8] with Location 0x64c2540).
    mach, state = build_machine(image, tls_null=True)
    encode_input_enum(mach, state, v_hardfork)
    tls_hit = None
    try:
        mach.run(TARGET_VA, {x.RDI: OUT_ADDR, x.RSI: IN_ADDR})
    except TlsPanicSignal as sig:
        tls_hit = sig.loc_va
    require(tls_hit == TLS_PANIC_LOC_SLOT, f"expected TLS panic Location {TLS_PANIC_LOC_SLOT:#x}, got {tls_hit}")
    print(f"error_path tls_null_tag0=panic({TLS_PANIC_LOC_SLOT:#x}) ok")


def verify_elf_mutants(image: x.Image, rows_by_id: dict[str, dict[str, object]]) -> None:
    for mid, va, orig, patch, vid, desc in ELF_MUTANTS:
        require(len(orig) == len(patch) and orig != patch, f"{mid}: invalid patch lengths")
        off = image.offset(va)
        actual = bytes(image.blob[off:off + len(orig)])
        require(actual == orig, f"{mid}: ELF bytes at {va:#x} are {actual.hex()}, expected {orig.hex()}")
        patches = {va + i: patch[i] for i in range(len(patch))}
        vec = rows_by_id[vid]
        expected = str(vec["expected_json"])
        mutated, _, _, _ = emulate_vector(image, vec, patches=patches)
        require(mutated != expected, f"{mid}: ELF mutant did not change {vid} output")
        print(f"elf_mutant {mid} va={va:#x} vector={vid} killed ok ({desc})")


def verify_rust_mutants() -> None:
    src_file = CRATE_DIR / "src" / "error_serialize.rs"
    orig_src = src_file.read_text(encoding="utf-8")
    shared_target_dir = CRATE_DIR / "target"

    # Build an isolated temporary copy of src/node115-consensus with sibling symlinks so the
    # live git worktree is never modified.
    with tempfile.TemporaryDirectory(prefix="re008_msg_mutants_") as tmp_str:
        tmp = pathlib.Path(tmp_str)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        (tmp / "research").symlink_to(ROOT / "research")
        for sibling in (ROOT / "src").iterdir():
            if sibling.name == "node115-consensus":
                continue
            (tmp_src / sibling.name).symlink_to(sibling)

        tmp_crate = tmp_src / "node115-consensus"
        tmp_crate.mkdir()
        for item in CRATE_DIR.iterdir():
            if item.name in ("target", "src"):
                continue
            if item.name == "vendor":
                (tmp_crate / item.name).symlink_to(item)
            elif item.is_dir():
                shutil.copytree(item, tmp_crate / item.name)
            else:
                shutil.copy2(item, tmp_crate / item.name)
        shutil.copytree(CRATE_DIR / "src", tmp_crate / "src")
        mut_file = tmp_crate / "src" / "error_serialize.rs"
        manifest = tmp_crate / "Cargo.toml"

        # Baseline control: unmutated isolated copy MUST pass with rc == 0.
        base_cmd = [
            "cargo", "test",
            "--manifest-path", str(manifest),
            "--test", RUST_TEST_NAME,
            "--offline", "--locked",
            "--target-dir", str(shared_target_dir),
        ]
        base = subprocess.run(base_cmd, capture_output=True, text=True)
        require(base.returncode == 0, f"isolated baseline Rust test failed: rc={base.returncode}\n{base.stdout}\n{base.stderr}")
        require("test result: ok." in base.stdout, "isolated baseline missing 'test result: ok.'")
        print(f"rust_baseline isolated_test={RUST_TEST_NAME} rc=0 ok")

        for mid, target, repl, desc in RUST_MUTANTS:
            require(orig_src.count(target) == 1, f"{mid}: target snippet must occur once in error_serialize.rs")
            mutated_src = orig_src.replace(target, repl, 1)
            require(mutated_src != orig_src, f"{mid}: mutation produced no diff")
            mut_file.write_text(mutated_src, encoding="utf-8")
            try:
                proc = subprocess.run(base_cmd, capture_output=True, text=True)
            finally:
                mut_file.write_text(orig_src, encoding="utf-8")
            combined = proc.stdout + "\n" + proc.stderr
            require(proc.returncode == 101, f"{mid}: expected rc=101, got rc={proc.returncode}\n{combined}")
            require("test result: FAILED." in combined, f"{mid}: missing 'test result: FAILED.'\n{combined}")
            print(f"rust_mutant {mid} rc=101 killed ok ({desc})")


def generate_rows(image: x.Image) -> tuple[list[dict[str, object]], set[int], set[str]]:
    specs = build_vector_specs()
    rows: list[dict[str, object]] = []
    hit_fdes: set[int] = set()
    hit_fs_ops: set[str] = set()
    for spec in specs:
        out_json, steps, seen_pcs, fs_vas = emulate_vector(image, spec)
        for pc in seen_pcs:
            for start, (end, _) in FDES.items():
                if start <= pc < end:
                    hit_fdes.add(start)
                    break
        for va in fs_vas:
            off = image.offset(va)
            raw = bytes(image.blob[off:off + 16])
            for pat, (op, _) in FS_INSNS.items():
                if raw.startswith(pat):
                    hit_fs_ops.add(op)
                    break
        row: dict[str, object] = {
            "id": spec["id"],
            "tag": spec["tag"],
            "variant": spec["variant"],
            "kind": spec["kind"],
            "fields": spec["fields"],
            "expected_json": out_json,
            "expected_json_hex": out_json.encode("utf-8").hex(),
            "emulated_steps": steps,
        }
        rows.append(row)
    return rows, hit_fdes, hit_fs_ops


def format_jsonl(rows: list[dict[str, object]]) -> str:
    return "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n" for row in rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RE-008 #3926 offline #115 ConsensusError serializer verifier")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify FDEs, vectors.jsonl, error paths, ELF and Rust mutants")
    mode.add_argument("--write", action="store_true", help="regenerate vectors.jsonl from #115 emulation")
    args = parser.parse_args(argv)

    self_test_require()
    image = x.load_image()
    verify_static_facts(image)

    rows, hit_fdes, hit_fs_ops = generate_rows(image)
    require(hit_fdes == set(EXECUTED_FUNCS), f"executed FDE set mismatch: {hit_fdes ^ set(EXECUTED_FUNCS)}")
    expected_fs_ops = {op for op, _ in FS_INSNS.values()}
    require(hit_fs_ops == expected_fs_ops, f"fs: op coverage mismatch: {hit_fs_ops ^ expected_fs_ops}")
    rendered = format_jsonl(rows)
    if args.write:
        VECTORS_PATH.write_text(rendered, encoding="utf-8")
        digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
        print(f"wrote {VECTORS_PATH.name} vectors={len(rows)} sha256={digest}")
        return 0

    require(VECTORS_PATH.is_file(), f"missing {VECTORS_PATH}")
    on_disk = VECTORS_PATH.read_text(encoding="utf-8")
    require(on_disk == rendered, "vectors.jsonl drifted from #115 offline emulation")
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    total_steps = sum(int(r["emulated_steps"]) for r in rows)  # type: ignore[arg-type]
    print(
        f"vectors verified={len(rows)} variants={VARIANT_COUNT}/46 "
        f"executed_fdes={len(hit_fdes)}/{len(EXECUTED_FUNCS)} "
        f"fs_ops={len(hit_fs_ops)}/{len(expected_fs_ops)} "
        f"total_steps={total_steps} sha256={digest} ok"
    )

    verify_error_and_oom_paths(image)
    rows_by_id = {str(r["id"]): r for r in rows}
    verify_elf_mutants(image, rows_by_id)
    verify_rust_mutants()
    print(f"summary status=PASS vectors={len(rows)} elf_mutants={len(ELF_MUTANTS)} rust_mutants={len(RUST_MUTANTS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
