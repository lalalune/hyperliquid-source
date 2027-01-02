#!/usr/bin/env python3
"""RE-012 #3911: Offline #115 emulation and parity closure for the ProfiledRwLock
action observer closure 0x4772530..0x47729e3 (1,203 B) via tools/x86_115.py.

Never executes the captured ELF binary; reads and interprets pinned #115 bytes
offline only. Executes all 8 exact .eh_frame FDEs natively:
  - 0x4772530..0x47729e3 (1,203 B, 289 insns): rw_action_observer (Fn::call / FnMut::call_mut)
  - 0x476b250..0x476b4d4 (  644 B, 176 insns): deque_binary_search (VecDeque::binary_search_by)
  - 0x4770c30..0x4770c8e (   94 B,  20 insns): access_fmt (Access::fmt)
  - 0x47735c0..0x47735d3 (   19 B,   5 insns): str_ref_fmt (&str::fmt helper)
  - 0x476f480..0x476f494 (   20 B,   5 insns): string_fmt (String::fmt)
  - 0x476fe80..0x476fed1 (   81 B,  24 insns): rw_action_call_once (FnOnce::call_once shim)
  - 0x476ff50..0x4770021 (  209 B,  64 insns): rw_action_capture_drop (capture destructor)
  - 0x4766c60..0x4766fb1 (  849 B, 209 insns): btree_map_drop (BTreeMap<&str, f64> drop)

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-012-i3911-rw-action-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-012-i3911-rw-action-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAP_BTREE_TAG = 1 << 63
MAP_NONE_NICHE = (1 << 63) + 1
OBSERVER_SIZE = 0x260
CAPTURE_SIZE = 0x60
LEAF_NODE_SIZE = 0x118
INTERNAL_NODE_SIZE = 0x178

# Target & companion FDE entries.
FN_RW_ACTION = 0x4772530
FN_DEQUE_BSEARCH = 0x476B250
FN_ACCESS_FMT = 0x4770C30
FN_STR_REF_FMT = 0x47735C0
FN_STRING_FMT = 0x476F480
FN_CALL_ONCE = 0x476FE80
FN_CAPTURE_DROP = 0x476FF50
FN_BTREE_DROP = 0x4766C60

EXACT_FDES = {
    FN_RW_ACTION: (0x4772530, 0x47729E3, "rw_action_observer"),
    FN_DEQUE_BSEARCH: (0x476B250, 0x476B4D4, "deque_binary_search"),
    FN_ACCESS_FMT: (0x4770C30, 0x4770C8E, "access_fmt"),
    FN_STR_REF_FMT: (0x47735C0, 0x47735D3, "str_ref_fmt"),
    FN_STRING_FMT: (0x476F480, 0x476F494, "string_fmt"),
    FN_CALL_ONCE: (0x476FE80, 0x476FED1, "rw_action_call_once"),
    FN_CAPTURE_DROP: (0x476FF50, 0x4770021, "rw_action_capture_drop"),
    FN_BTREE_DROP: (0x4766C60, 0x4766FB1, "btree_map_drop"),
}

# Pinned GOT/data RELATIVE slots referenced by 0x4772530 and its native callees.
SLOT_DEALLOC = 0x64DF4A0
SLOT_FMT_FORMAT = 0x64DF6E8
SLOT_FMT_WRITE = 0x64DF6F0
SLOT_FMT_PAD = 0x64DF720
SLOT_MEMCMP = 0x64DFB50
SLOT_OBSERVER_NEW = 0x64E1020
SLOT_ACCESS_FMT = 0x64EB1A0

RELATIVE_SLOTS = {
    SLOT_DEALLOC: 0x635DE30,       # sdallocx / __rust_dealloc
    SLOT_FMT_FORMAT: 0x141E3A0,    # alloc::fmt::format
    SLOT_FMT_WRITE: 0x1680500,     # core::fmt::write
    SLOT_FMT_PAD: 0x167FA70,       # core::fmt::Formatter::pad
    SLOT_OBSERVER_NEW: 0x1548BB0,  # Observer::new
    SLOT_ACCESS_FMT: FN_ACCESS_FMT,
    0x64965C8: FN_CAPTURE_DROP,    # vtable +0x00 drop_in_place
    0x64965E0: FN_CALL_ONCE,       # vtable +0x18 FnOnce::call_once
    0x64965E8: FN_RW_ACTION,       # vtable +0x20 FnMut::call_mut
    0x64965F0: FN_RW_ACTION,       # vtable +0x28 Fn::call
}

# Pinned .rodata f64 defaults.
VA_DEFAULT_PRIMARY = 0x458D18
VA_DEFAULT_SEC_READ = 0x459490
VA_DEFAULT_SEC_WRITE = 0x459538
PINNED_RODATA_F64 = {
    VA_DEFAULT_PRIMARY: (0.02, 0x3F947AE147AE147B),
    VA_DEFAULT_SEC_READ: (0.5, 0x3FE0000000000000),
    VA_DEFAULT_SEC_WRITE: (0.25, 0x3FD0000000000000),
}

# Pinned .rodata format templates and literals read natively by #115.
VA_TMPL_KEY = 0x434D7D
VA_TMPL_LABEL = 0x432E2D
VA_TMPL_ACCESS = 0x43B857
VA_STR_READ = 0x459F8C
VA_STR_WRITE = 0x7E1442
PINNED_RODATA_BYTES = {
    VA_TMPL_KEY: b"\x08compute_\xc0\x01/\xc0\x00",
    VA_TMPL_LABEL: b"\x11profiled_rw_lock/\xc0\x01/\xc0\x00",
    VA_TMPL_ACCESS: b"\xc0\x00",
    VA_STR_READ: b"read",
    VA_STR_WRITE: b"write",
}

DEFAULT_PRIMARY_BITS = 0x3F947AE147AE147B
DEFAULT_SEC_READ_BITS = 0x3FE0000000000000
DEFAULT_SEC_WRITE_BITS = 0x3FD0000000000000

APPLY_BLOCK_ACTION = "spawn_slow_abci_driver_apply_block"
APPLY_BLOCK_KEY = "compute_write/" + APPLY_BLOCK_ACTION

# Surgical ELF byte-patch mutants:
# (kind, patch_va, old_byte, new_byte, anchor_va, expected_hex, description)
# Every "text" mutant is verified against both raw ELF bytes AND GNU objdump -d -Mintel.
# Every "rodata" mutant is verified against exact raw ELF .rodata bytes.
ELF_MUTANTS = [
    ("text", 0x47725CE, 0x84, 0x85, 0x47725CD, "0f8455010000", "0x4772530 primary None branch je->jne"),
    ("text", 0x47725E1, 0x85, 0x84, 0x47725E0, "0f85ed000000", "0x4772530 primary Large vs Small jne->je"),
    ("text", 0x47725EE, 0x84, 0x85, 0x47725ED, "0f8435010000", "0x4772530 primary empty BTree root==0 je->jne"),
    ("text", 0x47726BF, 0x72, 0x73, 0x47726BF, "725e", "0x4772530 primary BTree height underflow jb->jae"),
    ("text", 0x47726E4, 0x75, 0x74, 0x47726E4, "7542", "0x4772530 primary Small Err branch jne->je"),
    ("text", 0x4772700, 0x43, 0x42, 0x47726FE, "480f43c3", "0x4772530 primary Small ring wrap cmovae->cmovb"),
    ("text", 0x477272D, 0x75, 0x74, 0x477272D, "751e", "0x4772530 access Read/Write secondary default jne->je"),
    ("text", 0x4772778, 0x85, 0x84, 0x4772777, "0f85e2000000", "0x4772530 secondary Large vs Small jne->je"),
    ("text", 0x477284B, 0x72, 0x73, 0x477284B, "725e", "0x4772530 secondary BTree height underflow jb->jae"),
    ("text", 0x477288C, 0x43, 0x42, 0x477288A, "480f43c3", "0x4772530 secondary Small ring wrap cmovae->cmovb"),
    ("text", 0x477291E, 0x01, 0x00, 0x477291A, "48c7450001000000", "0x4772530 Observer.secondary Some(1)->None(0)"),
    ("text", 0x4772933, 0x01, 0x00, 0x477292D, "c6855c02000001", "0x4772530 Observer.scaled true(1)->false(0)"),
    ("text", 0x476B294, 0x76, 0x77, 0x476B294, "7677", "0x476b250 VecDeque wrapped split jbe->ja"),
    ("text", 0x476B386, 0x4F, 0x4E, 0x476B384, "4d0f4fee", "0x476b250 VecDeque binary search cmovg->cmovle"),
    ("text", 0x4770C4A, 0x45, 0x44, 0x4770C48, "480f45d1", "0x4770c30 Access::fmt read/write ptr cmovne->cmove"),
    ("text", 0x4770C4F, 0x04, 0x03, 0x4770C4C, "4883c804", "0x4770c30 Access::fmt str len or 4->or 3"),
    ("text", 0x476FF70, 0x74, 0x75, 0x476FF70, "7424", "0x476ff50 capture_drop primary None skip je->jne"),
    ("rodata", 0x458D1F, 0x3F, 0x40, 0x458D18, "7b14ae47e17a943f", "rodata primary default 0.02 exponent byte"),
    ("rodata", 0x459497, 0x3F, 0x40, 0x459490, "000000000000e03f", "rodata Read secondary default 0.5 -> 2.0"),
    ("rodata", 0x45953F, 0x3F, 0x40, 0x459538, "000000000000d03f", "rodata Write secondary default 0.25 -> 1.0"),
    ("rodata", 0x434D7E, 0x63, 0x64, 0x434D7D, "08636f6d707574655f", "rodata key template 'compute_' -> 'dompute_'"),
    ("rodata", 0x432E2E, 0x70, 0x71, 0x432E2D, "1170726f66696c65645f", "rodata label template 'profiled_' -> 'qrofiled_'"),
]

# Isolated Rust mutants in src/net-utils/src/rw_lock.rs (killed by tests/rw_action_emulation_115.rs).
RUST_MUTANTS_RW_LOCK = [
    ("rw_default_primary", "let primary = lookup(&self.primary).unwrap_or(0.02);",
     "let primary = lookup(&self.primary).unwrap_or(0.025);"),
    ("rw_default_secondary_read", "Access::Read => 0.5,", "Access::Read => 0.25,"),
    ("rw_default_secondary_write", "Access::Write => 0.25,", "Access::Write => 0.5,"),
    ("rw_access_display_swap",
     "Self::Read => \"read\",\n            Self::Write => \"write\",",
     "Self::Read => \"write\",\n            Self::Write => \"read\","),
    ("rw_key_prefix", "let key = format!(\"compute_{}/{action}\", self.access);",
     "let key = format!(\"compute-{}/{action}\", self.access);"),
    ("rw_label_prefix", "name: format!(\"profiled_rw_lock/{}/{key}\", self.name),",
     "name: format!(\"profiled_rw_lock:{}/{key}\", self.name),"),
    ("rw_swap_primary_secondary_lookup", "let primary = lookup(&self.primary).unwrap_or(0.02);",
     "let primary = lookup(&self.secondary).unwrap_or(0.02);"),
    ("rw_secondary_none", "secondary: Some(secondary),", "secondary: None,"),
    ("rw_slow_abci_primary_ms", "pub const SLOW_WRITE_THRESHOLD_MS: u64 = 50;",
     "pub const SLOW_WRITE_THRESHOLD_MS: u64 = 51;"),
    ("rw_slow_abci_critical_ms", "pub const CRITICAL_WRITE_THRESHOLD_MS: u64 = 350;",
     "pub const CRITICAL_WRITE_THRESHOLD_MS: u64 = 351;"),
]

# Isolated Rust mutants in src/net-utils/src/rw_lock/profiles.rs (killed under --features profiled-lock).
RUST_MUTANTS_PROFILES = [
    ("profiles_default_primary", ".unwrap_or(0.02);", ".unwrap_or(0.025);"),
    ("profiles_default_secondary_read", "Access::Read => 0.5,", "Access::Read => 0.25,"),
    ("profiles_default_secondary_write", "Access::Write => 0.25,", "Access::Write => 0.5,"),
    ("profiles_unsampled_action", ".sampled(secondary)", ".with_secondary(secondary)"),
    ("profiles_action_mode_true",
     "Observer::new(false, &format!(\"profiled_rw_lock/{name}/{key}\"), primary).sampled(secondary)",
     "Observer::new(true, &format!(\"profiled_rw_lock/{name}/{key}\"), primary).sampled(secondary)"),
    ("profiles_without_write_sampling_flag", "sample_timing: false,", "sample_timing: true,"),
]


def require(cond: bool, msg: str) -> None:
    if type(cond) is not bool:
        raise TypeError("require() expects exact bool, got %s: %r" % (type(cond).__name__, msg))
    if type(msg) is not str or not msg:
        raise TypeError("require() expects non-empty exact str message")
    if not cond:
        raise AssertionError(msg)


def f64_bits(value: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def raw_bytes(image: x.Image, va: int, count: int) -> bytes:
    off = image.offset(va)
    return bytes(image.blob[off : off + count])


class PatchedMemory(x.Memory):
    """Memory view that honors surgical single-byte patches in .rodata/.data too."""

    def __init__(self, image: x.Image, patches: dict[int, int] | None = None) -> None:
        super().__init__(image)
        self.patches = patches or {}

    def bytes_at(self, addr: int, count: int) -> bytes:
        data = super().bytes_at(addr, count)
        if not self.patches:
            return data
        if any(addr <= p < addr + count for p in self.patches):
            buf = bytearray(data)
            for p, b in self.patches.items():
                if addr <= p < addr + count:
                    buf[p - addr] = b
            return bytes(buf)
        return data


def run_subcall(m: x.Machine, entry: int, arg_regs: dict[int, int]) -> int:
    """Invoke a real #115 callback (Access::fmt, String::fmt, &str::fmt) natively mid-frame."""
    saved_regs = list(m.regs)
    saved_xmm = list(m.xmm)
    saved_flags = (m.cf, m.zf, m.sf, m.of, m.pf, set(m.unsupported_flags))
    saved_keep_rdx = m.keep_rdx
    saved_xmm_res = m.xmm_result

    sub_rsp = (saved_regs[x.RSP] - 0x200) & ~0xF
    m.regs = [x.POISON] * 16
    for reg in x.CALLEE_SAVED:
        m.regs[reg] = 0x2222222222222200 + reg
    for reg, val in arg_regs.items():
        m.regs[reg] = val
    m.regs[x.RSP] = sub_rsp
    m.push(x.RETURN_SENTINEL)
    sub_saved = {reg: m.regs[reg] for reg in x.CALLEE_SAVED}
    sub_top = m.regs[x.RSP]

    pc = entry
    limit = 10000
    while pc != x.RETURN_SENTINEL:
        limit -= 1
        if limit < 0:
            raise x.Halt("subcall step limit")
        row = m.cache.get(pc)
        if row is None:
            row = x.decode(m.read_code, pc)
            m.cache[pc] = row
        m.seen.add(pc)
        m.steps += 1
        pc = m.step(row)
    if m.regs[x.RSP] != sub_top + 8:
        raise x.Halt("subcall unbalanced stack")
    for reg, val in sub_saved.items():
        if m.regs[reg] != val:
            raise x.Halt("subcall callee-saved register changed")
    ret = m.regs[x.RAX]

    m.regs = saved_regs
    m.xmm = saved_xmm
    m.cf, m.zf, m.sf, m.of, m.pf, m.unsupported_flags = saved_flags
    m.keep_rdx = saved_keep_rdx
    m.xmm_result = saved_xmm_res
    return ret


def write_utf8_static(m: x.Machine, alloc_static, text: str) -> tuple[int, int]:
    raw = text.encode("utf-8")
    if not raw:
        return (1, 0)
    va = alloc_static(len(raw))
    m.memory.put_bytes(va, raw)
    return (va, len(raw))


def write_string_struct(m: x.Machine, alloc_owned, dst_va: int, text: str, zero_cap_if_empty: bool = False) -> tuple[int, int]:
    """Write Rust String { cap: +0, ptr: +8, len: +16 } at dst_va; returns (ptr, cap)."""
    raw = text.encode("utf-8")
    if not raw and zero_cap_if_empty:
        m.memory.write(dst_va + 0x00, 8, 0)
        m.memory.write(dst_va + 0x08, 8, 1)
        m.memory.write(dst_va + 0x10, 8, 0)
        return (0, 0)
    cap = max(len(raw), 1)
    buf = alloc_owned(cap)
    if raw:
        m.memory.put_bytes(buf, raw)
    m.memory.write(dst_va + 0x00, 8, cap)
    m.memory.write(dst_va + 0x08, 8, buf)
    m.memory.write(dst_va + 0x10, 8, len(raw))
    return (buf, cap)


def write_option_l1map(m: x.Machine, alloc_owned, alloc_static, dst_va: int, spec: dict) -> None:
    """Serialize Option<L1Map<&'static str, f64>> (32 B) into #115 memory layout.

    Layout verified from 0x47725ae..0x47728b0, 0x476ff50, and 0x4766c60:
      None:        [0x8000000000000001, 0, 0, 0]
      Small:       [cap, buf_ptr, head, len] with 24 B rows (key_ptr, key_len, val_f64_bits)
      Large:       [0x8000000000000000, root_ptr, height, len]
        LeafNode (0x118 B):
          +0x000: keys [(&str); 11] (11 * 16 B = 0xb0 B)
          +0x0b0: parent *mut InternalNode (8 B)
          +0x0b8: vals [f64; 11] (11 * 8 B = 0x58 B)
          +0x110: parent_idx u16
          +0x112: len u16
        InternalNode (0x178 B):
          +0x000..+0x118: same header/keys/parent/vals/parent_idx/len
          +0x118: edges [*mut Node; 12] (12 * 8 B = 0x60 B)
    """
    kind = spec["kind"]
    if kind == "none":
        m.memory.write(dst_va + 0x00, 8, MAP_NONE_NICHE)
        m.memory.write(dst_va + 0x08, 8, 0)
        m.memory.write(dst_va + 0x10, 8, 0)
        m.memory.write(dst_va + 0x18, 8, 0)
        return

    entries = sorted(
        [(k, int(v_bits)) for k, v_bits in spec["entries"]],
        key=lambda kv: kv[0].encode("utf-8"),
    )

    if kind == "small":
        n = len(entries)
        if n == 0:
            m.memory.write(dst_va + 0x00, 8, 0)
            m.memory.write(dst_va + 0x08, 8, 8)
            m.memory.write(dst_va + 0x10, 8, 0)
            m.memory.write(dst_va + 0x18, 8, 0)
            return
        cap = spec.get("cap", n)
        head = spec.get("head", 0)
        require(cap >= n and 0 <= head < cap, "invalid Small deque geometry: cap=%r head=%r n=%r" % (cap, head, n))
        buf = alloc_owned(cap * 24)
        for idx, (k, v_bits) in enumerate(entries):
            k_ptr, k_len = write_utf8_static(m, alloc_static, k)
            row_va = buf + ((head + idx) % cap) * 24
            m.memory.write(row_va + 0x00, 8, k_ptr)
            m.memory.write(row_va + 0x08, 8, k_len)
            m.memory.write(row_va + 0x10, 8, v_bits)
        m.memory.write(dst_va + 0x00, 8, cap)
        m.memory.write(dst_va + 0x08, 8, buf)
        m.memory.write(dst_va + 0x10, 8, head)
        m.memory.write(dst_va + 0x18, 8, n)
        return

    if kind == "large":
        n = len(entries)
        if n == 0:
            m.memory.write(dst_va + 0x00, 8, MAP_BTREE_TAG)
            m.memory.write(dst_va + 0x08, 8, 0)
            m.memory.write(dst_va + 0x10, 8, 0)
            m.memory.write(dst_va + 0x18, 8, 0)
            return

        def make_node(chunk: list[tuple[str, int]], internal: bool) -> int:
            require(1 <= len(chunk) <= 11, "B-tree node len out of range: %d" % len(chunk))
            size = INTERNAL_NODE_SIZE if internal else LEAF_NODE_SIZE
            node = alloc_owned(size)
            m.memory.put_bytes(node, bytes(size))
            m.memory.write(node + 0x112, 2, len(chunk))
            for i, (k, v_bits) in enumerate(chunk):
                k_ptr, k_len = write_utf8_static(m, alloc_static, k)
                m.memory.write(node + 16 * i + 0x00, 8, k_ptr)
                m.memory.write(node + 16 * i + 0x08, 8, k_len)
                m.memory.write(node + 0xB8 + 8 * i, 8, v_bits)
            return node

        def build_level(items: list[tuple[str, int]]) -> tuple[int, int]:
            """Build a valid multi-level B=6 BTreeMap (height 0, 1, or 2)."""
            if len(items) <= 11:
                return make_node(items, False), 0
            # Partition into leaf groups of 5..=11 separated by single separator keys.
            children: list[int] = []
            seps: list[tuple[str, int]] = []
            pos = 0
            while pos < len(items):
                rem = len(items) - pos
                if rem <= 11:
                    children.append(make_node(items[pos:], False))
                    break
                children.append(make_node(items[pos : pos + 5], False))
                seps.append(items[pos + 5])
                pos += 6
            height = 1
            while len(seps) > 11:
                next_children: list[int] = []
                next_seps: list[tuple[str, int]] = []
                spos = 0
                while spos < len(seps):
                    srem = len(seps) - spos
                    if srem <= 11:
                        node = make_node(seps[spos:], True)
                        sub = children[spos:]
                        for j, ch in enumerate(sub):
                            m.memory.write(ch + 0xB0, 8, node)
                            m.memory.write(ch + 0x110, 2, j)
                            m.memory.write(node + 0x118 + 8 * j, 8, ch)
                        next_children.append(node)
                        break
                    node = make_node(seps[spos : spos + 5], True)
                    sub = children[spos : spos + 6]
                    for j, ch in enumerate(sub):
                        m.memory.write(ch + 0xB0, 8, node)
                        m.memory.write(ch + 0x110, 2, j)
                        m.memory.write(node + 0x118 + 8 * j, 8, ch)
                    next_children.append(node)
                    next_seps.append(seps[spos + 5])
                    spos += 6
                children = next_children
                seps = next_seps
                height += 1
            root = make_node(seps, True)
            require(len(children) == len(seps) + 1, "B-tree edge count mismatch")
            for j, ch in enumerate(children):
                m.memory.write(ch + 0xB0, 8, root)
                m.memory.write(ch + 0x110, 2, j)
                m.memory.write(root + 0x118 + 8 * j, 8, ch)
            return root, height

        root, height = build_level(entries)
        if "expect_height" in spec:
            require(height == spec["expect_height"],
                    "expected B-tree height %d, built %d" % (spec["expect_height"], height))
        m.memory.write(dst_va + 0x00, 8, MAP_BTREE_TAG)
        m.memory.write(dst_va + 0x08, 8, root)
        m.memory.write(dst_va + 0x10, 8, height)
        m.memory.write(dst_va + 0x18, 8, n)
        return

    raise ValueError("unknown map kind: %r" % (kind,))


def emulate_case(
    image: x.Image,
    case: dict,
    patches: dict[int, int] | None = None,
    out_fill: int = 0xA5,
) -> tuple[dict, set[int], int]:
    """Execute #115 0x4772530 (or 0x476fe80 consuming shim) natively via tools/x86_115.py."""
    m = x.Machine(image, patches=patches)
    m.memory = PatchedMemory(image, patches=patches)
    m.memory.reset()
    m.step_limit = x.MUTANT_STEP_LIMIT if patches else x.STEP_LIMIT

    # All 8 native FDEs run directly as machine code.
    m.real = frozenset(EXACT_FDES.keys())

    # Bind GOT / data slots.
    rel = image.relative()
    for slot, dst in RELATIVE_SLOTS.items():
        m.memory.statics[slot] = dst

    heap_owned = [x.HEAP_BASE + 0x10000]
    heap_static = [x.HEAP_BASE + 0x200000]
    live_owned: dict[int, int] = {}
    dealloc_log: list[tuple[int, int, int]] = []
    observer_calls: list[dict] = []
    fmt_bufs: dict[int, bytearray] = {}
    next_fmt_id = [1]

    def alloc_owned(size: int) -> int:
        at = (heap_owned[0] + 15) & ~15
        heap_owned[0] = at + max(size, 16)
        live_owned[at] = size
        return at

    def alloc_static(size: int) -> int:
        at = (heap_static[0] + 15) & ~15
        heap_static[0] = at + max(size, 16)
        return at

    def bind_slot(slot_va: int, hook, sid: int) -> None:
        tgt = 0xF0000000 + sid * 0x10
        m.memory.statics[slot_va] = tgt
        m.slots[tgt] = hook

    def run_compact_template(tmpl_va: int, args_va: int, fmt_id: int) -> None:
        """Execute Rust 1.95 compact format template at tmpl_va, invoking real #115 fmt callbacks."""
        pos = tmpl_va
        arg_idx = 0
        fmt_struct = alloc_static(16)
        m.memory.write(fmt_struct + 0x00, 8, fmt_id)
        m.memory.write(fmt_struct + 0x08, 8, 0)
        while True:
            tag = m.memory.bytes_at(pos, 1)[0]
            pos += 1
            if tag == 0:
                break
            if tag < 0x80:
                fmt_bufs[fmt_id].extend(m.memory.bytes_at(pos, tag))
                pos += tag
            elif tag == 0x80:
                ln = struct.unpack("<H", m.memory.bytes_at(pos, 2))[0]
                pos += 2
                fmt_bufs[fmt_id].extend(m.memory.bytes_at(pos, ln))
                pos += ln
            elif tag == 0xC0:
                val_ptr = m.memory.read(args_va + arg_idx * 16 + 0x00, 8)
                fn_ptr = m.memory.read(args_va + arg_idx * 16 + 0x08, 8)
                arg_idx += 1
                rc = run_subcall(m, fn_ptr, {x.RDI: val_ptr, x.RSI: fmt_struct})
                if rc != 0:
                    raise x.Halt("fmt callback returned error: %#x" % rc)
            else:
                raise x.Halt("unsupported Rust compact format tag %#x at %#x" % (tag, pos - 1))

    def h_fmt_format(mc: x.Machine) -> None:
        out_str_va = mc.regs[x.RDI]
        tmpl_va = mc.regs[x.RSI]
        args_va = mc.regs[x.RDX]
        fid = next_fmt_id[0]
        next_fmt_id[0] += 1
        fmt_bufs[fid] = bytearray()
        run_compact_template(tmpl_va, args_va, fid)
        rendered = bytes(fmt_bufs.pop(fid))
        if rendered:
            buf = alloc_owned(len(rendered))
            mc.memory.put_bytes(buf, rendered)
            mc.memory.write(out_str_va + 0x00, 8, len(rendered))
            mc.memory.write(out_str_va + 0x08, 8, buf)
            mc.memory.write(out_str_va + 0x10, 8, len(rendered))
        else:
            mc.memory.write(out_str_va + 0x00, 8, 0)
            mc.memory.write(out_str_va + 0x08, 8, 1)
            mc.memory.write(out_str_va + 0x10, 8, 0)
        mc.regs[x.RAX] = out_str_va

    def h_fmt_write(mc: x.Machine) -> None:
        fid = mc.regs[x.RDI]
        tmpl_va = mc.regs[x.RDX]
        args_va = mc.regs[x.RCX]
        if fid not in fmt_bufs:
            raise x.Halt("fmt::write unknown formatter id %#x" % fid)
        run_compact_template(tmpl_va, args_va, fid)
        mc.regs[x.RAX] = 0

    def h_fmt_pad(mc: x.Machine) -> None:
        fmt_struct = mc.regs[x.RDI]
        ptr = mc.regs[x.RSI]
        ln = mc.regs[x.RDX]
        fid = mc.memory.read(fmt_struct, 8)
        if fid not in fmt_bufs:
            raise x.Halt("Formatter::pad unknown formatter id %#x" % fid)
        if ln:
            fmt_bufs[fid].extend(mc.memory.bytes_at(ptr, ln))
        mc.regs[x.RAX] = 0

    def h_memcmp(mc: x.Machine) -> None:
        p1, p2, ln = mc.regs[x.RDI], mc.regs[x.RSI], mc.regs[x.RDX]
        if ln == 0:
            mc.regs[x.RAX] = 0
            return
        b1 = mc.memory.bytes_at(p1, ln)
        b2 = mc.memory.bytes_at(p2, ln)
        res = 0
        for c1, c2 in zip(b1, b2):
            if c1 != c2:
                res = c1 - c2
                break
        mc.regs[x.RAX] = res & 0xFFFFFFFF

    def h_observer_new(mc: x.Machine) -> None:
        out_va = mc.regs[x.RDI]
        mode = bool(mc.regs[x.RSI] & 1)
        name_ptr = mc.regs[x.RDX]
        name_len = mc.regs[x.RCX]
        primary_bits = mc.xmm[0] & x.MASK[8]
        name_bytes = mc.memory.bytes_at(name_ptr, name_len) if name_len else b""
        # Initialize Observer fields identically to #115 0x1548bb0 before 0x4772530 writes
        # secondary = Some(...) and scaled = true.
        mc.memory.put_bytes(out_va, bytes(OBSERVER_SIZE))
        mc.memory.write(out_va + 0x00, 8, 0)  # secondary = None
        mc.memory.write(out_va + 0x08, 8, 0)
        mc.memory.write(out_va + 0x218, 8, primary_bits)
        mc.memory.write(out_va + 0x25C, 1, 0)  # scaled = false
        mc.memory.write(out_va + 0x25D, 1, int(mode))
        observer_calls.append({
            "out_va": out_va,
            "mode": mode,
            "name_bytes": name_bytes,
            "primary_bits": primary_bits,
        })
        mc.regs[x.RAX] = out_va

    def h_dealloc(mc: x.Machine) -> None:
        ptr = mc.regs[x.RDI]
        size = mc.regs[x.RSI]
        flags = mc.regs[x.RDX]
        if flags != 0:
            raise x.Halt("sdallocx non-zero flags=%#x" % flags)
        if ptr not in live_owned:
            raise x.Halt("sdallocx unknown/double-free ptr=%#x size=%#x" % (ptr, size))
        expected_size = live_owned.pop(ptr)
        if expected_size != size:
            raise x.Halt("sdallocx size mismatch at %#x: got %#x expected %#x" % (ptr, size, expected_size))
        dealloc_log.append((ptr, size, flags))
        mc.regs[x.RAX] = 0

    bind_slot(SLOT_FMT_FORMAT, h_fmt_format, 1)
    bind_slot(SLOT_FMT_WRITE, h_fmt_write, 2)
    bind_slot(SLOT_FMT_PAD, h_fmt_pad, 3)
    bind_slot(SLOT_MEMCMP, h_memcmp, 4)
    bind_slot(SLOT_OBSERVER_NEW, h_observer_new, 5)
    bind_slot(SLOT_DEALLOC, h_dealloc, 6)

    # Allocate and poison caller-owned sret Observer buffer.
    out_va = alloc_static(OBSERVER_SIZE)
    m.memory.put_bytes(out_va, bytes([out_fill]) * OBSERVER_SIZE)

    # Build 96-byte Capture struct.
    capture_va = alloc_static(CAPTURE_SIZE)
    m.memory.put_bytes(capture_va, bytes([out_fill]) * CAPTURE_SIZE)
    name_zero_cap = bool(case.get("name_zero_cap", False))
    cap_name_ptr, cap_name_cap = write_string_struct(m, alloc_owned, capture_va + 0x00, case["lock_name"], name_zero_cap)
    write_option_l1map(m, alloc_owned, alloc_static, capture_va + 0x18, case["primary"])
    write_option_l1map(m, alloc_owned, alloc_static, capture_va + 0x38, case["secondary"])
    m.memory.write(capture_va + 0x58, 1, int(case["access"]))

    # Build 24-byte owned action String passed via pointer in RDX.
    action_va = alloc_static(24)
    action_zero_cap = bool(case.get("action_zero_cap", False))
    act_ptr, act_cap = write_string_struct(m, alloc_owned, action_va, case["action"], action_zero_cap)

    owned_before_call = dict(live_owned)
    entry_va = FN_CALL_ONCE if case.get("via_call_once", False) else FN_RW_ACTION
    ret_va = m.run(entry_va, {x.RDI: out_va, x.RSI: capture_va, x.RDX: action_va})

    require(ret_va == out_va, "return sret mismatch: got %#x expected %#x" % (ret_va, out_va))
    require(len(observer_calls) == 1, "expected 1 Observer::new call, got %d" % len(observer_calls))
    obs_call = observer_calls[0]
    require(obs_call["out_va"] == out_va, "Observer::new out_va mismatch")

    sec_tag = m.memory.read(out_va + 0x00, 8)
    sec_bits = m.memory.read(out_va + 0x08, 8)
    prim_bits = m.memory.read(out_va + 0x218, 8)
    scaled = m.memory.read(out_va + 0x25C, 1)
    mode = m.memory.read(out_va + 0x25D, 1)

    require(prim_bits == obs_call["primary_bits"], "Observer.primary_input mismatch")
    require(bool(mode) == obs_call["mode"], "Observer.mode mismatch")

    # Verify deallocation hygiene.
    if case.get("via_call_once", False):
        # Consuming shim 0x476fe80 drops action, temporary strings, AND capture!
        require(len(live_owned) == 0, "call_once leaked %d allocations: %r" % (len(live_owned), live_owned))
        dealloc_count = len(dealloc_log)
    else:
        # Direct 0x4772530 drops only label, key, and (if cap != 0) action; capture stays alive!
        expected_remaining = dict(owned_before_call)
        if act_cap != 0:
            expected_remaining.pop(act_ptr)
        require(live_owned == expected_remaining,
                "direct call heap diff: remaining=%r expected=%r" % (live_owned, expected_remaining))
        if cap_name_cap != 0:
            got_lock_name = m.memory.bytes_at(cap_name_ptr, len(case["lock_name"].encode("utf-8")))
            require(got_lock_name == case["lock_name"].encode("utf-8"), "capture.name corrupted")
        dealloc_count = len(dealloc_log)

    result = {
        "name": obs_call["name_bytes"].decode("utf-8"),
        "mode": bool(mode),
        "scaled": bool(scaled),
        "primary_bits": "0x%016x" % prim_bits,
        "secondary_some": sec_tag == 1,
        "secondary_tag": sec_tag,
        "secondary_bits": "0x%016x" % sec_bits,
        "dealloc_count": dealloc_count,
    }
    return result, set(m.seen), m.steps


def model_case(case: dict) -> dict:
    """Independent semantic oracle matching #115 0x4772530."""
    access_str = "read" if case["access"] == 0 else "write"
    key = "compute_%s/%s" % (access_str, case["action"])

    def lookup(spec: dict, default_bits: int) -> int:
        if spec["kind"] == "none":
            return default_bits
        for k, v_bits in spec["entries"]:
            if k == key:
                return int(v_bits)
        return default_bits

    primary_bits = lookup(case["primary"], DEFAULT_PRIMARY_BITS)
    default_sec = DEFAULT_SEC_READ_BITS if case["access"] == 0 else DEFAULT_SEC_WRITE_BITS
    secondary_bits = lookup(case["secondary"], default_sec)
    name = "profiled_rw_lock/%s/%s" % (case["lock_name"], key)

    action_has_cap = not (case["action"] == "" and case.get("action_zero_cap", False))
    base_deallocs = 2 + (1 if action_has_cap else 0)  # label + key + action(if cap != 0)
    if case.get("via_call_once", False):
        def map_deallocs(spec: dict) -> int:
            k = spec["kind"]
            n = len(spec["entries"])
            if k == "none" or n == 0:
                return 0
            if k == "small":
                return 1
            # Count B-tree nodes identically to write_option_l1map's B=6 tree builder.
            if n <= 11:
                return 1
            leaves = 0
            seps = 0
            pos = 0
            while pos < n:
                if n - pos <= 11:
                    leaves += 1
                    break
                leaves += 1
                seps += 1
                pos += 6
            total = leaves
            cur_seps = seps
            while cur_seps > 11:
                nodes = 0
                next_seps = 0
                spos = 0
                while spos < cur_seps:
                    if cur_seps - spos <= 11:
                        nodes += 1
                        break
                    nodes += 1
                    next_seps += 1
                    spos += 6
                total += nodes
                cur_seps = next_seps
            return total + 1  # plus root

        name_has_cap = not (case["lock_name"] == "" and case.get("name_zero_cap", False))
        dealloc_count = (
            base_deallocs
            + map_deallocs(case["primary"])
            + map_deallocs(case["secondary"])
            + (1 if name_has_cap else 0)
        )
    else:
        dealloc_count = base_deallocs

    return {
        "name": name,
        "mode": False,
        "scaled": True,
        "primary_bits": "0x%016x" % primary_bits,
        "secondary_some": True,
        "secondary_tag": 1,
        "secondary_bits": "0x%016x" % secondary_bits,
        "dealloc_count": dealloc_count,
    }


def m_none() -> dict:
    return {"kind": "none", "entries": []}


def m_small(rows: list[tuple[str, float | int]], cap: int | None = None, head: int = 0) -> dict:
    encoded = [(k, v if isinstance(v, int) else f64_bits(v)) for k, v in rows]
    d: dict = {"kind": "small", "entries": encoded}
    if cap is not None:
        d["cap"] = cap
        d["head"] = head
    return d


def m_large(rows: list[tuple[str, float | int]], expect_height: int | None = None) -> dict:
    encoded = [(k, v if isinstance(v, int) else f64_bits(v)) for k, v in rows]
    d: dict = {"kind": "large", "entries": encoded}
    if expect_height is not None:
        d["expect_height"] = expect_height
    return d


def build_cases() -> list[dict]:
    cases: list[dict] = []

    def add(
        cid: str,
        lock_name: str,
        access: int,
        action: str,
        primary: dict,
        secondary: dict,
        *,
        action_zero_cap: bool = False,
        name_zero_cap: bool = False,
        via_call_once: bool = False,
    ) -> None:
        cases.append({
            "id": cid,
            "lock_name": lock_name,
            "access": access,
            "action": action,
            "primary": primary,
            "secondary": secondary,
            "action_zero_cap": action_zero_cap,
            "name_zero_cap": name_zero_cap,
            "via_call_once": via_call_once,
        })

    # Group A: Defaults, None maps, Read/Write access dispatch, slow_abci driver, zero-cap action, Unicode/NUL.
    add("a01_read_none_none", "peers", 0, "lookup", m_none(), m_none())
    add("a02_write_none_none", "peers", 1, "update", m_none(), m_none())
    add("a03_read_empty_action_zero_cap", "peers", 0, "", m_none(), m_none(), action_zero_cap=True)
    add("a04_write_empty_both_zero_cap", "", 1, "", m_none(), m_none(), action_zero_cap=True, name_zero_cap=True)
    add("a05_read_unicode_slash_nul", "α/β\u0000γ", 0, "δ/ε\u0000ζ", m_none(), m_none())
    slow_prim = m_small([(APPLY_BLOCK_KEY, 0.05)])
    slow_sec = m_small([(APPLY_BLOCK_KEY, 0.35)])
    add("a06_write_slow_abci_hit", "node_slow_abci_engine", 1, APPLY_BLOCK_ACTION, slow_prim, slow_sec)
    add("a07_read_slow_abci_wrong_access", "node_slow_abci_engine", 0, APPLY_BLOCK_ACTION, slow_prim, slow_sec)
    add("a08_write_slow_abci_prefix_miss", "node_slow_abci_engine", 1, APPLY_BLOCK_ACTION[:-1], slow_prim, slow_sec)
    add("a09_write_slow_abci_suffix_miss", "node_slow_abci_engine", 1, APPLY_BLOCK_ACTION + "/", slow_prim, slow_sec)
    add("a10_write_slow_abci_double_prefix_miss", "node_slow_abci_engine", 1, APPLY_BLOCK_KEY, slow_prim, slow_sec)

    # Group B: Empty maps (Small vs Large) & independent primary/secondary overrides.
    add("b01_read_empty_small_both", "peers", 0, "x", m_small([]), m_small([]))
    add("b02_write_empty_large_both", "peers", 1, "x", m_large([]), m_large([]))
    add("b03_read_prim_hit_sec_none", "peers", 0, "a", m_small([("compute_read/a", 0.07)]), m_none())
    add("b04_read_prim_none_sec_hit", "peers", 0, "a", m_none(), m_small([("compute_read/a", 0.77)]))
    add("b05_write_prim_large_hit_sec_small_miss", "peers", 1, "a",
        m_large([("compute_write/a", 0.09)], expect_height=0),
        m_small([("compute_write/b", 0.88)]))
    add("b06_write_prim_small_miss_sec_large_hit", "peers", 1, "b",
        m_small([("compute_write/a", 0.09)]),
        m_large([("compute_write/b", 0.88)], expect_height=0))
    add("b07_read_prim_small_sec_large_both_hit", "peers", 0, "k",
        m_small([("compute_read/k", 0.11)]),
        m_large([("compute_read/k", 0.91)], expect_height=0))
    add("b08_write_prim_large_sec_small_both_hit", "peers", 1, "k",
        m_large([("compute_write/k", 0.13)], expect_height=0),
        m_small([("compute_write/k", 0.93)]))

    # Group C: Small (VecDeque) binary search 0x476b250 — contiguous, nonzero-head, wrapped 2-slice, back_len==1.
    single_r = m_small([("compute_read/m", 0.12)], cap=1, head=0)
    add("c01_small_single_hit", "q", 0, "m", single_r, m_none())
    add("c02_small_single_miss_less", "q", 0, "a", single_r, m_none())
    add("c03_small_single_miss_greater", "q", 0, "z", single_r, m_none())

    rows7 = [("compute_read/k%d" % i, 0.01 * (i + 1)) for i in range(1, 8)]
    contig7 = m_small(rows7, cap=8, head=0)
    add("c04_small_contig7_hit_first", "q", 0, "k1", contig7, m_none())
    add("c05_small_contig7_hit_mid", "q", 0, "k4", contig7, m_none())
    add("c06_small_contig7_hit_last", "q", 0, "k7", contig7, m_none())
    add("c07_small_contig7_miss_between", "q", 0, "k4b", contig7, m_none())
    add("c08_small_nonzero_head_unwrapped", "q", 0, "k5", m_small(rows7[:5], cap=8, head=2), m_none())

    # Wrapped 6-element deque: cap=8, head=5 -> front=[5,6,7] (k1,k2,k3), back=[0,1,2] (k4,k5,k6).
    rows6 = [("compute_read/k%d" % i, 0.1 + 0.05 * i) for i in range(1, 7)]
    wrap6 = m_small(rows6, cap=8, head=5)
    add("c09_small_wrap6_hit_back0_exact", "q", 0, "k4", wrap6, m_none())
    add("c10_small_wrap6_hit_front_first", "q", 0, "k1", wrap6, m_none())
    add("c11_small_wrap6_hit_front_last", "q", 0, "k3", wrap6, m_none())
    add("c12_small_wrap6_miss_in_front", "q", 0, "k2b", wrap6, m_none())
    add("c13_small_wrap6_hit_back_mid", "q", 0, "k5", wrap6, m_none())
    add("c14_small_wrap6_hit_back_last", "q", 0, "k6", wrap6, m_none())
    add("c15_small_wrap6_miss_in_back", "q", 0, "k5b", wrap6, m_none())
    add("c16_small_wrap6_miss_after_back", "q", 0, "k9", wrap6, m_none())

    # Wrapped deque with back_len == 1: cap=4, head=1, len=4 -> front=[1,2,3], back=[0].
    rows4 = [("compute_write/w%d" % i, 0.2 + 0.05 * i) for i in range(1, 5)]
    wrap4_b1 = m_small(rows4, cap=4, head=1)
    add("c17_small_wrap_back1_miss_gt", "q", 1, "w9", wrap4_b1, wrap4_b1)
    add("c18_small_wrap_back1_hit_back0", "q", 1, "w4", wrap4_b1, wrap4_b1)
    # Wrapped secondary hitting both front and back slices.
    rows6_w = [("compute_write/k%d" % i, 0.3 + 0.04 * i) for i in range(1, 7)]
    wrap6_w = m_small(rows6_w, cap=8, head=5)
    add("c19_small_wrap6_sec_hit_front", "q", 1, "k2", m_none(), wrap6_w)
    add("c20_small_wrap6_sec_hit_back", "q", 1, "k6", m_none(), wrap6_w)

    # Group D: Large (BTreeMap) lookup — height 0, height 1, height 2 on both primary & secondary.
    leaf5_r = m_large([("compute_read/b%d" % i, 0.03 * i) for i in range(1, 6)], expect_height=0)
    add("d01_btree_h0_hit_first", "bt", 0, "b1", leaf5_r, leaf5_r)
    add("d02_btree_h0_hit_mid", "bt", 0, "b3", leaf5_r, leaf5_r)
    add("d03_btree_h0_hit_last", "bt", 0, "b5", leaf5_r, leaf5_r)
    add("d04_btree_h0_miss_before", "bt", 0, "b0", leaf5_r, leaf5_r)
    add("d05_btree_h0_miss_between", "bt", 0, "b2z", leaf5_r, leaf5_r)
    add("d06_btree_h0_miss_after", "bt", 0, "b9", leaf5_r, leaf5_r)

    # Height-1 B-tree (20 keys -> 3 separators at index 5, 11, 17, 4 leaf children).
    rows20_r = [("compute_read/n%02d" % i, 0.005 * (i + 1)) for i in range(20)]
    rows20_w = [("compute_write/n%02d" % i, 0.008 * (i + 1)) for i in range(20)]
    bt_h1_r = m_large(rows20_r, expect_height=1)
    bt_h1_w = m_large(rows20_w, expect_height=1)
    add("d07_btree_h1_hit_root_sep", "bt", 0, "n05", bt_h1_r, bt_h1_r)
    add("d08_btree_h1_hit_leftmost_leaf", "bt", 0, "n00", bt_h1_r, bt_h1_r)
    add("d09_btree_h1_hit_middle_leaf", "bt", 0, "n08", bt_h1_r, bt_h1_r)
    add("d10_btree_h1_hit_rightmost_leaf", "bt", 0, "n19", bt_h1_r, bt_h1_r)
    add("d11_btree_h1_miss_in_leaf", "bt", 0, "n08z", bt_h1_r, bt_h1_r)
    add("d12_btree_h1_sec_miss_after_all", "bt", 1, "n99", bt_h1_w, bt_h1_w)
    add("d13_btree_h1_sec_hit_rightmost", "bt", 1, "n19", m_none(), bt_h1_w)

    # Height-2 B-tree (84 keys -> 3 levels: root -> internal -> leaf).
    rows84_w = [("compute_write/t%03d" % i, 0.001 * (i + 1)) for i in range(84)]
    bt_h2_w = m_large(rows84_w, expect_height=2)
    add("d14_btree_h2_hit_deep_left", "bt2", 1, "t000", bt_h2_w, bt_h2_w)
    add("d15_btree_h2_hit_deep_mid", "bt2", 1, "t038", bt_h2_w, bt_h2_w)
    add("d16_btree_h2_hit_deep_right", "bt2", 1, "t083", bt_h2_w, bt_h2_w)
    add("d17_btree_h2_miss_deep", "bt2", 1, "t038x", bt_h2_w, bt_h2_w)

    # Group E: Embedded NUL, prefix/length ties, and high-byte unsigned UTF-8 ordering.
    nul_rows = [
        ("compute_read/a", 0.11),
        ("compute_read/a\u0000", 0.22),
        ("compute_read/a\u0000a", 0.33),
        ("compute_read/a\u0000b", 0.44),
    ]
    add("e01_nul_after_zero_small", "nul", 0, "a\u0000b", m_small(nul_rows, cap=6, head=4), m_none())
    add("e02_nul_after_zero_btree", "nul", 0, "a\u0000b", m_large(nul_rows, expect_height=0), m_none())
    add("e03_prefix_shorter_query_small", "nul", 0, "a", m_small(nul_rows, cap=6, head=4), m_none())
    add("e04_prefix_longer_miss_btree", "nul", 0, "a\u0000bb", m_large(nul_rows, expect_height=0), m_none())

    utf_rows = [
        ("compute_write/z", 0.15),
        ("compute_write/\u0080", 0.25),
        ("compute_write/α", 0.35),
        ("compute_write/ω", 0.45),
    ]
    add("e05_utf8_unsigned_small", "u8", 1, "α", m_small(utf_rows, cap=4, head=2), m_none())
    add("e06_utf8_unsigned_btree", "u8", 1, "α", m_large(utf_rows, expect_height=0), m_none())

    # Group F: Representation-independence twins (Small unwrapped vs Small wrapped vs Large height-1).
    twin_rows = [("compute_read/r%02d" % i, 0.02 + 0.01 * i) for i in range(16)]
    twin_sec = [("compute_read/r%02d" % i, 0.40 + 0.01 * i) for i in range(16)]
    add("f01_twin_hit_small_unwrapped", "twin", 0, "r11",
        m_small(twin_rows, cap=16, head=0), m_small(twin_sec, cap=16, head=0))
    add("f02_twin_hit_small_wrapped", "twin", 0, "r11",
        m_small(twin_rows, cap=20, head=13), m_small(twin_sec, cap=20, head=13))
    add("f03_twin_hit_large_btree", "twin", 0, "r11",
        m_large(twin_rows, expect_height=1), m_large(twin_sec, expect_height=1))
    add("f04_twin_miss_small_unwrapped", "twin", 0, "r11x",
        m_small(twin_rows, cap=16, head=0), m_small(twin_sec, cap=16, head=0))
    add("f05_twin_miss_small_wrapped", "twin", 0, "r11x",
        m_small(twin_rows, cap=20, head=13), m_small(twin_sec, cap=20, head=13))
    add("f06_twin_miss_large_btree", "twin", 0, "r11x",
        m_large(twin_rows, expect_height=1), m_large(twin_sec, expect_height=1))

    # Group G: Special IEEE-754 f64 bit patterns preserved verbatim.
    add("g01_f64_neg_zero_pos_inf", "ieee", 0, "z",
        m_small([("compute_read/z", 0x8000000000000000)]),  # -0.0
        m_large([("compute_read/z", 0x7FF0000000000000)], expect_height=0))  # +inf
    add("g02_f64_neg_inf_qnan_payload", "ieee", 1, "q",
        m_large([("compute_write/q", 0xFFF0000000000000)], expect_height=0),  # -inf
        m_small([("compute_write/q", 0x7FF8000000001337)]))  # quiet NaN w/ payload
    add("g03_f64_subnormal_max", "ieee", 0, "s",
        m_small([("compute_read/s", 0x0000000000000001)]),  # min positive subnormal
        m_large([("compute_read/s", 0x7FEFFFFFFFFFFFFF)], expect_height=0))  # f64::MAX

    # Group H: Consuming FnOnce::call_once shim 0x476fe80 -> 0x4772530 -> 0x476ff50 -> 0x4766c60.
    add("h01_call_once_none_empty_name", "", 0, "ping", m_none(), m_none(),
        name_zero_cap=True, via_call_once=True)
    add("h02_call_once_small_maps", "node_slow_abci_engine", 1, APPLY_BLOCK_ACTION, slow_prim, slow_sec,
        via_call_once=True)
    add("h03_call_once_empty_small_maps", "peers", 0, "", m_small([]), m_small([]),
        action_zero_cap=True, via_call_once=True)
    add("h04_call_once_large_h0_h1", "engine", 0, "n08", leaf5_r, bt_h1_r,
        via_call_once=True)
    add("h05_call_once_large_h2_and_empty", "engine2", 1, "t038", bt_h2_w, m_large([]),
        via_call_once=True)

    return cases


def verify_readelf_fdes() -> None:
    """Cross-check every EXACT_FDES bound against GNU readelf -wf."""
    readelf = shutil.which("readelf")
    require(readelf is not None, "GNU readelf not found on PATH (prepend /opt/homebrew/opt/binutils/bin on macOS)")
    ver = subprocess.check_output([readelf, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU readelf" in ver, "expected GNU readelf on PATH, got: %s" % ver.splitlines()[0])
    out = subprocess.check_output([readelf, "-wf", str(x.BINARY)], text=True, stderr=subprocess.DEVNULL)
    found: dict[int, tuple[int, int]] = {}
    pat = re.compile(r"pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)")
    wanted = set(EXACT_FDES.keys())
    for line in out.splitlines():
        if "FDE " not in line or "pc=" not in line:
            continue
        m = pat.search(line)
        if m:
            s = int(m.group(1), 16)
            if s in wanted:
                e = int(m.group(2), 16)
                found[s] = (s, e)
    for entry, (start, end, name) in EXACT_FDES.items():
        require(found.get(entry) == (start, end),
                "GNU readelf FDE mismatch for %s (%#x): got %r expected (%#x, %#x)"
                % (name, entry, found.get(entry), start, end))


def verify_static(image: x.Image) -> dict[int, int]:
    # 1. Exact .eh_frame FDE bounds via both x86_115 and GNU readelf, plus linear decode.
    insn_counts: dict[int, int] = {}
    for entry, (start, end, name) in EXACT_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        rows = x.decode_range(image, start, end)
        insn_counts[entry] = len(rows)
    verify_readelf_fdes()

    # 2. Pinned RELATIVE slots & memcmp GLOB_DAT relocation.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))
    memcmp_relocs = [(s, k, a, sym) for s, k, a, sym in image.relocations() if s == SLOT_MEMCMP]
    require(len(memcmp_relocs) == 1 and memcmp_relocs[0][1] == 6,
            "expected R_X86_64_GLOB_DAT at memcmp slot %#x, got %r" % (SLOT_MEMCMP, memcmp_relocs))

    # 3. Verify 0x476fea0 (inside 0x476fe80) is the ONLY direct E8 caller of 0x4772530 in .text,
    #    and vtable slots 0x64965e8 / 0x64965f0 are the ONLY RELATIVE references to 0x4772530.
    text_va, text = image.text_bytes()
    callers = []
    pos = 0
    while True:
        idx = text.find(b"\xe8", pos)
        if idx == -1:
            break
        if idx + 5 <= len(text):
            rel32 = struct.unpack_from("<i", text, idx + 1)[0]
            va = text_va + idx
            if va + 5 + rel32 == FN_RW_ACTION:
                callers.append((va, image.fde(va)))
        pos = idx + 1
    require(callers == [(0x476FEA0, (0x476FE80, 0x476FED1))],
            "direct E8 callers of 0x4772530 changed: %r" % (callers,))
    rel_refs = sorted(slot for slot, dst in rel.items() if dst == FN_RW_ACTION)
    require(rel_refs == [0x64965E8, 0x64965F0],
            "RELATIVE refs to 0x4772530 changed: %r" % ([hex(r) for r in rel_refs],))

    # 4. Pinned .rodata f64 defaults and template/literal bytes.
    for va, (expected_val, expected_bits) in PINNED_RODATA_F64.items():
        got_bits = struct.unpack("<Q", raw_bytes(image, va, 8))[0]
        got_val = struct.unpack("<d", raw_bytes(image, va, 8))[0]
        require(got_bits == expected_bits and got_val == expected_val,
                "rodata f64 %#x: expected %r (%#x), got %r (%#x)" % (va, expected_val, expected_bits, got_val, got_bits))
    for va, expected_raw in PINNED_RODATA_BYTES.items():
        got_raw = raw_bytes(image, va, len(expected_raw))
        require(got_raw == expected_raw, "rodata bytes %#x mismatch: got %r" % (va, got_raw))

    # 5. Verify every surgical ELF mutant against raw ELF bytes AND GNU objdump (for .text).
    objdump = shutil.which("objdump")
    require(objdump is not None, "GNU objdump not found on PATH (prepend /opt/homebrew/opt/binutils/bin on macOS)")
    od_ver = subprocess.check_output([objdump, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU objdump" in od_ver, "expected GNU objdump on PATH, got: %s" % od_ver.splitlines()[0])

    for kind, patch_va, old_b, new_b, anchor_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, anchor_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "ELF mutant bytes mismatch at %#x (%s): got %s" % (anchor_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b,
                "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        if kind == "text":
            out = subprocess.check_output(
                [
                    objdump, "-d", "-Mintel", "--insn-width=16",
                    "--start-address=%#x" % anchor_va,
                    "--stop-address=%#x" % (anchor_va + len(expected_bytes)),
                    str(x.BINARY),
                ],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            prefix = "%x:" % anchor_va
            matched = [line for line in out.splitlines() if line.strip().startswith(prefix)]
            require(len(matched) == 1, "GNU objdump did not anchor instruction at %#x" % anchor_va)
            hex_tokens = " ".join("%02x" % b for b in expected_bytes)
            require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (anchor_va, matched[0]))

    return insn_counts


def run_rust_mutants() -> list[str]:
    """Run all 16 surgical Rust mutants in an isolated temp copy (never mutating worktree)."""
    with tempfile.TemporaryDirectory(prefix="re012-i3911-rw-action-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in sorted((ROOT / "src").iterdir()):
            if entry.name == "net-utils":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_net = tmp_src / "net-utils"
        shutil.copytree(
            ROOT / "src" / "net-utils",
            dst_net,
            ignore=shutil.ignore_patterns("target"),
        )
        (tmp / "research").symlink_to(ROOT / "research")
        target_dir = tmp / "target"
        manifest = dst_net / "Cargo.toml"

        def run_cargo(extra_args: list[str]) -> tuple[int, str]:
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--target-dir", str(target_dir),
                    *extra_args,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            return proc.returncode, proc.stdout

        # Baseline 1: default-feature rw_action_emulation_115 integration test.
        base_rc, base_out = run_cargo(["--test", "rw_action_emulation_115"])
        require(base_rc == 0 and "test result: ok." in base_out,
                "isolated Rust baseline (rw_action_emulation_115) failed (rc=%d):\n%s" % (base_rc, base_out))

        killed: list[str] = []

        # Suite 1: src/net-utils/src/rw_lock.rs mutants.
        rw_rs = dst_net / "src" / "rw_lock.rs"
        rw_orig = rw_rs.read_text(encoding="utf-8")
        for name, target, replacement in RUST_MUTANTS_RW_LOCK:
            count = rw_orig.count(target)
            require(count == 1, "Rust mutant %s target matched %d times (expected 1)" % (name, count))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            rw_rs.write_text(rw_orig.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo(["--test", "rw_action_emulation_115"])
            finally:
                rw_rs.write_text(rw_orig, encoding="utf-8")
            require(rc == 101 and "test result: FAILED." in out,
                    "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out))
            killed.append(name)

        # Baseline 2: profiled-lock profiles::tests unit tests.
        prof_rc, prof_out = run_cargo(["--features", "profiled-lock", "--lib", "rw_lock::profiles::tests"])
        require(prof_rc == 0 and "test result: ok." in prof_out,
                "isolated Rust baseline (profiled-lock) failed (rc=%d):\n%s" % (prof_rc, prof_out))

        # Suite 2: src/net-utils/src/rw_lock/profiles.rs mutants.
        prof_rs = dst_net / "src" / "rw_lock" / "profiles.rs"
        prof_orig = prof_rs.read_text(encoding="utf-8")
        for name, target, replacement in RUST_MUTANTS_PROFILES:
            count = prof_orig.count(target)
            require(count == 1, "Rust mutant %s target matched %d times (expected 1)" % (name, count))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            prof_rs.write_text(prof_orig.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo(["--features", "profiled-lock", "--lib", "rw_lock::profiles::tests"])
            finally:
                prof_rs.write_text(prof_orig, encoding="utf-8")
            require(rc == 101 and "test result: FAILED." in out,
                    "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out))
            killed.append(name)

        return killed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify vectors, model, ELF and Rust mutants (default)")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts = verify_static(image)

    cases = build_cases()
    results: list[dict] = []
    seen_all: set[int] = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_case(image, case)
        expected = model_case(case)
        require(actual == expected, "model mismatch on %s:\n  actual:   %r\n  expected: %r"
                % (case["id"], actual, expected))
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    by_id = {r["case"]["id"]: r["expected"] for r in results}

    # Representation-independence checks (Small unwrapped == Small wrapped == Large height-1 B-tree).
    require(by_id["f01_twin_hit_small_unwrapped"] == by_id["f02_twin_hit_small_wrapped"]
            == by_id["f03_twin_hit_large_btree"],
            "representation mismatch on hit twins")
    require(by_id["f04_twin_miss_small_unwrapped"] == by_id["f05_twin_miss_small_wrapped"]
            == by_id["f06_twin_miss_large_btree"],
            "representation mismatch on miss twins")
    require(by_id["f01_twin_hit_small_unwrapped"]["primary_bits"]
            != by_id["f04_twin_miss_small_unwrapped"]["primary_bits"],
            "hit vs miss twins did not differ")

    # Direct 0x4772530 vs consuming FnOnce shim 0x476fe80 output equivalence on slow_abci hit.
    for field in ("name", "mode", "scaled", "primary_bits", "secondary_some", "secondary_bits"):
        require(by_id["a06_write_slow_abci_hit"][field] == by_id["h02_call_once_small_maps"][field],
                "direct vs call_once mismatch on field %s" % field)

    # Exact reachable-instruction completeness check for primary target 0x4772530 and companions:
    # - 0x4772530: only the 28 unwind landing-pad insns (0x4772987..0x47729e3) remain unvisited -> 261/261 reachable!
    # - 0x476b250: only the unreachable head==cap guard (0x476b407) remains unvisited -> 175/175 reachable!
    # - 0x4770c30, 0x47735c0, 0x476f480: 100% (0 unvisited)!
    # - 0x476fe80: only the 6 unwind landing-pad insns (>= 0x476feb8) remain unvisited -> 18/18 reachable!
    # - 0x476ff50: only the 14 unwind landing-pad insns (>= 0x476ffee) remain unvisited -> 50/50 reachable!
    for entry_va, unwind_or_exact in (
        (FN_RW_ACTION, ("ge", 0x4772987)),
        (FN_DEQUE_BSEARCH, ("exact", [0x476B407])),
        (FN_ACCESS_FMT, ("exact", [])),
        (FN_STR_REF_FMT, ("exact", [])),
        (FN_STRING_FMT, ("exact", [])),
        (FN_CALL_ONCE, ("ge", 0x476FEB8)),
        (FN_CAPTURE_DROP, ("ge", 0x476FFEE)),
    ):
        s_va, e_va, fname = EXACT_FDES[entry_va]
        insns = x.decode_range(image, s_va, e_va)
        unvisited = sorted(r.va for r in insns if r.va not in seen_all)
        mode_k, bound = unwind_or_exact
        expected_unvisited = [r.va for r in insns if r.va >= bound] if mode_k == "ge" else bound
        require(unvisited == expected_unvisited,
                "unexpected unvisited instructions in %s (%#x): %s" % (fname, entry_va, [hex(v) for v in unvisited]))

    # OUT-buffer & Capture-buffer poison-independence across all vectors (0x00 and 0xCC vs 0xA5).
    for poison_byte in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, row["case"], out_fill=poison_byte)
            require(got == row["expected"],
                    "poison 0x%02x changed result on %s" % (poison_byte, row["case"]["id"]))

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: each must alter or fault at least one vector outcome.
    elf_killed: list[tuple[int, str, str]] = []
    for _kind, patch_va, _old_b, new_b, _anchor_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            try:
                got, _, _ = emulate_case(image, case, patches=patch)
            except (x.Halt, x.EvidenceError, AssertionError, ValueError, UnicodeDecodeError) as exc:
                got = {"status": "fault", "error": type(exc).__name__}
            if got != row["expected"]:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    # Deterministic report.
    direct_n = sum(1 for r in results if not r["case"].get("via_call_once", False))
    once_n = sum(1 for r in results if r["case"].get("via_call_once", False))
    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (x86_115 + GNU readelf)" % (len(EXACT_FDES), len(EXACT_FDES)))
    print("direct_callers_0x4772530: 0x476fea0 (0x476fe80); vtable_refs: 0x64965e8, 0x64965f0")
    print("relative_slots: %d/%d verified; glob_dat: 1/1 (0x64dfb50 memcmp); rodata_f64: %d/%d; rodata_bytes: %d/%d"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS), len(PINNED_RODATA_F64), len(PINNED_RODATA_F64),
             len(PINNED_RODATA_BYTES), len(PINNED_RODATA_BYTES)))
    print("vectors: %d (%d direct, %d call_once), total_steps=%d, sha256=%s"
          % (len(results), direct_n, once_n, total_steps, vectors_sha))
    print("out_poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for entry, (start, end, name) in EXACT_FDES.items():
        hit = sum(1 for va in seen_all if start <= va < end)
        print("coverage: %#x %s %d/%d insns (%d B)" % (entry, name, hit, insn_counts[entry], end - start))
    print("elf_mutants: %d/%d KILLED" % (len(elf_killed), len(ELF_MUTANTS)))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    total_rust = len(RUST_MUTANTS_RW_LOCK) + len(RUST_MUTANTS_PROFILES)
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), total_rust))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
