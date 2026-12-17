#!/usr/bin/env python3
"""RE-009 node #115: emulated #115 machine-code differential vectors for storage (db/* + RocksDB FFI).

Runs pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
tools/x86_115.py (never executing the captured binary; bytes are read as data after
the SHA-256 verification in x86_115):

  1. IndexedArtifactContentSerde::visit_str (0x1500470, db/src/block_reader.rs):
     all 5 valid variants (0..=4) + 7 invalid/boundary strings (12 vectors).
  2. <&DbWriteError as Debug>::fmt (0x3d525a0, db/src/rocks_db.rs):
     InvalidMarkerWrite (0) and InvalidDataWrite (1) in compact and alternate modes (4 vectors).
  3. OwnedDbDir::new `"checkpoint"` path guard (0x16961b0 + real 0x1696870, db/src/owned_db_home.rs):
     all length tiers (<10, ==10, 11..=24 scalar, 25..=73 SSE2, >=74 Two-Way) verifying
     Ok vs panic at db/src/owned_db_home.rs:21:9 (16 vectors).
  4. db_home `"db_bundle"` guards (0x44699c0 + real 0x43cd5b0 EVM; 0x5a007c0 + real 0x59dbff0 Core L1,
     db/src/db_home.rs): clean paths vs `"db_bundle"` panic at db/src/db_home.rs:85:13 (10 vectors).
  5. db_hub live (0x3d4c7c0) & slow (0x57c58d0) shard routers (db/src/db_hub.rs):
     all 29 DbKind tags (0..=28) x 2 tiers = 58 vectors verifying shard (0/1/2),
     2-byte prefix from .data.rel.ro 0x6479df0 & 0x64b1038 -> .rodata 0x7bd4ed / 0x936108,
     core-tier flag (<=0x14), and dhs/ writer classification (21/22/23).
  6. RocksDB open option profiles (0x4524660 EvmState live & 0x57c6530 Core L1,
     db/src/owned_db_home.rs + db/src/rocks_db.rs): live #115 execution into mock
     librocksdb-sys C-API hooks verifying default 2 GiB / 16 KiB vs 16 GiB / 32 KiB,
     128 MiB write buffer, create_if_missing=1, caller GiB overrides, overflow panic,
     and live `"db_bundle"` guard panic propagation (10 vectors).
  7. RocksDB table read (0x3d5e960 rocksdb_get_with_read_options), write (0x3d5eba0
     rocksdb_put_with_write_options & 0x2a0e680 DBCommon::write), checkpoint
     (0x1697060 Checkpoint::new & 0x1696e00 Checkpoint::create_checkpoint), and property
     query (0x16971b0 DBCommon::property_value) wrappers: live #115 machine code driving
     mock librocksdb-sys C-API hooks for ok, not-found, null-options/object error,
     C-API errstr UTF-8 copy + free, error niche 0x8000_0000_0000_0000, and cleanup (19 vectors).
  8. db_hub_evm_fast_dir (0x16928b0), db_hub_evm_slow_dir (0x16929b0), and
     db_home_ckpt_dir_for_height (0x1692ab0): live #115 Dec 11 named path-formatting
     helpers (9 vectors).

Usage:
    python3 research/work-items/RE-009-node115-storage-behavior-emulation/emulate.py              # check
    python3 research/work-items/RE-009-node115-storage-behavior-emulation/emulate.py --self-test  # check + 6 binary corruption controls
    python3 research/work-items/RE-009-node115-storage-behavior-emulation/emulate.py --write      # regenerate vectors.tsv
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

# Target #115 entrypoints (16 distinct #115 storage / RocksDB wrapper FDEs + 3 real in-binary callees)
VA_INDEXED_ARTIFACT_VISIT = 0x1500470
VA_DB_WRITE_ERR_FMT = 0x3D525A0
VA_OWNED_DB_DIR_NEW = 0x16961B0
VA_OWNED_DB_SIMD_STEP = 0x1696870
VA_DB_HOME_EVM_GUARD = 0x44699C0
VA_DB_HOME_CORE_GUARD = 0x5A007C0
VA_STR_CONTAINS_EVM = 0x43CD5B0
VA_STR_CONTAINS_CORE = 0x59DBFF0
VA_DB_HUB_LIVE_ROUTE = 0x3D4C7C0
VA_DB_HUB_SLOW_ROUTE = 0x57C58D0
VA_ROCKS_OPEN_EVM = 0x4524660
VA_ROCKS_OPEN_CORE = 0x57C6530
VA_ROCKS_GET = 0x3D5E960
VA_ROCKS_PUT = 0x3D5EBA0
VA_ROCKS_WRITE = 0x2A0E680
VA_CKPT_NEW = 0x1697060
VA_CKPT_CREATE = 0x1696E00
VA_PROP_VALUE = 0x16971B0
VA_EVM_FAST_DIR = 0x16928B0
VA_EVM_SLOW_DIR = 0x16929B0
VA_CKPT_DIR_HEIGHT = 0x1692AB0

# Common GOT / .data.rel.ro slots in node #115
SLOT_MALLOC = 0x64DF480
SLOT_RAW_VEC_ERR = 0x64DF498
SLOT_SDALLOCX = 0x64DF4A0
SLOT_PANIC_NO_UNWIND = 0x64DF4C0
SLOT_MEMCPY = 0x64DF508
SLOT_FROM_UTF8_LOSSY = 0x64DF640
SLOT_STRLEN = 0x64DF698
SLOT_PANIC_STR = 0x64DF6A0
SLOT_PANIC_FMT = 0x64DF6B8
SLOT_FORMAT_INNER = 0x64DF6E8
SLOT_FMT_WRITE = 0x64DF6F0
SLOT_CSTRING_NEW = 0x64DF6F8
SLOT_CSTRING_FROM_VEC = 0x64DF718
SLOT_FMT_WRITE_STR = 0x64DF720
SLOT_EXPECT_FAILED = 0x64DF770
SLOT_ONCE_CALL = 0x64DF9F0
SLOT_BCMP = 0x64DF9F8
SLOT_STR_FROM_UTF8 = 0x64DFCA8
SLOT_STATIC_CONFIG = 0x64E0918
SLOT_U64_DISPLAY = 0x64E0A98
SLOT_PANIC_STR_ALT = 0x64E0D10
SLOT_DHS_HELPER_A = 0x64E0F98
SLOT_DHS_HELPER_B = 0x64E0FA0
SLOT_OWNED_DIR_NEXT = 0x64E11E0
SLOT_CKPT_CREATE = 0x64E20D0
SLOT_LIBC_FREE = 0x64E20D8
SLOT_CKPT_OBJ_CREATE = 0x64E20E0
SLOT_PROP_VALUE_FFI = 0x64E20E8
SLOT_ROCKS_CLOSE = 0x64E20F8
SLOT_ARC_DROP_SLOW = 0x64E2100
SLOT_ARC_CACHE_RELEASE = 0x64E2120
SLOT_OPTS_DESTROY = 0x64E4FB8
SLOT_READOPTS_DESTROY = 0x64E5B88
SLOT_READOPTS_CREATE = 0x64E61A0
SLOT_OPTS_CREATE = 0x64E6C58
SLOT_GET_PINNED = 0x64E6F60
SLOT_WRITEOPTS_CREATE = 0x64E6F70
SLOT_ROCKS_WRITE = 0x64E6F78
SLOT_WRITEBATCH_DESTROY = 0x64E6F80
SLOT_WRITEOPTS_DESTROY = 0x64E6F88
SLOT_ROCKS_OPEN = 0x64E6F90
SLOT_OPTS_CREATE_IF_MISSING = 0x64E7378
SLOT_BB_OPTS_CREATE = 0x64EAB28
SLOT_CACHE_CREATE_LRU = 0x64EAB30
SLOT_BB_SET_CACHE = 0x64EAB38
SLOT_BB_SET_BLOCK_SIZE = 0x64EAB40
SLOT_OPTS_WRITE_BUF = 0x64EAB48
SLOT_OPTS_SET_TABLE_FACTORY = 0x64EAB50
SLOT_BB_OPTS_DESTROY = 0x64EAB58
SLOT_CACHE_DESTROY = 0x64EAB60
SLOT_PAD_ADAPTER_WRITE_STR = 0x6407910


class Env:
    def __init__(self, img: X.Image, rel: dict[int, int], patches: dict[int, bytes] | None = None):
        self.img = img
        self.rel = rel
        self.m = X.Machine(img, patches=patches)
        self.bump = X.HEAP_BASE + 0x10000
        self.next_sid = 1
        self.freed_c: list[int] = []
        self.freed_jem: list[tuple[int, int]] = []
        self.panic_info: str = ""
        self._install_base_hooks()

    def alloc(self, n: int) -> int:
        sz = max(16, (n + 15) & ~15)
        ptr = self.bump
        self.bump += sz
        self.m.memory.put_bytes(ptr, bytes(sz))
        return ptr

    def put_bytes(self, data: bytes) -> int:
        ptr = self.alloc(len(data) + 1)
        self.m.memory.put_bytes(ptr, data)
        return ptr

    def put_cstr(self, s: bytes) -> int:
        return self.put_bytes(s + b"\x00")

    def read_cstr(self, ptr: int) -> bytes:
        out = bytearray()
        while True:
            b = self.m.memory.bytes_at(ptr + len(out), 1)[0]
            if b == 0 or len(out) > 4096:
                break
            out.append(b)
        return bytes(out)

    def put_rust_string(self, s: bytes) -> int:
        buf = self.put_bytes(s) if s else 1
        st = self.alloc(24)
        self.m.memory.put_bytes(st, struct.pack("<QQQ", len(s), buf, len(s)))
        return st

    def read_rust_string(self, st_va: int) -> bytes:
        cap, ptr, ln = struct.unpack("<QQQ", self.m.memory.bytes_at(st_va, 24))
        if ln == 0:
            return b""
        return self.m.memory.bytes_at(ptr, ln)

    def bind(self, slot_va: int, fn):
        target = 0xF0000000 + self.next_sid * 0x10
        self.next_sid += 1
        self.m.memory.statics[slot_va] = target
        self.m.slots[target] = fn
        return target

    def allow_real(self, *vas: int):
        self.m.real = self.m.real | frozenset(vas)

    def _read_loc_file(self, loc_va: int) -> str:
        if loc_va in self.rel:
            ptr = self.rel[loc_va]
            off = self.img.offset(loc_va)
            ln, line, col = struct.unpack_from("<QII", self.img.blob, off + 8)
            if 1 <= ln <= 160:
                soff = self.img.offset(ptr)
                fname = self.img.blob[soff : soff + ln].decode("ascii", errors="ignore")
                return f"{fname}:{line}:{col}"
        return hex(loc_va)

    def _install_base_hooks(self):
        def h_malloc(m: X.Machine):
            m.regs[X.RAX] = self.alloc(m.regs[X.RDI])

        def h_sdallocx(m: X.Machine):
            self.freed_jem.append((m.regs[X.RDI], m.regs[X.RSI]))

        def h_memcpy(m: X.Machine):
            dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            if n:
                m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
            m.regs[X.RAX] = dst

        def h_strlen(m: X.Machine):
            m.regs[X.RAX] = len(self.read_cstr(m.regs[X.RDI]))

        def h_free(m: X.Machine):
            self.freed_c.append(m.regs[X.RDI])

        def h_from_utf8_lossy(m: X.Machine):
            out, ptr, ln = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            raw = m.memory.bytes_at(ptr, ln) if ln else b""
            try:
                raw.decode("utf-8")
                m.memory.put_bytes(out, struct.pack("<QQQ", 0x8000000000000000, ptr, ln))
            except UnicodeDecodeError:
                rep = raw.decode("utf-8", errors="replace").encode("utf-8")
                buf = self.put_bytes(rep)
                m.memory.put_bytes(out, struct.pack("<QQQ", len(rep), buf, len(rep)))

        def h_panic_fmt(m: X.Machine):
            loc_file = self._read_loc_file(m.regs[X.RDX])
            self.panic_info = f"panic_fmt:{loc_file}"
            raise X.Panicked(self.panic_info)

        def h_panic_str(m: X.Machine):
            loc_file = self._read_loc_file(m.regs[X.R8])
            self.panic_info = f"panic:{loc_file}"
            raise X.Panicked(self.panic_info)

        def h_panic_str_alt(m: X.Machine):
            msg = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RSI]).decode("utf-8", errors="replace")
            loc_file = self._read_loc_file(m.regs[X.RDX])
            self.panic_info = f"panic({msg})@{loc_file}"
            raise X.Panicked(self.panic_info)

        def h_expect_failed(m: X.Machine):
            self.panic_info = f"expect:{self._read_loc_file(m.regs[X.RDX])}"
            raise X.Panicked(self.panic_info)

        def h_raw_vec_err(m: X.Machine):
            self.panic_info = "raw_vec_err"
            raise X.Panicked(self.panic_info)

        def h_once_call(m: X.Machine):
            m.memory.write(m.regs[X.RDI], 4, 0)

        self.bind(SLOT_MALLOC, h_malloc)
        self.bind(SLOT_SDALLOCX, h_sdallocx)
        self.bind(SLOT_MEMCPY, h_memcpy)
        self.bind(SLOT_STRLEN, h_strlen)
        self.bind(SLOT_LIBC_FREE, h_free)
        self.bind(SLOT_FROM_UTF8_LOSSY, h_from_utf8_lossy)
        self.bind(SLOT_PANIC_FMT, h_panic_fmt)
        self.bind(SLOT_PANIC_STR, h_panic_str)
        self.bind(SLOT_PANIC_STR_ALT, h_panic_str_alt)
        self.bind(SLOT_EXPECT_FAILED, h_expect_failed)
        self.bind(SLOT_RAW_VEC_ERR, h_raw_vec_err)
        self.bind(SLOT_PANIC_NO_UNWIND, lambda m: (_ for _ in ()).throw(X.Panicked("panic_no_unwind")))
        def h_bcmp(m: X.Machine):
            a, b, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            m.regs[X.RAX] = 0 if (n == 0 or m.memory.bytes_at(a, n) == m.memory.bytes_at(b, n)) else 1

        self.bind(SLOT_BCMP, h_bcmp)
        self.bind(SLOT_ONCE_CALL, h_once_call)


def make_btree_map_u8_arc(env: Env, entries: list[tuple[int, int]]) -> int:
    node = env.alloc(0x100)
    assert len(entries) <= 11
    env.m.memory.put_bytes(node + 0x62, struct.pack("<H", len(entries)))
    for i, (k, arc_ptr) in enumerate(entries):
        env.m.memory.put_bytes(node + 0x64 + i, bytes([k]))
        env.m.memory.put_bytes(node + 8 + i * 8, struct.pack("<Q", arc_ptr))
    hdr = env.alloc(0x40)
    env.m.memory.put_bytes(hdr + 0x18, struct.pack("<QQ", node, 0))
    return hdr


def make_arc_owned_dir(env: Env, path: bytes) -> int:
    arc = env.alloc(0x40)
    pbuf = env.put_bytes(path)
    env.m.memory.put_bytes(arc, struct.pack("<QQQQQ", 2, 1, len(path), pbuf, len(path)))
    return arc


def install_db_home_fmt_hooks(env: Env):
    def h_fmt_write(m: X.Machine):
        out_str = m.regs[X.RDI]
        arg_ptr_ptr = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RCX], 8))[0]
        home_ptr = struct.unpack("<Q", m.memory.bytes_at(arg_ptr_ptr, 8))[0]
        raw = env.read_rust_string(home_ptr)
        buf = env.put_bytes(raw) if raw else 1
        m.memory.put_bytes(out_str, struct.pack("<QQQ", len(raw), buf, len(raw)))
        m.regs[X.RAX] = 0

    def h_write_str(m: X.Machine):
        # Formatter::pad(rdi=&mut Formatter, rsi=sptr, rdx=slen), where [rdi+0] is &mut String!
        fmt_va, sptr, slen = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        st_va = struct.unpack("<Q", m.memory.bytes_at(fmt_va, 8))[0]
        cur = env.read_rust_string(st_va)
        add = m.memory.bytes_at(sptr, slen) if slen else b""
        new = cur + add
        buf = env.put_bytes(new) if new else 1
        m.memory.put_bytes(st_va, struct.pack("<QQQ", len(new), buf, len(new)))
        m.regs[X.RAX] = 0

    env.bind(SLOT_FMT_WRITE, h_fmt_write)
    env.bind(SLOT_FMT_WRITE_STR, h_write_str)
    env.allow_real(VA_STR_CONTAINS_EVM, VA_STR_CONTAINS_CORE)


def install_format_inner_template_hook(env: Env):
    """Interpret rustc 1.95 format_inner(out, template_bytes_ptr, args_ptr) for path helpers."""
    def h_format_inner(m: X.Machine):
        # Rust 1.95 format_arguments template bytecode:
        # 0x00=end, 0x01..0x7f=literal length L followed by L ascii bytes, 0xc0=next arg
        out_str, tpl_ptr, args_ptr = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        pos = tpl_ptr
        arg_idx = 0
        out = bytearray()
        while True:
            tag = m.memory.bytes_at(pos, 1)[0]
            pos += 1
            if tag == 0:
                break
            elif tag < 0x80:
                out.extend(m.memory.bytes_at(pos, tag))
                pos += tag
            elif tag == 0xC0:
                val_ptr, fmt_fn = struct.unpack("<QQ", m.memory.bytes_at(args_ptr + arg_idx * 16, 16))
                arg_idx += 1
                if fmt_fn == 0x1692890:
                    # &String Display
                    out.extend(env.read_rust_string(val_ptr))
                elif fmt_fn == 0x1692BF0:
                    # &&String Display (pointer to &String)
                    inner = struct.unpack("<Q", m.memory.bytes_at(val_ptr, 8))[0]
                    out.extend(env.read_rust_string(inner))
                elif fmt_fn == env.m.memory.statics.get(SLOT_U64_DISPLAY) or fmt_fn == 0x1689420:
                    # &u64 Display
                    val = struct.unpack("<Q", m.memory.bytes_at(val_ptr, 8))[0]
                    out.extend(str(val).encode("ascii"))
                else:
                    raise X.Halt(f"unknown format_inner arg fn {hex(fmt_fn)}")
            else:
                raise X.Halt(f"unknown format_inner tag {hex(tag)}")
        res = bytes(out)
        buf = env.put_bytes(res) if res else 1
        m.memory.put_bytes(out_str, struct.pack("<QQQ", len(res), buf, len(res)))

    env.bind(SLOT_FORMAT_INNER, h_format_inner)


# --- 1. IndexedArtifactContentSerde::visit_str (0x1500470) ---
def run_indexed_artifact(img: X.Image, rel: dict[int, int], patches=None) -> list[tuple]:
    rows = []
    cases = [
        "NodeMetadata",
        "VisorMetadata",
        "HotfixMetadata",
        "NodeArtifact",
        "PublisherBinaryMetadata",
        "",
        "NodeMetadat",
        "NodeMetadataX",
        "nodemetadata",
        "HotfixMetadatA",
        "PublisherBinaryMetadatX",
        "UnknownArtifact",
    ]
    for s in cases:
        env = Env(img, rel, patches=patches)
        captured = {}

        def h_unknown_variant(m: X.Machine):
            ptr, ln, exp_cnt = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RCX]
            captured["bad"] = m.memory.bytes_at(ptr, ln).decode("utf-8") if ln else ""
            captured["exp_cnt"] = exp_cnt
            m.regs[X.RAX] = 0x1234

        env.m.calls[0x159ABC0] = h_unknown_variant
        out = env.alloc(32)
        s_bytes = s.encode("utf-8")
        s_ptr = env.put_bytes(s_bytes) if s_bytes else X.HEAP_BASE + 0x800
        env.m.run(VA_INDEXED_ARTIFACT_VISIT, {X.RDI: out, X.RSI: s_ptr, X.RDX: len(s_bytes)})
        tag0, tag1 = env.m.memory.bytes_at(out, 2)
        if tag0 == 0:
            rows.append(("indexed_artifact_visit_str", s, "ok", str(tag1), ""))
        else:
            rows.append(("indexed_artifact_visit_str", s, "err", f"unknown_variant(expected={captured['exp_cnt']})", ""))
    return rows


# --- 2. <&DbWriteError as Debug>::fmt (0x3d525a0) ---
def run_db_write_error_fmt(img: X.Image, rel: dict[int, int], patches=None) -> list[tuple]:
    rows = []
    for tag in (0, 1):
        for alt in (0, 1):
            env = Env(img, rel, patches=patches)
            emitted = []

            def h_write_str(m: X.Machine):
                ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
                emitted.append(m.memory.bytes_at(ptr, ln).decode("utf-8"))
                m.regs[X.RAX] = 0

            def h_inner_debug(m: X.Machine):
                emitted.append("<io::Error>")
                m.regs[X.RAX] = 0

            env.m.calls[0x46DCF90] = h_inner_debug
            vt_va = env.alloc(0x40)
            ws_target = 0xF000F010
            env.m.slots[ws_target] = h_write_str
            env.m.memory.put_bytes(vt_va + 0x18, struct.pack("<Q", ws_target))
            env.m.memory.statics[SLOT_PAD_ADAPTER_WRITE_STR] = ws_target

            err_obj = env.alloc(0x40)
            env.m.memory.put_bytes(err_obj, struct.pack("<I", tag))
            ref_ptr = env.alloc(16)
            env.m.memory.put_bytes(ref_ptr, struct.pack("<Q", err_obj))

            fmt_va = env.alloc(0x40)
            env.m.memory.put_bytes(fmt_va, struct.pack("<QQ", env.alloc(16), vt_va))
            if alt:
                env.m.memory.put_bytes(fmt_va + 0x12, bytes([0x80]))

            env.m.run(VA_DB_WRITE_ERR_FMT, {X.RDI: ref_ptr, X.RSI: fmt_va})
            text = "".join(emitted).replace("\n", "\\n")
            rows.append(("db_write_error_debug_fmt", f"tag={tag},alt={alt}", "ok", text, ""))
    return rows


# --- 3. OwnedDbDir::new `"checkpoint"` path guard (0x16961b0 + real 0x1696870) ---
def run_owned_db_dir_guard(img: X.Image, rel: dict[int, int], patches=None) -> list[tuple]:
    rows = []
    cases = [
        "",
        "/tmp/db",
        "checkpoin",
        "checkpoint",
        "Checkpoint",
        "CHECKPOINT",
        "/var/checkpoint/a",
        "/var/hl/live_data",
        "a" * 15 + "checkpoint" + "b" * 15,
        "a" * 15 + "checkpoinX" + "b" * 15,
        "/data/hl/evm/EvmState/live_shard_0",
        "/data/hl/evm/checkpoint/123456789/EvmState",
        "x" * 40 + "checkpoint",
        "x" * 70 + "checkpoint" + "y" * 10,
        "x" * 70 + "checkpoinT" + "y" * 10,
        "checkpoint" + "z" * 80,
    ]
    for p in cases:
        env = Env(img, rel, patches=patches)
        env.allow_real(VA_OWNED_DB_SIMD_STEP)
        passed = [False]

        def h_passed_guard(m: X.Machine):
            passed[0] = True
            raise X.Halt("passed_checkpoint_guard")

        env.bind(SLOT_OWNED_DIR_NEXT, h_passed_guard)
        st = env.put_rust_string(p.encode("utf-8"))
        try:
            env.m.run(VA_OWNED_DB_DIR_NEW, {X.RDI: st})
            rows.append(("owned_db_dir_checkpoint_guard", f"len={len(p)}:{p[:24]}", "ok", "allowed", ""))
        except X.Halt:
            assert passed[0], f"Unexpected halt on {p}"
            rows.append(("owned_db_dir_checkpoint_guard", f"len={len(p)}:{p[:24]}", "ok", "allowed", ""))
        except X.Panicked as exc:
            rows.append(("owned_db_dir_checkpoint_guard", f"len={len(p)}:{p[:24]}", "panic", str(exc), ""))
    return rows


# --- 4. db_home `"db_bundle"` guards (0x44699c0 + 0x5a007c0 + real 0x43cd5b0/0x59dbff0) ---
def run_db_home_bundle_guards(img: X.Image, rel: dict[int, int], patches=None) -> list[tuple]:
    rows = []
    cases = [
        "/data/hl/live",
        "/data/hl/EvmState",
        "/data/hl/Exchange",
        "/data/hl/Rpc",
        "/data/hl/db_home_clean",
    ]
    for kind, va in (("db_home_evm_bundle_guard", VA_DB_HOME_EVM_GUARD), ("db_home_core_bundle_guard", VA_DB_HOME_CORE_GUARD)):
        for base_path in cases:
            env = Env(img, rel, patches=patches)
            install_db_home_fmt_hooks(env)
            home = env.alloc(0x80)
            pbytes = base_path.encode("utf-8")
            pbuf = env.put_bytes(pbytes)
            env.m.memory.put_bytes(home, struct.pack("<QQQ", len(pbytes), pbuf, len(pbytes)))
            try:
                env.m.run(va, {X.RDI: home})
                rows.append((kind, base_path, "ok", "allowed", ""))
            except X.Panicked as exc:
                rows.append((kind, base_path, "panic", str(exc), ""))
    return rows


# --- 5. db_hub live (0x3d4c7c0) & slow (0x57c58d0) shard routers (all 29 DbKinds x 2!) ---
def run_db_hub_shard_routers(img: X.Image, rel: dict[int, int], patches=None) -> list[tuple]:
    rows = []
    for router_name, va, tbl_va in (
        ("db_hub_live_router", VA_DB_HUB_LIVE_ROUTE, 0x6479DF0),
        ("db_hub_slow_router", VA_DB_HUB_SLOW_ROUTE, 0x64B1038),
    ):
        for kind in range(29):
            env = Env(img, rel, patches=patches)
            for k in range(29):
                slot = tbl_va + k * 8
                env.m.memory.statics[slot] = rel[slot]
            env.m.memory.statics[0x64F01D8] = 0
            cfg = env.alloc(0x80)
            env.m.memory.statics[SLOT_STATIC_CONFIG] = cfg

            shards = [
                (0, make_arc_owned_dir(env, b"/db/Exchange")),
                (1, make_arc_owned_dir(env, b"/db/Rpc")),
                (2, make_arc_owned_dir(env, b"/db/EvmState")),
            ]
            shard_map = make_btree_map_u8_arc(env, shards)
            dhs_called = []

            env.bind(SLOT_DHS_HELPER_A, lambda m: (dhs_called.append("a"), m.regs.__setitem__(X.RAX, 0)))
            env.bind(SLOT_DHS_HELPER_B, lambda m: (dhs_called.append("b"), m.regs.__setitem__(X.RAX, 0)))
            env.bind(SLOT_FORMAT_INNER, lambda m: m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 9, env.put_bytes(b"/dhs/stub"), 9)))

            out = env.alloc(0x100)
            env.m.run(va, {X.RDI: out, X.RSI: kind, X.RDX: shard_map})
            words = struct.unpack("<12Q", env.m.memory.bytes_at(out, 96))
            shard_id = -1
            for sid, arc_ptr in shards:
                if arc_ptr in words:
                    shard_id = sid
                    break
            prefix = ""
            for i in range(len(words) - 2):
                if words[i] == 2 and words[i + 2] == 2 and X.HEAP_BASE <= words[i + 1] < X.HEAP_BASE + X.HEAP_SIZE:
                    prefix = env.m.memory.bytes_at(words[i + 1], 2).decode("ascii")
                    break
            # words[0] is the core_tier flag (1 if kind <= 0x14, 0 if kind > 0x14)
            core_tier = int(words[0] == 1)
            rows.append((router_name, str(kind), "ok", f"shard={shard_id},prefix={prefix},core_tier={core_tier},dhs={1 if dhs_called else 0}", ""))
    return rows


# --- 6. RocksDB open profiles (0x4524660 EvmState & 0x57c6530 Core L1) ---
def run_rocksdb_open_profiles(img: X.Image, rel: dict[int, int], patches=None) -> list[tuple]:
    rows = []
    cases = [
        ("rocks_open_evm", VA_ROCKS_OPEN_EVM, b"/data/hl", 2, 0, 0),
        ("rocks_open_evm", VA_ROCKS_OPEN_EVM, b"/data/hl", 2, 1, 4),
        ("rocks_open_evm", VA_ROCKS_OPEN_EVM, b"/data/hl", 2, 1, 32),
        ("rocks_open_evm", VA_ROCKS_OPEN_EVM, b"/data/hl", 2, 1, 1 << 54),
        ("rocks_open_evm", VA_ROCKS_OPEN_EVM, b"/data/EvmState/hl", 2, 0, 0),
        ("rocks_open_core", VA_ROCKS_OPEN_CORE, b"/data/hl", 0, 0, 0),
        ("rocks_open_core", VA_ROCKS_OPEN_CORE, b"/data/hl", 1, 0, 0),
        ("rocks_open_core", VA_ROCKS_OPEN_CORE, b"/data/hl", 0, 1, 8),
        ("rocks_open_core", VA_ROCKS_OPEN_CORE, b"/data/hl", 0, 1, 1 << 54),
        ("rocks_open_core", VA_ROCKS_OPEN_CORE, b"/data/Exchange/hl", 0, 0, 0),
    ]
    for name, va, base_dir, shard_key, flag, gib in cases:
        env = Env(img, rel, patches=patches)
        install_db_home_fmt_hooks(env)
        env.allow_real(VA_DB_HOME_EVM_GUARD, VA_DB_HOME_CORE_GUARD)
        ffi_log: dict[str, int | str] = {}

        env.bind(SLOT_BB_OPTS_CREATE, lambda m: m.regs.__setitem__(X.RAX, 0xBB01))
        env.bind(SLOT_CACHE_CREATE_LRU, lambda m: (ffi_log.__setitem__("lru_bytes", m.regs[X.RDI]), m.regs.__setitem__(X.RAX, 0xCA01)))
        env.bind(SLOT_BB_SET_CACHE, lambda m: ffi_log.__setitem__("set_cache", 1))
        env.bind(SLOT_BB_SET_BLOCK_SIZE, lambda m: ffi_log.__setitem__("block_size", m.regs[X.RSI]))
        env.bind(SLOT_OPTS_CREATE, lambda m: m.regs.__setitem__(X.RAX, 0x0B01))
        env.bind(SLOT_OPTS_CREATE_IF_MISSING, lambda m: ffi_log.__setitem__("create_if_missing", m.regs[X.RSI]))
        env.bind(SLOT_OPTS_WRITE_BUF, lambda m: ffi_log.__setitem__("write_buf", m.regs[X.RSI]))
        env.bind(SLOT_OPTS_SET_TABLE_FACTORY, lambda m: ffi_log.__setitem__("table_factory", 1))
        env.bind(SLOT_OPTS_DESTROY, lambda m: None)
        env.bind(SLOT_BB_OPTS_DESTROY, lambda m: None)
        env.bind(SLOT_CACHE_DESTROY, lambda m: None)
        env.bind(SLOT_ARC_CACHE_RELEASE, lambda m: None)
        env.bind(SLOT_ARC_DROP_SLOW, lambda m: None)

        def h_open_cf(m: X.Machine):
            p = m.memory.bytes_at(m.regs[X.RDX], m.regs[X.RCX]).decode("utf-8")
            ffi_log["open_path"] = p
            ffi_log["cf_count"] = m.regs[X.R8]
            raise X.Halt("reached_open_cf")

        def h_rocksdb_open(m: X.Machine):
            p = env.read_cstr(m.regs[X.RSI]).decode("utf-8", errors="replace")
            ffi_log["open_path"] = p
            raise X.Halt("reached_rocksdb_open")

        def h_cstr_from_vec(m: X.Machine):
            raw = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]) if m.regs[X.RDX] else b""
            cptr = env.put_cstr(raw)
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 0x8000000000000000, cptr, len(raw) + 1))

        env.m.calls[0x3D5ED10] = h_open_cf
        env.m.calls[0x5B9AE60] = lambda m: (ffi_log.__setitem__("open_path", env.read_rust_string(shards[shard_key][1] + 0x10).decode("utf-8")), (_ for _ in ()).throw(X.Halt("reached_core_open")))
        env.bind(SLOT_ROCKS_OPEN, h_rocksdb_open)
        env.bind(SLOT_CSTRING_FROM_VEC, h_cstr_from_vec)

        shards = [
            (0, make_arc_owned_dir(env, base_dir + b"/Exchange")),
            (1, make_arc_owned_dir(env, base_dir + b"/Rpc")),
            (2, make_arc_owned_dir(env, base_dir + b"/EvmState")),
        ]
        home = make_btree_map_u8_arc(env, shards)
        env.m.memory.put_bytes(home, struct.pack("<QQQ", len(base_dir), env.put_bytes(base_dir), len(base_dir)))
        out = env.alloc(0x100)
        tag = f"dir={base_dir.decode()},shard={shard_key},flag={flag},gib={gib}"
        try:
            env.m.run(va, {X.RDI: out, X.RSI: home, X.RDX: shard_key, X.RCX: flag, X.R8: gib})
            summary = f"lru={ffi_log.get('lru_bytes')},blk={ffi_log.get('block_size')},wbuf={ffi_log.get('write_buf')},cim={ffi_log.get('create_if_missing')},path={ffi_log.get('open_path')}"
            rows.append((name, tag, "ok", summary, ""))
        except X.Halt as h:
            assert "reached_" in str(h), f"Unexpected halt {h}"
            summary = f"lru={ffi_log.get('lru_bytes')},blk={ffi_log.get('block_size')},wbuf={ffi_log.get('write_buf')},cim={ffi_log.get('create_if_missing')},path={ffi_log.get('open_path')}"
            rows.append((name, tag, "ok", summary, ""))
        except X.Panicked as exc:
            rows.append((name, tag, "panic", str(exc), ""))
    return rows


# --- 7. RocksDB table read/write/checkpoint/property FFI wrappers ---
def run_rocksdb_ffi_ops(img: X.Image, rel: dict[int, int], patches=None) -> list[tuple]:
    rows = []

    # 7a. rocksdb_get_with_read_options (0x3d5e960)
    for case, ro_ret, pin_ret, err_msg in [
        ("found", 0xA001, 0xB001, None),
        ("not_found", 0xA001, 0, None),
        ("null_readopts", 0, 0, None),
        ("c_api_error", 0xA001, 0, b"IO error: corrupt SST block"),
    ]:
        env = Env(img, rel, patches=patches)
        events = []
        env.bind(SLOT_READOPTS_CREATE, lambda m, r=ro_ret: (events.append("ro_create"), m.regs.__setitem__(X.RAX, r)))
        env.bind(SLOT_READOPTS_DESTROY, lambda m: events.append("ro_destroy"))

        def h_get_pinned(m: X.Machine, pret=pin_ret, em=err_msg):
            kptr, klen, errptr_out = m.regs[X.RDX], m.regs[X.RCX], m.regs[X.R8]
            events.append(f"get_pinned({m.memory.bytes_at(kptr, klen).hex()})")
            if em is not None:
                cstr = env.put_cstr(em)
                m.memory.put_bytes(errptr_out, struct.pack("<Q", cstr))
                m.regs[X.RAX] = 0
            else:
                m.regs[X.RAX] = pret

        env.bind(SLOT_GET_PINNED, h_get_pinned)
        out = env.alloc(0x40)
        db_obj = env.alloc(0x40)
        env.m.memory.put_bytes(db_obj + 0x30, struct.pack("<Q", 0xDB01))
        key_vec = env.put_rust_string(b"cA\x00\x01")
        env.m.run(VA_ROCKS_GET, {X.RDI: out, X.RSI: db_obj, X.RDX: key_vec})
        w0, w1, w2 = struct.unpack("<QQQ", env.m.memory.bytes_at(out, 24))
        if w0 == 0x8000000000000000 and w1 == 1:
            res = f"ok(Some({hex(w2)}))"
        elif w0 == 0x8000000000000000 and w1 == 0:
            res = "ok(None)"
        else:
            msg = env.m.memory.bytes_at(w1, w2).decode("utf-8", errors="replace")[:40]
            res = f"err({msg})"
        rows.append(("rocksdb_get_pinned", case, "ok", f"{res}|events={','.join(events)}|freed_c={len(env.freed_c)}", ""))

    # 7b. rocksdb_put_with_write_options (0x3d5eba0) & DBCommon::write (0x2a0e680)
    for fname, va in (("rocksdb_put_write", VA_ROCKS_PUT), ("rocksdb_dbcommon_write", VA_ROCKS_WRITE)):
        for case, wo_ret, err_msg in [
            ("ok", 0xC001, None),
            ("null_writeopts", 0, None),
            ("c_api_error", 0xC001, b"WriteBatch failed: disk full"),
        ]:
            env = Env(img, rel, patches=patches)
            events = []
            env.bind(SLOT_WRITEOPTS_CREATE, lambda m, r=wo_ret: (events.append("wo_create"), m.regs.__setitem__(X.RAX, r)))
            env.bind(SLOT_WRITEOPTS_DESTROY, lambda m: events.append("wo_destroy"))
            env.bind(SLOT_WRITEBATCH_DESTROY, lambda m: events.append("wb_destroy"))

            def h_write(m: X.Machine, em=err_msg):
                events.append("write")
                if em is not None:
                    cstr = env.put_cstr(em)
                    m.memory.put_bytes(m.regs[X.RCX], struct.pack("<Q", cstr))

            env.bind(SLOT_ROCKS_WRITE, h_write)
            out = env.alloc(0x40)
            db_arg = 0xDB01
            if va == VA_ROCKS_WRITE:
                db_box = env.alloc(0x40)
                env.m.memory.put_bytes(db_box + 0x30, struct.pack("<Q", 0xDB01))
                db_arg = db_box
            try:
                env.m.run(va, {X.RDI: out, X.RSI: db_arg, X.RDX: 0xBA7C})
                w0, w1, w2 = struct.unpack("<QQQ", env.m.memory.bytes_at(out, 24))
                if w0 == 0x8000000000000000:
                    res = "ok(niche=0x8000000000000000)"
                else:
                    msg = env.m.memory.bytes_at(w1, w2).decode("utf-8", errors="replace")[:40]
                    res = f"err({msg})"
                rows.append((fname, case, "ok", f"{res}|events={','.join(events)}|freed_c={len(env.freed_c)}", ""))
            except X.Panicked as exc:
                rows.append((fname, case, "panic", f"{exc}|events={','.join(events)}", ""))

    # 7c. Checkpoint::new (0x1697060)
    for case, ckpt_ret, err_msg in [
        ("ok", 0xCC01, None),
        ("null_object", 0, None),
        ("c_api_error", 0, b"Checkpoint error: db closed"),
    ]:
        env = Env(img, rel, patches=patches)

        def h_ckpt_new(m: X.Machine, cret=ckpt_ret, em=err_msg):
            if em is not None:
                cstr = env.put_cstr(em)
                m.memory.put_bytes(m.regs[X.RSI], struct.pack("<Q", cstr))
                m.regs[X.RAX] = 0
            else:
                m.regs[X.RAX] = cret

        env.bind(SLOT_CKPT_OBJ_CREATE, h_ckpt_new)
        out = env.alloc(0x40)
        db_obj = env.alloc(0x40)
        env.m.memory.put_bytes(db_obj + 0x30, struct.pack("<Q", 0xDB01))
        env.m.run(VA_CKPT_NEW, {X.RDI: out, X.RSI: db_obj})
        w0, w1, w2 = struct.unpack("<QQQ", env.m.memory.bytes_at(out, 24))
        if w0 == 0x8000000000000000:
            res = f"ok(ptr={hex(w1)})"
        else:
            msg = env.m.memory.bytes_at(w1, w2).decode("utf-8", errors="replace")
            res = f"err({msg})"
        rows.append(("rocksdb_checkpoint_new", case, "ok", f"{res}|freed_c={len(env.freed_c)}", ""))

    # 7d. Checkpoint::create_checkpoint (0x1696e00)
    for case, path_b, err_msg in [
        ("ok", b"/data/hl/checkpoint/42", None),
        ("c_api_error", b"/data/hl/checkpoint/42", b"Checkpoint exists"),
        ("nul_in_path", b"/data/hl/\x00bad", None),
    ]:
        env = Env(img, rel, patches=patches)
        called_path = []

        def h_cstr_from_vec(m: X.Machine):
            raw = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]) if m.regs[X.RDX] else b""
            if b"\x00" in raw:
                # Err(NulError) layout: cap=len(raw), ptr, len, pos (not 0x8000000000000000)
                buf = env.put_bytes(raw)
                m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQQ", len(raw), buf, len(raw), raw.index(b"\x00")))
            else:
                cptr = env.put_cstr(raw)
                m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 0x8000000000000000, cptr, len(raw) + 1))

        def h_ckpt_create(m: X.Machine, em=err_msg):
            called_path.append(env.read_cstr(m.regs[X.RSI]).decode("utf-8"))
            if em is not None:
                cstr = env.put_cstr(em)
                m.memory.put_bytes(m.regs[X.RCX], struct.pack("<Q", cstr))

        def h_fmt_nul_err(m: X.Machine):
            msg = b"Failed to convert path to CString: nul byte found"
            buf = env.put_bytes(msg)
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", len(msg), buf, len(msg)))

        env.bind(SLOT_CSTRING_FROM_VEC, h_cstr_from_vec)
        env.bind(SLOT_CKPT_CREATE, h_ckpt_create)
        env.bind(SLOT_FORMAT_INNER, h_fmt_nul_err)
        out = env.alloc(0x40)
        ckpt_obj = env.alloc(0x20)
        env.m.memory.put_bytes(ckpt_obj, struct.pack("<Q", 0xCC01))
        p_ptr = env.put_bytes(path_b)
        env.m.run(VA_CKPT_CREATE, {X.RDI: out, X.RSI: ckpt_obj, X.RDX: p_ptr, X.RCX: len(path_b)})
        w0, w1, w2 = struct.unpack("<QQQ", env.m.memory.bytes_at(out, 24))
        if w0 == 0x8000000000000000:
            res = f"ok(path={called_path[0]})"
        else:
            msg = env.m.memory.bytes_at(w1, w2).decode("utf-8", errors="replace")[:50]
            res = f"err({msg})"
        rows.append(("rocksdb_checkpoint_create", case, "ok", f"{res}|freed_c={len(env.freed_c)}", ""))

    # 7e. DBCommon::property_value (0x16971b0)
    for case, prop_name, prop_ret in [
        ("found", b"rocksdb.estimate-live-data-size", b"1048576"),
        ("not_found", b"rocksdb.unknown-prop", None),
    ]:
        env = Env(img, rel, patches=patches)
        queried = []

        def h_cstring_new(m: X.Machine):
            raw = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]) if m.regs[X.RDX] else b""
            cptr = env.put_cstr(raw)
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 0x8000000000000000, cptr, len(raw) + 1))

        def h_prop_ffi(m: X.Machine, pret=prop_ret):
            queried.append(env.read_cstr(m.regs[X.RSI]).decode("utf-8"))
            if pret is not None:
                m.regs[X.RAX] = env.put_cstr(pret)
            else:
                m.regs[X.RAX] = 0

        def h_str_from_utf8(m: X.Machine):
            # sret in rdi: [rdi+0]=0 (Ok), [rdi+8]=ptr (rsi), [rdi+16]=len (rdx)
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 0, m.regs[X.RSI], m.regs[X.RDX]))

        env.bind(SLOT_CSTRING_NEW, h_cstring_new)
        env.bind(SLOT_PROP_VALUE_FFI, h_prop_ffi)
        env.bind(SLOT_STR_FROM_UTF8, h_str_from_utf8)
        out = env.alloc(0x40)
        db_obj = env.alloc(0x40)
        env.m.memory.put_bytes(db_obj + 0x30, struct.pack("<Q", 0xDB01))
        db_ref = env.alloc(16)
        env.m.memory.put_bytes(db_ref, struct.pack("<Q", db_obj))
        nptr = env.put_bytes(prop_name)
        env.m.run(VA_PROP_VALUE, {X.RDI: out, X.RSI: nptr, X.RDX: len(prop_name), X.RCX: db_ref})
        w0, w1, w2, w3 = struct.unpack("<QQQQ", env.m.memory.bytes_at(out, 32))
        if w0 == 0 and w1 == 0x8000000000000000:
            res = "ok(None)"
        elif w0 == 0 and w3 > 0:
            val = env.m.memory.bytes_at(w2, w3).decode("utf-8")
            res = f"ok(Some({val}))"
        else:
            res = f"err(tag={w0})"
        rows.append(("rocksdb_property_value", case, "ok", f"{res}|prop={queried[0]}|freed_c={len(env.freed_c)}", ""))

    return rows


# --- 8. Dec 11 named path helpers (0x16928b0, 0x16929b0, 0x1692ab0) ---
def run_path_helpers(img: X.Image, rel: dict[int, int], patches=None) -> list[tuple]:
    rows = []
    for name, va in (("db_hub_evm_fast_dir", VA_EVM_FAST_DIR), ("db_hub_evm_slow_dir", VA_EVM_SLOW_DIR)):
        for home_dir in (b"/home/hl", b"/data/node115"):
            env = Env(img, rel, patches=patches)
            install_format_inner_template_hook(env)
            cfg = env.alloc(0x80)
            # STATIC_CONFIG: [cfg+0x50]=0 (initialized), [cfg+0x18]=home_dir String (cap, ptr, len)
            hbuf = env.put_bytes(home_dir)
            env.m.memory.put_bytes(cfg + 0x18, struct.pack("<QQQ", len(home_dir), hbuf, len(home_dir)))
            env.m.memory.statics[SLOT_STATIC_CONFIG] = cfg
            out = env.alloc(32)
            env.m.run(va, {X.RDI: out})
            path_out = env.read_rust_string(out).decode("utf-8")
            rows.append((name, home_dir.decode(), "ok", path_out, ""))

    for base_dir, height in [
        (b"/data/hl/db_home", 0),
        (b"/data/hl/db_home", 1),
        (b"/data/hl/db_home", 42),
        (b"/data/hl/db_home", 987654321),
        (b"/data/hl/db_home", 18446744073709551615),
    ]:
        env = Env(img, rel, patches=patches)
        install_format_inner_template_hook(env)
        env.m.memory.statics[SLOT_U64_DISPLAY] = 0x1689420
        base_str = env.put_rust_string(base_dir)
        out = env.alloc(32)
        env.m.run(VA_CKPT_DIR_HEIGHT, {X.RDI: out, X.RSI: base_str, X.RDX: height})
        path_out = env.read_rust_string(out).decode("utf-8")
        rows.append(("db_home_ckpt_dir_for_height", f"{base_dir.decode()},{height}", "ok", path_out, ""))

    return rows


def generate(patches=None) -> str:
    blob = X.BINARY.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == TARGET_SHA256
    img = X.Image(blob)
    rd = img.named[".rela.dyn"]
    rel = {}
    for i in range(0, rd["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, rd["offset"] + i)
        if (ri & 0xFFFFFFFF) == 8:
            rel[ro] = ra

    all_rows: list[tuple] = []
    all_rows.extend(run_indexed_artifact(img, rel, patches))
    all_rows.extend(run_db_write_error_fmt(img, rel, patches))
    all_rows.extend(run_owned_db_dir_guard(img, rel, patches))
    all_rows.extend(run_db_home_bundle_guards(img, rel, patches))
    all_rows.extend(run_db_hub_shard_routers(img, rel, patches))
    all_rows.extend(run_rocksdb_open_profiles(img, rel, patches))
    all_rows.extend(run_rocksdb_ffi_ops(img, rel, patches))
    all_rows.extend(run_path_helpers(img, rel, patches))

    lines = ["function\tinput\tstatus\tresult\tnotes"]
    for row in all_rows:
        lines.append("\t".join(row))
    return "\n".join(lines) + "\n"


def run_binary_corruption_controls(img: X.Image, rel: dict[int, int], baseline_tsv: str) -> list[str]:
    """Mutate real #115 instruction/data bytes in-memory and prove emulated vectors diverge."""
    controls = [
        ("indexed_artifact_tag_patch", run_indexed_artifact, {0x15004D4: 9}),
        ("owned_db_checkpoint_tail_patch", run_owned_db_dir_guard, {0x1696232: 0x6F}),
        ("db_hub_live_shard0_mask_patch", run_db_hub_shard_routers, {0x3D4C7E6: 0xFE}),
        ("rocks_open_evm_block_size_patch", run_rocksdb_open_profiles, {0x45247F4: 0x80}),
        ("rocks_open_core_block_size_patch", run_rocksdb_open_profiles, {0x57C66C8: 0x40}),
        ("checkpoint_new_err_tail_patch", run_rocksdb_ffi_ops, {0x1697149: 0x58}),
    ]
    rejected = []
    for name, fn, patch in controls:
        base_rows = fn(img, rel, patches=None)
        mut_rows = fn(img, rel, patches=patch)
        if base_rows == mut_rows:
            raise AssertionError(f"Binary corruption control {name} did NOT alter emulated output!")
        rejected.append(name)
    return rejected


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    out = generate()
    n = len(out.strip().splitlines()) - 1
    if args.write:
        OUT.write_text(out)
        print(f"WROTE {n} emulated #115 storage vectors to {OUT.relative_to(ROOT)}")
        return 0

    committed = OUT.read_text()
    if committed != out:
        raise SystemExit("MISMATCH: live emulated #115 storage vectors differ from vectors.tsv")

    ctrl_msg = ""
    if args.self_test:
        blob = X.BINARY.read_bytes()
        img = X.Image(blob)
        rd = img.named[".rela.dyn"]
        rel = {
            ro: ra
            for ro, ri, ra in (struct.unpack_from("<QQq", blob, rd["offset"] + i) for i in range(0, rd["size"], 24))
            if (ri & 0xFFFFFFFF) == 8
        }
        rejected = run_binary_corruption_controls(img, rel, out)
        ctrl_msg = f"; {len(rejected)}/6 binary corruption controls rejected"

    print(f"OK: {n} emulated #115 storage vectors match across 16 #115 functions{ctrl_msg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
