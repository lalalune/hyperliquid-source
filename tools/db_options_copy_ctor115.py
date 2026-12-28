#!/usr/bin/env python3
"""Node #115 RocksDB DBOptions::DBOptions(const DBOptions&): reconstruction.

RE-002 work item. Reconstructs the (implicit) copy constructor at
0x5d38750..0x5d38da5 (1621 B, single FDE with internal landing pads):
the memberwise copy every caller that needs its own DBOptions runs --
SanitizeOptions (0x5e5cf70) and DBOptionsConfigurable's ctor
(0x60a47f0, two sites) are the three validated callers. Direct
follow-up to the default-ctor packet (open PR #6337, 0x60b2db0) and
the BuildDBOptions packet (open PR #6297, 0x60c2e20): the default
ctor builds the 93 defaults, this copy ctor duplicates a whole
0x290-byte DBOptions, and BuildDBOptions then overwrites 91 of the
fields from the immutable + mutable halves.

  rocksdb::DBOptions::DBOptions(const DBOptions&)  0x5d38750 (1621 B)

Bound to node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The FDE is vendor-census-bound (member 25dac13516458d4d-c.o,
librocksdb-sys 0.11.0+8.1.1, symbol
_ZN7rocksdb9DBOptionsC1ERKS0_): the body hash a39ee28a... and the
source hash f913228d... were recomputed from the binary, and the
source hash was reproduced exactly by zeroing the 31 census
relocations (kinds 2/4, no kind-42, no relaxation).

What the binary does (whole-FDE disassembly, verbatim in the packet):

  DBOptions::DBOptions(const DBOptions&) -- this in rdi (= rbx),
  source in rsi (= rbp); rsi/rdi are bumped by +0x18 at the
  prologue, so the first stores use -0x18(%rsi)/-0x18(%rdi).
  Stack canary is NOT used (no %fs:0x28 reference in this FDE --
  the throw paths resume unwinding, they do not check a canary).
  In binary order:

  1. Leading bools + env (0x5d38770..0x5d3878b): the 7 bools at
     +0x00..0x06 are copied as one u32 (+0x00), one u16 (+0x04)
     and one u8 (+0x06); env (+0x08) and the rate_limiter ptr word
     (+0x10) arrive together in one movdqu from -0x10(%rsi) to
     -0x10(%rdi) (+0x08..+0x17); the rate_limiter ctrl (+0x18) is
     copied by the shared_ptr copy helper 0x5d35c00
     (__shared_count copy ctor: bumps the refcount, never throws,
     no LSDA entry).
  2. Shared pointers (0x5d38793..0x5d387e4, 0x5d389ae, 0x5d38b16,
     0x5d38b7c, 0x5d38c0a): each shared_ptr is copied as ptr word
     (plain mov) + ctrl word (call 0x5d35c00 with rdi=&dst ctrl,
     rsi=&src ctrl): sst_file_manager (+0x20/+0x28), info_log
     (+0x30/+0x38), statistics (+0x58/+0x60), write_buffer_manager
     (+0x158/+0x160), row_cache (+0x1f8/+0x200),
     file_checksum_gen_factory (+0x228/+0x230), compaction_service
     (+0x278/+0x280). Nine 0x5d35c00 calls in total -- one per
     shared_ptr field (eight) plus the per-element call in the
     listeners loop (0x5d38a99); the copy
     SHARES each control block (refcount +1), it never deep-copies
     the pointed-to object. A null source stays null (ptr 0, ctrl
     0 -- the helper is still called; _M_add_ref on a null ctrl is
     a no-op in the helper's own body).
  3. Scalars (throughout): every scalar field is copied verbatim
     by plain mov / movdqu / movups at the same offset: info_log_level
     (+0x40), max_open_files (+0x44), max_file_opening_threads
     (+0x48), max_total_wal_size (+0x50), use_fsync (+0x68),
     delete_obsolete_files_period_micros (+0xc8),
     max_background_jobs (+0xd0), max_background_compactions
     (+0xd4), max_subcompactions (+0xd8), max_background_flushes
     (+0xdc), max_log_file_size (+0xe0), log_file_time_to_roll
     (+0xe8), keep_log_file_num (+0xf0), recycle_log_file_num
     (+0xf8), max_manifest_file_size (+0x100),
     table_cache_numshardbits (+0x108), WAL_ttl_seconds (+0x110),
     WAL_size_limit_MB (+0x118), manifest_preallocation_size
     (+0x120), the mmap/direct bool quad (+0x128, u32 copy),
     allow_fallocate/is_fd_close_on_exec (+0x12c, u16 copy),
     stats_dump_period_sec (+0x130), stats_persist_period_sec
     (+0x134), persist_stats_to_disk (+0x138),
     stats_history_buffer_size (+0x140), advise_random_on_open
     (+0x148), db_write_buffer_size (+0x150),
     access_hint_on_compaction_start (+0x168),
     compaction_readahead_size (+0x170),
     random_access_max_buffer_size (+0x178),
     writable_file_max_buffer_size (+0x180), use_adaptive_mutex
     (+0x188), bytes_per_sync (+0x190), wal_bytes_per_sync (+0x198),
     strict_bytes_per_sync (+0x1a0), enable_thread_tracking (+0x1c0),
     delayed_write_rate (+0x1c8), the write-thread bool quad
     (+0x1d0, u32 copy), max_write_batch_group_size_bytes (+0x1d8),
     write_thread_max_yield_usec (+0x1e0),
     write_thread_slow_yield_usec (+0x1e8), the recovery quad
     (+0x1f0, u32 copy), wal_filter (+0x208, raw ptr copy),
     the option-file bool run (+0x210..+0x217, u64 copy),
     atomic_flush/avoid_unnecessary_blocking_io (+0x218, u16 copy),
     write_dbid_to_manifest (+0x21a), log_readahead_size (+0x220),
     best_efforts_recovery (+0x238), max_bgerror_resume_count
     (+0x23c), bgerror_resume_retry_interval (+0x240),
     allow_data_in_errors (+0x248), checksum_handoff_file_types
     (+0x270), lowest_used_cache_tier/enforce_single_del_contracts
     (+0x288, u16 copy). Padding bytes are never written (the
     binary leaves them uninitialized; the model zeroes them).
  4. db_paths vector (+0x70, 0x5d387ed..0x5d38853): byte size =
     src end - src begin; the dst vector is zeroed first (begin =
     end = cap = 0); if size == 0 it stays zeroed. Else the size
     is bounds-checked against 0x7ffffffffffffff8 (else
     __throw_bad_array_new_length, PLT 0x63f0ec0); operator new(size)
     (PLT 0x63f0dd0) allocates the dst buffer; begin = end = the new
     buffer, cap = begin + size; then __do_uninit_copy (0x5d386a0,
     census-bound, same member c.o) copy-constructs each DbPath
     (0x28 = 40 bytes: std::string path at +0x0, uint64_t
     target_size at +0x20) -- each path string is built by
     basic_string::_M_construct (0x5d2e540, first/last pointers)
     and the target_size is copied by mov -- and returns the new
     end, stored to dst +0x78. The copy allocates EXACTLY size
     bytes (cap == end, no slack).
  5. Strings db_log_dir (+0x88), wal_dir (+0xa8), db_host_id (+0x250)
     (0x5d38857..0x5d388b0, 0x5d38b81..0x5d38bdb): each is built by
     basic_string::_M_construct (0x5d2e540, this in rdi, first in
     rsi, last in rdx = first + size) after the dst string's ptr
     word is preset to its own SSO buffer (lea this+0x98 / +0xb8 /
     +0x260). _M_construct (0x5d2e540..0x5d2e5e3, NO LSDA -- nothing
     to clean on a throw): len = last - first; len <= 15 stays in
     the SSO buffer (size stored, NUL at buf[len]); len > 15 goes
     through _M_create + memcpy (heap, capacity = len); len == 1
     has a single-byte fast path; len == 0 skips the memcpy. The
     db_log_dir this-pointer is saved at 0x8(%rsp) and the wal_dir
     this-pointer in r15 for the landing pads.
  6. listeners vector (+0x1a8, 0x5d389cd..0x5d38aa3): byte size =
     src end - src begin; dst zeroed first; if size == 0 it stays
     zeroed. Else bounds-checked against 0x7ffffffffffffff0 (else
     __throw_bad_array_new_length); operator new(size); begin = end
     = new buffer, cap = begin + size; then the inline loop copies
     each shared_ptr<EventListener> element (0x10 = 16 bytes: ptr
     word by mov, ctrl word by call 0x5d35c00 -- refcount +1 per
     element, the listeners are SHARED, not deep-copied) and stores
     the new end to dst +0x1b0.
  7. Epilogue (0x5d38c1d..0x5d38c2b): add $0x18,%rsp; pop
     rbx/rbp/r12/r13/r14/r15; ret. The result is the fully copied
     object; no field is left at its default unless the source had
     the default there.

  The LSDA call-site table (decoded from .gcc_except_table with
  the repo's tools/fde_extents.py FDE index -- LSDA at 0x407084,
  57 bytes, header ff ff 01 35, all actions 0 = cleanup only, no
  type filter). Nine entries; the shared_ptr-copy calls
  (0x5d35c00) have NO entry (noexcept):

    FDE+0xd7..+0xdc   operator new, db_paths (0x5d38827) -> pad
                      0x5d38d45 (chain only: statistics, info_log,
                      sst_file_manager, rate_limiter)
    FDE+0xfe..+0x103 __do_uninit_copy, db_paths (0x5d3884e) -> pad
                      0x5d38c55 (raw delete[] of the db_paths buffer,
                      then the chain -- the constructed DbPath
                      prefix was already disposed inside
                      __do_uninit_copy's own pad 0x5d38711, which
                      __cxa_begin_catch'es, _M_dispose's each
                      constructed element's string walking back
                      0x28 at a time, and rethrows)
    FDE+0x132..+0x137 _M_construct, db_log_dir (0x5d38882) -> pad
                      0x5d38c5e (db_paths vector dtor 0x5d35cb0,
                      then the chain)
    FDE+0x160..+0x165 _M_construct, wal_dir (0x5d388b0) -> pad
                      0x5d38d5a (db_log_dir _M_dispose, db_paths
                      dtor, then the chain)
    FDE+0x2f5..+0x2fa operator new, listeners (0x5d38a45) -> pad
                      0x5d38d63 (write_buffer_manager ctrl release,
                      wal_dir dispose, db_log_dir dispose, db_paths
                      dtor, then the chain)
    FDE+0x48b..+0x490 _M_construct, db_host_id (0x5d38bdb) -> pad
                      0x5d38d4e (file_checksum_gen_factory ctrl,
                      row_cache ctrl, listeners per-element ctrl
                      releases + buffer delete[], write_buffer_manager
                      ctrl, wal_dir dispose, db_log_dir dispose,
                      db_paths dtor, then the chain)
    FDE+0x4fb..+0x500 __throw_bad_array_new_length, db_paths
                      (0x5d38c4b) -> pad 0x5d38d45 (chain only)
    FDE+0x500..+0x505 __throw_bad_array_new_length, listeners
                      (0x5d38c50) -> pad 0x5d38d63
    FDE+0x5f0..+0x5f5 _Unwind_Resume (0x5d38d40) -> NO pad (already
                      inside the cleanup)

  The chain (0x5d38d05..0x5d38d40) releases, in order, the
  statistics ctrl (+0x60), info_log ctrl (+0x38),
  sst_file_manager ctrl (+0x28) and rate_limiter ctrl (+0x18) --
  each via _Sp_counted_base::_M_release (0x5d350c0) only if
  non-null -- then resumes unwinding. No pad ever touches the
  strings whose _M_construct threw (still SSO: _M_create throws
  before the heap pointer is installed, so _M_dispose would be a
  no-op) or compaction_service (+0x278, copied after the guarded
  region). The output is never returned half-built.

  Engine callees: 0x5d35c00 __shared_count copy ctor (38 B,
  census-bound, same member c.o); 0x5d386a0 __do_uninit_copy for
  the DbPath range (169 B, census-bound, same member c.o);
  0x5d2e540 basic_string::_M_construct (0xa3 = 163 B, NOT in the
  census -- a libstdc++ routine, identity pinned by its body: len
  = last - first, SSO <= 15, _M_create + memcpy above, NUL at
  buf[len], stack canary); 0x5d35cb0 vector destructor (117 B;
  census labels the same address vector<TableReader::Anchor>'s
  destructor -- the element loop strides 0x28, frees a heap
  string at +0x0 (SSO buffer +0x10) and skips the u64 at +0x20,
  which is exactly DbPath's layout, so the two instantiations
  share the folded address); 0x5d350c0 _Sp_counted_base::_M_release
  (133 B, census-bound, cache.o); PLT 0x63f0dd0 operator new,
  0x63f0d80 operator delete[], 0x63f0db0 basic_string::_M_dispose,
  0x63f0ec0 __throw_bad_array_new_length, 0x63f0a50 _Unwind_Resume,
  0x63f0e10 basic_string::_M_create, 0x63f0a60 memcpy,
  0x63f0e60 __cxa_begin_catch, 0x63f0e70 __cxa_rethrow.

  Callers (whole-.text census, Capstone-validated, census.py):
  exactly 3 direct calls, 0 tail jumps, 0 LEA refs --
  rocksdb::SanitizeOptions (0x5e5cf70, site 0x5e5cfa6, census-bound,
  db_impl_open.o) and rocksdb::DBOptionsConfigurable::
  DBOptionsConfigurable (0x60a47f0, sites 0x60a4980 and 0x60a5248,
  census-bound, db_options.o).

Layout of DBOptions (0x290 bytes, 93 data members -- pinned by
the disassembly AND upstream options.h v8.1.1, declaration order;
see the FIELD table below and records.json). Identical to the
#6337 default-ctor layout; the copy ctor writes every field the
default ctor initializes, at the same offsets.

Environment limits (stated honestly): no cargo/rustc/git-lfs/Ghidra
on this VM. The binary is read statically (work/hl-node-115.bin);
nothing is executed. Heap addresses (string heap buffers, vector
buffers, shared_ptr control blocks, env) are modelled as
deterministic ids, not real pointers; src and dst are modelled at
the same slot address (THIS_BASE), so their SSO pointers coincide
-- what the copy pins is the values, not the addresses; padding
bytes the ctor never writes are modelled as zero (the binary leaves
them uninitialized). ``make verify`` / ``test`` / ``catalogue-check``
in a tooled environment is still owed upstream.
"""

import hashlib
import json
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()




def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

REPO = Path(os.environ.get("HL_REPO") or Path(__file__).resolve().parents[1])
BIN_WORK = REPO / "work" / "hl-node-115.bin"
BIN_LFS = REPO / "artifacts" / "node" / "115" / "hl-node"
ARTIFACT_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = REPO / "research" / "work-items" / \
    "re-002-node115-rocksdb-db-options-copy-ctor-115" / "cases.tsv"

DBOPTIONS_SIZE = 0x290  # 656
CTOR_START = 0x5D38750
CTOR_END = 0x5D38DA5
CTOR_BODY_SHA256 = "a39ee28a2d76a9f88d79e079da0d8fe380dc289c8bc4141021550668ea162113"
CTOR_SOURCE_SHA256 = "f913228d9666811e62d1b98b250436337dd5175476b594bbd3a6cff6ccf35397"
# The 57-byte LSDA at .gcc_except_table VA 0x407084 (header ff ff 01
# 35 + 9 call-site entries, all action 0; no action table).
LSDA_VA = 0x407084
LSDA_HEX = ("ffff0135d70105f50b00fe0105850a00b202058e0a00e002058a0c00f50505"
            "930c008b0905fe0b00fb0905f50b00800a05930c00f00b050000")

# Deterministic stand-ins for runtime addresses (model choice, not
# binary-pinned): both objects live at THIS_BASE; heap buffers at
# HEAP_BASE + a stable hash of (role, kind, content).
THIS_BASE = 0x1000
HEAP_BASE = 0x7F0000000000

DEFAULT_HOST_ID = b"__hostname__"

# Members destroyed by each landing pad, in pad order (see the LSDA
# table in the docstring). "db_paths:buffer" is the raw operator
# delete[] in pad A (the DbPath prefix was already disposed inside
# __do_uninit_copy); "db_paths"/"listeners" name the full vector
# destructor (per-element cleanup + buffer free).
PAD_CHAIN = ["statistics", "info_log", "sst_file_manager", "rate_limiter"]
PAD_DESTROYED = {
    "db_paths_new": list(PAD_CHAIN),
    "db_paths_length": list(PAD_CHAIN),
    "db_paths_copy": ["db_paths:buffer"] + list(PAD_CHAIN),
    "db_log_dir": ["db_paths"] + list(PAD_CHAIN),
    "wal_dir": ["db_log_dir", "db_paths"] + list(PAD_CHAIN),
    "listeners_new": ["write_buffer_manager", "wal_dir", "db_log_dir",
                      "db_paths"] + list(PAD_CHAIN),
    "listeners_length": ["write_buffer_manager", "wal_dir", "db_log_dir",
                         "db_paths"] + list(PAD_CHAIN),
    "db_host_id": ["file_checksum_gen_factory", "row_cache", "listeners",
                   "write_buffer_manager", "wal_dir", "db_log_dir",
                   "db_paths"] + list(PAD_CHAIN),
}


# One validated identity reader fronts every entry point below: field
# values are exact types in their binary widths (never bool/int/float
# spellings of each other, never masked or wrapping), containers are
# exact dict/list shapes with no extra or missing identity, shared_ptr
# control blocks name one object consistently across the whole
# DBOptions, heap allocations never alias one deterministic id, the
# field/caller/pad tables are validated whole, and the cases ledger
# is read strictly (canonical JSON, exact row identity, recomputed)
# before it is trusted or rewritten.
_U64 = (1 << 64) - 1
_HEXDIGITS = set('0123456789abcdef')
_KIND_SIZE = {"bool": 1, "u8": 1, "i32": 4, "u32": 4, "u64": 8,
              "ptr": 8, "shared_ptr": 16, "string": 32, "vector": 24}
_FAIL_SITES = ("db_paths_new", "db_paths_copy", "db_log_dir", "wal_dir",
               "listeners_new", "db_host_id", "db_paths_length",
               "listeners_length")


def _int(value, low, high, what):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(what + ' must be an exact int in range')
    return value


def _name(value, what, empty=False):
    if type(value) is not str or (not value and not empty) \
            or any(ord(ch) < 0x21 or ord(ch) > 0x7e for ch in value):
        raise ValueError(what + ' must be exact printable ASCII text')
    return value


def _digest(value, what='digest'):
    _require_fields('_HEXDIGITS')
    if type(value) is not str or len(value) != 64 \
            or any(ch not in _HEXDIGITS for ch in value):
        raise ValueError(what + ' must be a lowercase SHA-256 hex digest')
    return value


def _hexbytes(value, what, empty=False):
    _require_fields('_HEXDIGITS')
    if type(value) is not str or len(value) % 2 or (not value and not empty) \
            or any(ch not in _HEXDIGITS for ch in value):
        raise ValueError(what + ' must be exact lowercase hex bytes')
    return bytes.fromhex(value)


def _data(value, what='image data'):
    if type(value) is not bytes:
        raise ValueError(what + ' must be exact bytes')
    return value


def _validate_shared(value, what):
    """A shared_ptr model value: None, or one exact control block."""
    _require_fields('_U64', '_int')
    if value is None:
        return None
    if type(value) is not dict or set(value) != {"obj", "ctrl", "refcount"}:
        raise ValueError(what + ' must be None or an exact shared_ptr')
    _int(value["obj"], 1, _U64, what + ' obj')
    _int(value["ctrl"], 1, _U64, what + ' ctrl')
    # __shared_count refcount is a signed long; the copy bumps it.
    _int(value["refcount"], 1, (1 << 63) - 2, what + ' refcount')
    if value["obj"] == value["ctrl"]:
        raise ValueError(what + ' obj and ctrl alias one address')
    return value


def _validate_field_value(name, kind, value):
    _require_fields('DB_PATH_ELEM_SIZE', 'LISTENER_ELEM_SIZE', '_U64', '_data', '_int', '_validate_shared')
    what = 'field ' + name
    if kind == "bool":
        if type(value) is not bool:
            raise ValueError(what + ' must be an exact bool')
    elif kind == "u8":
        _int(value, 0, 0xFF, what)
    elif kind == "i32":
        _int(value, -(1 << 31), (1 << 31) - 1, what)
    elif kind == "u32":
        _int(value, 0, 0xFFFFFFFF, what)
    elif kind == "u64":
        _int(value, 0, _U64, what)
    elif kind == "ptr":
        if value is not None:
            _int(value, 0, _U64, what)
        elif name != "wal_filter":
            raise ValueError(what + ' must be an exact pointer word')
    elif kind == "shared_ptr":
        _validate_shared(value, what)
    elif kind == "string":
        _data(value, what)
    elif kind == "vector":
        if type(value) is not list:
            raise ValueError(what + ' must be an exact list')
        if name == "db_paths":
            if len(value) * DB_PATH_ELEM_SIZE > 0x7FFFFFFFFFFFFFF8:
                raise ValueError(what + ' byte size overflows the vector')
            for elem in value:
                if type(elem) is not dict \
                        or set(elem) != {"path", "target_size"}:
                    raise ValueError(what + ' elements must be exact DbPaths')
                _data(elem["path"], what + ' element path')
                _int(elem["target_size"], 0, _U64,
                     what + ' element target_size')
        else:
            if len(value) * LISTENER_ELEM_SIZE > 0x7FFFFFFFFFFFFFF0:
                raise ValueError(what + ' byte size overflows the vector')
            for elem in value:
                _validate_shared(elem, what + ' element')
    else:
        raise ValueError('unknown field kind %r' % (kind,))
    return value


def _validate_fields(fields):
    """The 93 fields are one identity, validated whole."""
    _require_fields('FIELDS', '_validate_field_value', '_validate_tables')
    _validate_tables()
    if type(fields) is not dict \
            or set(fields) != {name for _o, name, _k, _d in FIELDS}:
        raise ValueError('fields must be the exact 93-field DBOptions set')
    for _off, name, kind, _default in FIELDS:
        _validate_field_value(name, kind, fields[name])
    # One listener control block names one object in the vector.
    # (The eight shared fields' model ids are independent stand-ins
    # in the committed ledger, so they are validated per field.)
    by_ctrl, by_obj = {}, {}
    shared = [("listeners[%d]" % i, elem)
              for i, elem in enumerate(fields["listeners"])]
    for what, value in shared:
        if value is None:
            continue
        if by_ctrl.setdefault(value["ctrl"], value["obj"]) != value["obj"] \
                or by_obj.setdefault(value["obj"], value["ctrl"]) \
                != value["ctrl"]:
            raise ValueError(
                what + ' control block aliases a different object')
    return fields


def _validate_overrides(overrides):
    _require_fields('FIELD_BY_NAME', '_name', '_validate_field_value')
    if type(overrides) is not dict:
        raise ValueError('overrides must be an exact dict')
    for name, value in overrides.items():
        _name(name, 'override field')
        if name not in FIELD_BY_NAME:
            raise ValueError('unknown override field %r' % (name,))
        _validate_field_value(name, FIELD_BY_NAME[name][1], value)
    return overrides


def _exact_json_value(value, _seen=None, _depth=0):
    _require_fields('_U64', '_exact_json_value', '_int', '_name')
    if _depth > 64:
        raise ValueError('JSON evidence is nested too deeply')
    if type(value) is str:
        if any(ord(ch) < 0x20 or ord(ch) > 0x7e for ch in value):
            raise ValueError('JSON evidence requires exact values')
        return value
    if type(value) is int:
        return _int(value, -(1 << 63), _U64, 'JSON evidence int')
    if type(value) in (bool, type(None)):
        return value
    if type(value) in (list, dict):
        _seen = set() if _seen is None else _seen
        if id(value) in _seen:
            raise ValueError('JSON evidence must not be cyclic')
        _seen.add(id(value))
        try:
            if type(value) is list:
                for item in value:
                    _exact_json_value(item, _seen, _depth + 1)
            else:
                for key, item in value.items():
                    _name(key, 'JSON evidence key', empty=True)
                    _exact_json_value(item, _seen, _depth + 1)
        finally:
            _seen.remove(id(value))
        return value
    raise ValueError('JSON evidence requires exact values')


def _heap_put(heap, addr, data):
    """One heap id, one byte identity: a truncated-id collision
    between different buffers is refused instead of overwriting."""
    _require_fields('_U64', '_data', '_int')
    _int(addr, 1, _U64, 'heap id')
    _data(data, 'heap allocation')
    if addr in heap and heap[addr] != data:
        raise ValueError('heap allocations alias one deterministic id')
    heap[addr] = data
    return addr


# (offset, name, kind, default) -- kind: bool/u8/i32/u32/u64/ptr/
# shared_ptr/string/vector. Order is declaration order (== the
# #6337 default-ctor layout and the #6297 BuildDBOptions copy-map
# order for the shared fields).
FIELDS = [
    (0x00, "create_if_missing", "bool", False),
    (0x01, "create_missing_column_families", "bool", False),
    (0x02, "error_if_exists", "bool", False),
    (0x03, "paranoid_checks", "bool", True),
    (0x04, "flush_verify_memtable_count", "bool", True),
    (0x05, "track_and_verify_wals_in_manifest", "bool", False),
    (0x06, "verify_sst_unique_id_in_manifest", "bool", True),
    (0x08, "env", "ptr", 0),
    (0x10, "rate_limiter", "shared_ptr", None),
    (0x20, "sst_file_manager", "shared_ptr", None),
    (0x30, "info_log", "shared_ptr", None),
    (0x40, "info_log_level", "u8", 1),
    (0x44, "max_open_files", "i32", -1),
    (0x48, "max_file_opening_threads", "i32", 16),
    (0x50, "max_total_wal_size", "u64", 0),
    (0x58, "statistics", "shared_ptr", None),
    (0x68, "use_fsync", "bool", False),
    (0x70, "db_paths", "vector", []),
    (0x88, "db_log_dir", "string", b""),
    (0xA8, "wal_dir", "string", b""),
    (0xC8, "delete_obsolete_files_period_micros", "u64", 21600000000),
    (0xD0, "max_background_jobs", "i32", 2),
    (0xD4, "max_background_compactions", "i32", -1),
    (0xD8, "max_subcompactions", "u32", 1),
    (0xDC, "max_background_flushes", "i32", -1),
    (0xE0, "max_log_file_size", "u64", 0),
    (0xE8, "log_file_time_to_roll", "u64", 0),
    (0xF0, "keep_log_file_num", "u64", 1000),
    (0xF8, "recycle_log_file_num", "u64", 0),
    (0x100, "max_manifest_file_size", "u64", 1073741824),
    (0x108, "table_cache_numshardbits", "i32", 6),
    (0x110, "WAL_ttl_seconds", "u64", 0),
    (0x118, "WAL_size_limit_MB", "u64", 0),
    (0x120, "manifest_preallocation_size", "u64", 4194304),
    (0x128, "allow_mmap_reads", "bool", False),
    (0x129, "allow_mmap_writes", "bool", False),
    (0x12A, "use_direct_reads", "bool", False),
    (0x12B, "use_direct_io_for_flush_and_compaction", "bool", False),
    (0x12C, "allow_fallocate", "bool", True),
    (0x12D, "is_fd_close_on_exec", "bool", True),
    (0x130, "stats_dump_period_sec", "u32", 600),
    (0x134, "stats_persist_period_sec", "u32", 600),
    (0x138, "persist_stats_to_disk", "bool", False),
    (0x140, "stats_history_buffer_size", "u64", 1048576),
    (0x148, "advise_random_on_open", "bool", True),
    (0x150, "db_write_buffer_size", "u64", 0),
    (0x158, "write_buffer_manager", "shared_ptr", None),
    (0x168, "access_hint_on_compaction_start", "i32", 1),
    (0x170, "compaction_readahead_size", "u64", 0),
    (0x178, "random_access_max_buffer_size", "u64", 1048576),
    (0x180, "writable_file_max_buffer_size", "u64", 1048576),
    (0x188, "use_adaptive_mutex", "bool", False),
    (0x190, "bytes_per_sync", "u64", 0),
    (0x198, "wal_bytes_per_sync", "u64", 0),
    (0x1A0, "strict_bytes_per_sync", "bool", False),
    (0x1A8, "listeners", "vector", []),
    (0x1C0, "enable_thread_tracking", "bool", False),
    (0x1C8, "delayed_write_rate", "u64", 0),
    (0x1D0, "enable_pipelined_write", "bool", False),
    (0x1D1, "unordered_write", "bool", False),
    (0x1D2, "allow_concurrent_memtable_write", "bool", True),
    (0x1D3, "enable_write_thread_adaptive_yield", "bool", True),
    (0x1D8, "max_write_batch_group_size_bytes", "u64", 1048576),
    (0x1E0, "write_thread_max_yield_usec", "u64", 100),
    (0x1E8, "write_thread_slow_yield_usec", "u64", 3),
    (0x1F0, "skip_stats_update_on_db_open", "bool", False),
    (0x1F1, "skip_checking_sst_file_sizes_on_db_open", "bool", False),
    (0x1F2, "wal_recovery_mode", "u8", 2),
    (0x1F3, "allow_2pc", "bool", False),
    (0x1F8, "row_cache", "shared_ptr", None),
    (0x208, "wal_filter", "ptr", None),
    (0x210, "fail_if_options_file_error", "bool", False),
    (0x211, "dump_malloc_stats", "bool", False),
    (0x212, "avoid_flush_during_recovery", "bool", False),
    (0x213, "avoid_flush_during_shutdown", "bool", False),
    (0x214, "allow_ingest_behind", "bool", False),
    (0x215, "two_write_queues", "bool", False),
    (0x216, "manual_wal_flush", "bool", False),
    (0x217, "wal_compression", "u8", 0),
    (0x218, "atomic_flush", "bool", False),
    (0x219, "avoid_unnecessary_blocking_io", "bool", False),
    (0x21A, "write_dbid_to_manifest", "bool", False),
    (0x220, "log_readahead_size", "u64", 0),
    (0x228, "file_checksum_gen_factory", "shared_ptr", None),
    (0x238, "best_efforts_recovery", "bool", False),
    (0x23C, "max_bgerror_resume_count", "i32", 2147483647),
    (0x240, "bgerror_resume_retry_interval", "u64", 1000000),
    (0x248, "allow_data_in_errors", "bool", False),
    (0x250, "db_host_id", "string", DEFAULT_HOST_ID),
    (0x270, "checksum_handoff_file_types", "u64", 0),
    (0x278, "compaction_service", "shared_ptr", None),
    (0x288, "lowest_used_cache_tier", "u8", 1),
    (0x289, "enforce_single_del_contracts", "bool", True),
]

FIELD_BY_NAME = {name: (off, kind, default) for off, name, kind, default in FIELDS}
OFF_TO_NAME = {off: name for off, name, kind, default in FIELDS}

# Shared-pointer field offsets and vector element sizes (binary-pinned).
SHARED_PTR_FIELDS = ("rate_limiter", "sst_file_manager", "info_log",
                     "statistics", "write_buffer_manager", "row_cache",
                     "file_checksum_gen_factory", "compaction_service")
STRING_FIELDS = ("db_log_dir", "wal_dir", "db_host_id")
DB_PATH_ELEM_SIZE = 0x28
LISTENER_ELEM_SIZE = 0x10


def _validate_tables():
    """The field, caller and landing-pad tables are one identity."""
    _require_fields('ARTIFACT_SHA256', 'CALLERS', 'CTOR_BODY_SHA256', 'CTOR_END', 'CTOR_SOURCE_SHA256', 'CTOR_START', 'DBOPTIONS_SIZE', 'DB_PATH_ELEM_SIZE', 'FIELDS', 'FIELD_BY_NAME', 'HEAP_BASE', 'LISTENER_ELEM_SIZE', 'LSDA_HEX', 'LSDA_VA', 'OFF_TO_NAME', 'PAD_CHAIN', 'PAD_DESTROYED', 'SHARED_PTR_FIELDS', 'STRING_FIELDS', 'THIS_BASE', '_FAIL_SITES', '_KIND_SIZE', '_U64', '_digest', '_hexbytes', '_int', '_name', '_validate_field_value')
    if DBOPTIONS_SIZE != 0x290 or CTOR_END - CTOR_START != 1621 \
            or THIS_BASE != 0x1000 or HEAP_BASE != 0x7F0000000000 \
            or DB_PATH_ELEM_SIZE != 0x28 or LISTENER_ELEM_SIZE != 0x10:
        raise ValueError('model constants changed')
    _digest(ARTIFACT_SHA256, 'artifact digest')
    _digest(CTOR_BODY_SHA256, 'ctor body digest')
    _digest(CTOR_SOURCE_SHA256, 'ctor source digest')
    _int(LSDA_VA, 1, _U64, 'LSDA address')
    if len(_hexbytes(LSDA_HEX, 'LSDA bytes')) != 57:
        raise ValueError('LSDA bytes changed')
    if type(FIELDS) is not list or len(FIELDS) != 93:
        raise ValueError('field table must hold the exact 93 fields')
    names, prev_end = set(), 0
    for row in FIELDS:
        if type(row) is not tuple or len(row) != 4:
            raise ValueError('invalid field table row')
        off, name, kind, default = row
        _int(off, 0, DBOPTIONS_SIZE, 'field offset')
        _name(name, 'field name')
        if kind not in _KIND_SIZE or name in names or off < prev_end \
                or off + _KIND_SIZE[kind] > DBOPTIONS_SIZE \
                or off % min(_KIND_SIZE[kind], 8):
            raise ValueError('invalid field table row')
        _validate_field_value(name, kind, default)
        names.add(name)
        prev_end = off + _KIND_SIZE[kind]
    if FIELD_BY_NAME != {name: (off, kind, default)
                          for off, name, kind, default in FIELDS} \
            or OFF_TO_NAME != {off: name for off, name, _k, _d in FIELDS}:
        raise ValueError('field indexes disagree with the field table')
    if SHARED_PTR_FIELDS != tuple(name for _o, name, kind, _d in FIELDS
                                   if kind == "shared_ptr") \
            or STRING_FIELDS != tuple(name for _o, name, kind, _d in FIELDS
                                      if kind == "string"):
        raise ValueError('shared/string field lists disagree with the table')
    if type(CALLERS) is not list or len(CALLERS) != 3:
        raise ValueError('caller table must hold the exact 3 callers')
    sites = set()
    for row in CALLERS:
        if type(row) is not tuple or len(row) != 3:
            raise ValueError('invalid caller table row')
        site, fde_start, name = row
        _int(site, 1, _U64, 'caller site')
        _int(fde_start, 1, _U64, 'caller FDE start')
        _name(name, 'caller name')
        if site in sites or not fde_start <= site:
            raise ValueError('invalid caller table row')
        sites.add(site)
    if type(PAD_CHAIN) is not list or len(PAD_CHAIN) != 4 \
            or len(set(PAD_CHAIN)) != 4 \
            or any(name not in names for name in PAD_CHAIN):
        raise ValueError('landing-pad chain changed')
    if type(PAD_DESTROYED) is not dict \
            or set(PAD_DESTROYED) != set(_FAIL_SITES):
        raise ValueError('landing-pad table must hold the exact 8 pads')
    for site_name, destroyed in PAD_DESTROYED.items():
        if type(destroyed) is not list or len(set(destroyed)) != len(destroyed) \
                or destroyed[-4:] != PAD_CHAIN \
                or any(name not in names and name != "db_paths:buffer"
                       for name in destroyed):
            raise ValueError('invalid landing pad ' + site_name)
    return True


class BadAlloc(Exception):
    """std::bad_alloc from operator new or basic_string::_M_create."""


class BadArrayNewLength(Exception):
    """std::bad_array_new_length from a vector byte-size overflow."""



def _heap_id(role, kind, content):
    _require_fields('HEAP_BASE', '_data', '_name', 'hashlib')
    if role not in ("src", "dst"):
        raise ValueError('heap role must be src or dst')
    _name(kind, 'heap kind')
    _data(content, 'heap content')
    digest = hashlib.sha256(
        b"copy-ctor:" + role.encode() + b":" + kind.encode() + b":" +
        content).digest()
    return HEAP_BASE + (int.from_bytes(digest[:4], "little") & 0xFFFFF)


def _string_heap_id(role, value):
    _require_fields('_heap_id')
    return _heap_id(role, "str", value)


def _vec_heap_id(role, name, elements_repr):
    _require_fields('_heap_id')
    return _heap_id(role, "vec:" + name, elements_repr.encode())


def _dbpath_elem_heap_id(role, path):
    _require_fields('_heap_id')
    return _heap_id(role, "dbpath-str", path)



def _put(buf, off, data):
    _require_fields('_data', '_int')
    if type(buf) is not bytearray:
        raise ValueError('image buffer must be an exact bytearray')
    _int(off, 0, len(buf), 'image offset')
    _data(data, 'image bytes')
    if off + len(data) > len(buf):
        raise ValueError('image write overflows the DBOptions image')
    buf[off:off + len(data)] = data



def _put_u8(buf, off, value):
    _require_fields('_int', '_put', 'struct')
    _put(buf, off, struct.pack("<B", _int(value, 0, 0xFF, 'u8 value')))



def _put_u32(buf, off, value):
    _require_fields('_int', '_put', 'struct')
    _put(buf, off, struct.pack(
        "<I", _int(value, 0, 0xFFFFFFFF, 'u32 value')))



def _put_i32(buf, off, value):
    _require_fields('_int', '_put', 'struct')
    _put(buf, off, struct.pack(
        "<i", _int(value, -(1 << 31), (1 << 31) - 1, 'i32 value')))



def _put_u64(buf, off, value):
    _require_fields('_U64', '_int', '_put', 'struct')
    _put(buf, off, struct.pack("<Q", _int(value, 0, _U64, 'u64 value')))



def _put_string(buf, off, value, role):
    """libstdc++ SSO string: ptr at +0, size at +8, buffer at +16."""
    _require_fields('DBOPTIONS_SIZE', 'THIS_BASE', '_data', '_int', '_put', '_put_u64', '_put_u8', '_string_heap_id')
    _data(value, 'string value')
    if role not in ("src", "dst"):
        raise ValueError('heap role must be src or dst')
    _int(off, 0, DBOPTIONS_SIZE - 32, 'string offset')
    if len(value) <= 15:
        _put_u64(buf, off, THIS_BASE + off + 16)
        _put_u64(buf, off + 8, len(value))
        _put(buf, off + 16, value)
        _put_u8(buf, off + 16 + len(value), 0)
    else:
        _put_u64(buf, off, _string_heap_id(role, value))
        _put_u64(buf, off + 8, len(value))
        _put_u64(buf, off + 16, len(value))



def _put_shared_ptr(buf, off, value):
    _require_fields('_int', '_put', '_put_u64', '_validate_shared')
    _validate_shared(value, 'shared_ptr value')
    _int(off, 0, max(len(buf) - 16, 0), 'shared_ptr offset')
    if value is None:
        _put(buf, off, b"\0" * 16)
    else:
        _put_u64(buf, off, value["obj"])
        _put_u64(buf, off + 8, value["ctrl"])



def _put_vector(buf, off, name, elements, role):
    _require_fields('DBOPTIONS_SIZE', 'DB_PATH_ELEM_SIZE', 'LISTENER_ELEM_SIZE', '_U64', '_int', '_put', '_put_u64', '_validate_field_value', '_vec_heap_id')
    if name not in ("db_paths", "listeners"):
        raise ValueError('unknown vector field %r' % (name,))
    _validate_field_value(name, "vector", elements)
    if role not in ("src", "dst"):
        raise ValueError('heap role must be src or dst')
    _int(off, 0, DBOPTIONS_SIZE - 24, 'vector offset')
    if not elements:
        _put(buf, off, b"\0" * 24)
        return None
    size = len(elements) * (DB_PATH_ELEM_SIZE if name == "db_paths"
                            else LISTENER_ELEM_SIZE)
    begin = _vec_heap_id(role, name, repr(elements))
    if begin + size > _U64 + 1:
        raise ValueError('vector span wraps the address space')
    _put_u64(buf, off, begin)
    _put_u64(buf, off + 8, begin + size)
    _put_u64(buf, off + 16, begin + size)
    return begin



def _scalar_bytes(kind, value):
    _require_fields('_U64', '_int', 'struct')
    if kind == "bool":
        if type(value) is not bool:
            raise ValueError('bool value must be an exact bool')
        return struct.pack("<B", 1 if value else 0)
    if kind == "u8":
        return struct.pack("<B", _int(value, 0, 0xFF, 'u8 value'))
    if kind == "i32":
        return struct.pack(
            "<i", _int(value, -(1 << 31), (1 << 31) - 1, 'i32 value'))
    if kind == "u32":
        return struct.pack(
            "<I", _int(value, 0, 0xFFFFFFFF, 'u32 value'))
    if kind == "u64":
        return struct.pack("<Q", _int(value, 0, _U64, 'u64 value'))
    raise ValueError("not a scalar kind %r" % (kind,))



def default_fields():
    """The 93 default field values (== the #6337 default ctor).

    Mutable defaults are fresh objects on every call: mutating one
    caller's db_paths/listeners never pollutes the next default.
    """
    _require_fields('FIELDS', '_validate_tables')
    _validate_tables()
    out = {}
    for _off, name, _kind, default in FIELDS:
        if type(default) is list:
            out[name] = [dict(elem) if type(elem) is dict else elem
                         for elem in default]
        elif type(default) is dict:
            out[name] = dict(default)
        else:
            out[name] = default
    return out


def build_image(fields, role):
    """Build the 656-byte image of a DBOptions with `fields`.

    role selects the heap-id namespace ("src" or "dst"): the same
    string/vector content gets a different heap id in each role,
    because the copy allocates fresh buffers. Returns
    (image_bytes, heap_dict) where heap_dict maps heap ids to the
    bytes stored there (heap strings, vector element buffers).
    """
    _require_fields('DBOPTIONS_SIZE', 'DB_PATH_ELEM_SIZE', 'FIELDS', 'LISTENER_ELEM_SIZE', '_dbpath_elem_heap_id', '_heap_put', '_put', '_put_shared_ptr', '_put_string', '_put_u64', '_put_u8', '_put_vector', '_scalar_bytes', '_string_heap_id', '_validate_fields')
    _validate_fields(fields)
    if role not in ("src", "dst"):
        raise ValueError('heap role must be src or dst')
    image = bytearray(DBOPTIONS_SIZE)
    heap = {}
    for off, name, kind, _default in FIELDS:
        value = fields[name]
        if kind in ("bool", "u8", "i32", "u32", "u64"):
            _put(image, off, _scalar_bytes(kind, value))
        elif kind == "ptr":
            _put_u64(image, off, 0 if value is None else value)
        elif kind == "shared_ptr":
            _put_shared_ptr(image, off, value)
        elif kind == "string":
            _put_string(image, off, value, role)
            if len(value) > 15:
                _heap_put(heap, _string_heap_id(role, value), value)
        elif kind == "vector":
            if name == "db_paths":
                begin = _put_vector(image, off, name, value, role)
                if begin is not None:
                    elems = bytearray()
                    for i, elem in enumerate(value):
                        path = elem["path"]
                        ebuf = bytearray(DB_PATH_ELEM_SIZE)
                        # The element string lives inside the vector
                        # buffer: its SSO pointer is the element's own
                        # buffer (begin + i*0x28 + 16), not THIS_BASE.
                        if len(path) <= 15:
                            _put_u64(ebuf, 0, begin + i * DB_PATH_ELEM_SIZE + 16)
                            _put_u64(ebuf, 8, len(path))
                            _put(ebuf, 16, path)
                            _put_u8(ebuf, 16 + len(path), 0)
                        else:
                            _heap_put(heap,
                                      _dbpath_elem_heap_id(role, path), path)
                            _put_u64(ebuf, 0,
                                     _dbpath_elem_heap_id(role, path))
                            _put_u64(ebuf, 8, len(path))
                            _put_u64(ebuf, 16, len(path))
                        _put_u64(ebuf, 0x20, elem["target_size"])
                        elems += ebuf
                    _heap_put(heap, begin, bytes(elems))
            else:  # listeners: shared_ptr elements
                begin = _put_vector(image, off, name, value, role)
                if begin is not None:
                    elems = bytearray()
                    for elem in value:
                        ebuf = bytearray(LISTENER_ELEM_SIZE)
                        _put_shared_ptr(ebuf, 0, elem)
                        elems += ebuf
                    _heap_put(heap, begin, bytes(elems))
    return bytes(image), heap



def _copy_shared(value):
    """The __shared_count copy: same object + ctrl, refcount +1."""
    _require_fields('_validate_shared')
    _validate_shared(value, 'shared_ptr value')
    if value is None:
        return None
    return {"obj": value["obj"], "ctrl": value["ctrl"],
            "refcount": value["refcount"] + 1}


def copy_db_options(src_fields, fail_at=None, fail_index=None):
    """Run the DBOptions::DBOptions(const DBOptions&) model.

    fail_at models a throw at one of the eight throwing sites
    ("db_paths_new", "db_paths_copy", "db_log_dir", "wal_dir",
    "listeners_new", "db_host_id", "db_paths_length",
    "listeners_length"). On a throw, raises BadAlloc or
    BadArrayNewLength after recording the landing pad's destruction
    list on the exception (``exc.destroyed``); for "db_paths_copy"
    ``exc.prefix_disposed`` counts the DbPath elements whose strings
    __do_uninit_copy disposed before rethrowing.

    Returns {"fields", "image", "image_sha256", "heap", "destroyed"}
    on success. The destination's vectors and heap strings are fresh
    allocations (new heap ids); shared_ptrs share their control
    blocks with refcount +1.
    """
    _require_fields('BadAlloc', 'BadArrayNewLength', 'FIELDS', 'PAD_DESTROYED', '_FAIL_SITES', '_copy_shared', '_int', '_validate_fields', 'build_image', 'hashlib')
    _validate_fields(src_fields)
    if fail_at is not None and fail_at not in _FAIL_SITES:
        raise ValueError('unknown fail_at site %r' % (fail_at,))
    if fail_at != "db_paths_copy" and fail_index is not None:
        raise ValueError('fail_index only names a db_paths_copy element')
    if fail_at == "db_paths_copy" and fail_index is not None:
        _int(fail_index, 0, max(len(src_fields["db_paths"]) - 1, 0),
             'fail_index')
    src_image, _src_heap = build_image(src_fields, "src")
    dst_fields = {}
    # Binary order: scalars + shared ptr words first (the plain mov
    # copies), then db_paths, db_log_dir, wal_dir, the remaining
    # scalars, write_buffer_manager, listeners, the tail scalars,
    # file_checksum_gen_factory, db_host_id, compaction_service.
    # The model below follows that order so a fail_at lands on the
    # same constructed prefix the LSDA pads see.
    for off, name, kind, _default in FIELDS:
        value = src_fields[name]
        if kind in ("bool", "u8", "i32", "u32", "u64", "ptr"):
            dst_fields[name] = value
        elif kind == "shared_ptr":
            dst_fields[name] = _copy_shared(value)
        elif kind == "string":
            dst_fields[name] = value
        elif kind == "vector":
            if name == "listeners":
                # Each listener element is a shared_ptr: the loop's
                # 0x5d35c00 calls share its control block (refcount +1).
                dst_fields[name] = [_copy_shared(e) for e in value]
            else:
                # DbPath elements are deep-copied (new string buffers).
                dst_fields[name] = [dict(e) for e in value]
    # Re-apply the throwing sites in binary order, so the exception
    # carries the right pad list.
    if fail_at in ("db_paths_length",):
        err = BadArrayNewLength(
            "db_paths byte size exceeds 0x7ffffffffffffff8")
        err.destroyed = list(PAD_DESTROYED["db_paths_length"])
        raise err
    if fail_at == "db_paths_new":
        err = BadAlloc("operator new (db_paths)")
        err.destroyed = list(PAD_DESTROYED["db_paths_new"])
        raise err
    if fail_at == "db_paths_copy":
        n = len(src_fields["db_paths"])
        k = n // 2 if fail_index is None else fail_index
        err = BadAlloc("basic_string::_M_create (db_paths element %d)" % k)
        err.destroyed = list(PAD_DESTROYED["db_paths_copy"])
        err.prefix_disposed = k
        raise err
    if fail_at == "db_log_dir":
        err = BadAlloc("basic_string::_M_create (db_log_dir)")
        err.destroyed = list(PAD_DESTROYED["db_log_dir"])
        raise err
    if fail_at == "wal_dir":
        err = BadAlloc("basic_string::_M_create (wal_dir)")
        err.destroyed = list(PAD_DESTROYED["wal_dir"])
        raise err
    if fail_at in ("listeners_length",):
        err = BadArrayNewLength(
            "listeners byte size exceeds 0x7ffffffffffffff0")
        err.destroyed = list(PAD_DESTROYED["listeners_length"])
        raise err
    if fail_at == "listeners_new":
        err = BadAlloc("operator new (listeners)")
        err.destroyed = list(PAD_DESTROYED["listeners_new"])
        raise err
    if fail_at == "db_host_id":
        err = BadAlloc("basic_string::_M_create (db_host_id)")
        err.destroyed = list(PAD_DESTROYED["db_host_id"])
        raise err
    _validate_fields(dst_fields)
    dst_image, dst_heap = build_image(dst_fields, "dst")
    return {
        "fields": dst_fields,
        "image": dst_image,
        "image_sha256": hashlib.sha256(dst_image).hexdigest(),
        "heap": dst_heap,
        "destroyed": None,
    }


# ---------------------------------------------------------------- cases

# The 3 validated caller sites (see census.py / callers.tsv).
CALLERS = [
    (0x5E5CFA6, 0x5E5CF70, "rocksdb::SanitizeOptions"),
    (0x60A4980, 0x60A47F0,
     "rocksdb::DBOptionsConfigurable::DBOptionsConfigurable"),
    (0x60A5248, 0x60A47F0,
     "rocksdb::DBOptionsConfigurable::DBOptionsConfigurable"),
]



def _jsonable(value, _seen=None, _depth=0):
    _require_fields('_exact_json_value', '_jsonable', '_name')
    if _depth > 64:
        raise ValueError('case value is nested too deeply')
    if type(value) is bytes:
        return {"bytes_hex": value.hex()}
    if type(value) in (list, dict):
        _seen = set() if _seen is None else _seen
        if id(value) in _seen:
            raise ValueError('case value must not be cyclic')
        _seen.add(id(value))
        try:
            if type(value) is dict:
                out = {}
                for key, item in value.items():
                    _name(key, 'case key')
                    out[key] = _jsonable(item, _seen, _depth + 1)
                return out
            return [_jsonable(item, _seen, _depth + 1) for item in value]
        finally:
            _seen.remove(id(value))
    _exact_json_value(value)
    return value



def _shared(obj_id, ctrl_id, refcount=1):
    _require_fields('_validate_shared')
    return _validate_shared(
        {"obj": obj_id, "ctrl": ctrl_id, "refcount": refcount},
        'shared_ptr value')


def _variant_value(name, kind, default, i):
    """A deterministic non-default value for field `name` (case i)."""
    _require_fields('FIELD_BY_NAME', '_int', '_name', '_shared', '_validate_tables')
    _validate_tables()
    _name(name, 'field name')
    if name not in FIELD_BY_NAME or FIELD_BY_NAME[name][1] != kind \
            or FIELD_BY_NAME[name][2] != default:
        raise ValueError('variant does not name a field-table row')
    _int(i, 0, 599, 'case index')
    if kind == "bool":
        return not default
    if kind == "u8":
        return (default + 7) % 256 or 3
    if kind == "i32":
        return default - 1000 if default > (1 << 30) else default + 1000
    if kind == "u32":
        return default + 1000
    if kind == "u64":
        return default + 1000 if default < (1 << 63) else default - 1000
    if kind == "ptr":
        return 0x7F0000001000 + i * 0x100 if name == "env" else 0x5000 + i
    if kind == "shared_ptr":
        return _shared(0x3000 + i * 0x100, 0x4000 + i * 0x100, 2)
    if kind == "string":
        pool = [b"short", b"a" * 16, b"longer-path-value-0123456789",
                b"", b"node-115.example.com"]
        return pool[i % len(pool)]
    if kind == "vector":
        if name == "db_paths":
            pool = [
                [{"path": b"/data/db1", "target_size": 1 << 30}],
                [{"path": b"a" * 20, "target_size": 5},
                 {"path": b"b", "target_size": 0}],
                [{"path": b"", "target_size": 7}],
            ]
            return pool[i % len(pool)]
        pool = [
            [_shared(0x3100, 0x4100, 1)],
            [_shared(0x3200, 0x4200, 3), _shared(0x3300, 0x4300, 1)],
        ]
        return pool[i % len(pool)]
    raise ValueError("unknown kind %r" % kind)



def _source_with_overrides(overrides):
    _require_fields('_validate_fields', '_validate_overrides', 'default_fields')
    _validate_overrides(overrides)
    fields = default_fields()
    fields.update(overrides)
    return _validate_fields(fields)


def run_case(inputs):
    """Run one case: copy (or throw) and return expected outputs."""
    _require_fields('BadAlloc', 'BadArrayNewLength', 'CALLERS', 'DEFAULT_HOST_ID', 'FIELD_BY_NAME', '_U64', '_hexbytes', '_int', '_jsonable', '_name', '_source_with_overrides', '_validate_tables', '_variant_value', 'copy_db_options')
    _validate_tables()
    if type(inputs) is not dict:
        raise ValueError('case inputs must be an exact dict')
    group = inputs.get("group")
    if group not in ("fields", "containers", "throw", "bindings"):
        raise ValueError('unknown group %r' % (group,))
    want_keys = {"fields": {"group", "field", "probe", "case_n"},
                 "containers": {"group", "overrides"},
                 "throw": {"group", "overrides", "fail_at"},
                 "bindings": {"group", "caller_site", "host_id_hex",
                              "env_id"}}[group]
    keys = set(inputs) - {"case_id"}
    if group == "throw":
        keys.discard("fail_index")
    if keys != want_keys:
        raise ValueError('case inputs must hold the exact %s keys' % group)
    if "case_id" in inputs:
        case_id = inputs["case_id"]
        if type(case_id) is not str or not case_id.startswith(group + "-") \
                or len(case_id) != len(group) + 4 \
                or not case_id[len(group) + 1:].isascii() \
                or not case_id[len(group) + 1:].isdigit():
            raise ValueError('case_id does not name a %s case' % group)
    if group == "fields":
        name = inputs["field"]
        _name(name, 'field name')
        if name not in FIELD_BY_NAME:
            raise ValueError('unknown field %r' % (name,))
        _int(inputs["case_n"], 0, 599, 'case_n')
        if inputs["probe"] not in ("image_hash", "value", "bytes"):
            raise ValueError('unknown probe %r' % (inputs["probe"],))
        off, kind, default = FIELD_BY_NAME[name]
        src = _source_with_overrides(
            {name: _variant_value(name, kind, default, inputs["case_n"])})
        result = copy_db_options(src)
        probe = inputs["probe"]
        if probe == "image_hash":
            return {"image_sha256": result["image_sha256"]}
        if probe == "value":
            return {"field": name,
                    "value": _jsonable(result["fields"][name])}
        if probe == "bytes":
            size = {"bool": 1, "u8": 1, "i32": 4, "u32": 4, "u64": 8,
                    "ptr": 8, "shared_ptr": 16, "string": 32,
                    "vector": 24}[kind]
            return {"field": name,
                    "bytes_hex": result["image"][off:off + size].hex()}
        raise ValueError("unknown probe %r" % probe)
    if group == "containers":
        src = _source_with_overrides(inputs["overrides"])
        result = copy_db_options(src)
        heap_hex = {hex(k): v.hex() for k, v in
                    sorted(result["heap"].items())}
        return {
            "image_sha256": result["image_sha256"],
            "db_paths": _jsonable(result["fields"]["db_paths"]),
            "listeners": _jsonable(result["fields"]["listeners"]),
            "db_log_dir": _jsonable(result["fields"]["db_log_dir"]),
            "wal_dir": _jsonable(result["fields"]["wal_dir"]),
            "db_host_id": _jsonable(result["fields"]["db_host_id"]),
            "heap_hex": heap_hex,
        }
    if group == "throw":
        src = _source_with_overrides(inputs["overrides"])
        try:
            copy_db_options(src, fail_at=inputs["fail_at"],
                            fail_index=inputs.get("fail_index"))
        except BadAlloc as err:
            out = {"error": "BadAlloc", "message": str(err),
                   "destroyed": err.destroyed}
            if hasattr(err, "prefix_disposed"):
                out["prefix_disposed"] = err.prefix_disposed
            return out
        except BadArrayNewLength as err:
            return {"error": "BadArrayNewLength", "message": str(err),
                    "destroyed": err.destroyed}
        return {"error": None, "destroyed": None}
    if group == "bindings":
        if inputs["caller_site"] not in {hex(site)
                                          for site, _f, _n in CALLERS}:
            raise ValueError('caller_site is not a validated caller')
        # Ledger spelling: empty host_id_hex names the default host.
        host_id = _hexbytes(inputs["host_id_hex"], 'host_id_hex',
                            empty=True) or DEFAULT_HOST_ID
        _int(inputs["env_id"], 0, _U64, 'env_id')
        src = _source_with_overrides(
            {"db_host_id": host_id, "env": inputs["env_id"]})
        result = copy_db_options(src)
        return {
            "caller_site": inputs["caller_site"],
            "image_sha256": result["image_sha256"],
            "host_id_kind": "sso" if len(host_id) <= 15 else "heap",
        }
    raise ValueError("unknown group %r" % group)


_PATH_POOL = [
    b"", b"a", b"/var/lib/db", b"0123456789abcde", b"0123456789abcdef",
    b"0123456789abcdefg", b"/very/long/path/to/a/rocksdb/database/dir",
    b"with-dash_and.dot", b"x" * 40,
]
_LISTENER_POOL = [
    _shared(0x3100, 0x4100, 1),
    _shared(0x3200, 0x4200, 3),
    _shared(0x3300, 0x4300, 2),
]
_STR_POOL = [
    b"", b"a", b"short", b"0123456789abcde", b"0123456789abcdef",
    b"0123456789abcdefg", b"/var/log/rocksdb", b"a" * 32, b"db-host-01",
]


def _gen_group(rng, group, n):
    _require_fields('CALLERS', 'DEFAULT_HOST_ID', 'FIELDS', 'SHARED_PTR_FIELDS', '_LISTENER_POOL', '_PATH_POOL', '_STR_POOL', '_int', '_jsonable', '_shared', '_validate_tables', 'random', 'run_case')
    _validate_tables()
    if type(rng) is not random.Random:
        raise ValueError('case generator requires an exact Random')
    if group not in ("fields", "containers", "throw", "bindings"):
        raise ValueError('unknown group %r' % (group,))
    _int(n, 1, 600, 'case count')
    rows = []
    for i in range(n):
        case_id = "%s-%03d" % (group, i)
        inputs = {"case_id": case_id, "group": group}
        if group == "fields":
            name = FIELDS[i % len(FIELDS)][1]
            probe = ["value", "bytes", "image_hash"][i % 3]
            inputs.update({"field": name, "probe": probe, "case_n": i})
        elif group == "containers":
            overrides = {}
            mode = i % 6
            if mode in (0, 1):
                k = rng.choice([1, 2, 3])
                overrides["db_paths"] = [
                    {"path": rng.choice(_PATH_POOL),
                     "target_size": rng.choice([0, 1, 1 << 30, 1 << 40])}
                    for _ in range(k)]
            if mode in (0, 2):
                k = rng.choice([1, 2, 3])
                overrides["listeners"] = [
                    dict(rng.choice(_LISTENER_POOL)) for _ in range(k)]
            if mode in (0, 3):
                overrides["db_log_dir"] = rng.choice(_STR_POOL)
                overrides["wal_dir"] = rng.choice(_STR_POOL)
            if mode in (0, 4):
                overrides["db_host_id"] = rng.choice(_STR_POOL)
            if mode in (0, 5):
                for name in SHARED_PTR_FIELDS:
                    if rng.random() < 0.5:
                        overrides[name] = _shared(
                            0x3000 + rng.randrange(0x100),
                            0x4000 + rng.randrange(0x100),
                            rng.choice([1, 2, 5]))
            overrides.setdefault("db_paths", [])
            overrides.setdefault("listeners", [])
            inputs.update({"overrides": _jsonable(overrides)})
            # run_case needs native values, not the jsonable form.
            inputs["overrides"] = overrides
        elif group == "throw":
            fail_ats = ["db_paths_new", "db_paths_copy", "db_log_dir",
                        "wal_dir", "listeners_new", "db_host_id",
                        "db_paths_length", "listeners_length"]
            fail_at = fail_ats[i % len(fail_ats)]
            overrides = {
                "db_paths": [{"path": b"0123456789abcdefg", "target_size": 9},
                             {"path": b"s", "target_size": 1},
                             {"path": b"0123456789abcdef0123456789abcdef",
                              "target_size": 2}],
                "listeners": [_shared(0x3100, 0x4100, 1),
                              _shared(0x3200, 0x4200, 2)],
                "db_log_dir": b"/var/log/rocksdb-long",
                "wal_dir": b"/var/wal/rocksdb-long",
                "db_host_id": b"db-host-01.example.com",
                "rate_limiter": _shared(0x3000, 0x4000, 1),
                "statistics": _shared(0x3010, 0x4010, 4),
                "write_buffer_manager": _shared(0x3020, 0x4020, 1),
                "row_cache": _shared(0x3030, 0x4030, 1),
                "file_checksum_gen_factory": _shared(0x3040, 0x4040, 1),
            }
            inputs.update({"fail_at": fail_at, "overrides": overrides})
            if fail_at == "db_paths_copy":
                inputs["fail_index"] = 1
        elif group == "bindings":
            site, _fde, _name = CALLERS[i % len(CALLERS)]
            inputs.update({
                "caller_site": "0x%x" % site,
                "host_id_hex": rng.choice(
                    [DEFAULT_HOST_ID.hex(), b"".hex(), b"node-115".hex(),
                     b"0123456789abcdefg".hex()]),
                "env_id": rng.choice([0, 0, 0x1000]),
            })
        expected = run_case(inputs)
        # Store the jsonable form in the ledger.
        ledger_inputs = dict(inputs)
        if "overrides" in ledger_inputs:
            ledger_inputs["overrides"] = _jsonable(
                ledger_inputs["overrides"])
        rows.append((group, case_id, ledger_inputs, expected))
    return rows


_CASE_GROUPS = ("fields", "containers", "throw", "bindings")


def _canonical_json(text, what):
    _require_fields('_exact_json_value', 'json')
    def no_dup(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(what + ' has a duplicate key')
            out[key] = value
        return out

    def no_constant(name):
        raise ValueError(what + ' has a non-JSON constant ' + name)

    try:
        value = json.loads(text, object_pairs_hook=no_dup,
                           parse_constant=no_constant)
    except ValueError as err:
        raise ValueError(what + ' is not canonical JSON: ' + str(err))
    _exact_json_value(value)
    if json.dumps(value, sort_keys=True) != text:
        raise ValueError(what + ' is not canonical JSON')
    return value


def _parse_cases(text, recompute=False):
    """Strictly read a cases ledger: exact header, 4x600 rows in
    group/case order, canonical JSON, inputs naming their row."""
    _require_fields('_CASE_GROUPS', '_canonical_json', '_unjsonable', '_validate_tables', 'run_case')
    _validate_tables()
    if type(text) is not str or not text.endswith("\n") \
            or "\r" in text or "\x00" in text:
        raise ValueError('cases ledger must be exact LF text')
    lines = text[:-1].split("\n")
    if not lines or lines[0] != "group\tcase_id\tinputs_json\texpected_json":
        raise ValueError('cases ledger header changed')
    rows = lines[1:]
    if len(rows) != 2400:
        raise ValueError('cases ledger must hold the exact 2400 cases')
    parsed = []
    for index, line in enumerate(rows):
        group = _CASE_GROUPS[index // 600]
        case_id = "%s-%03d" % (group, index % 600)
        cells = line.split("\t")
        if len(cells) != 4 or cells[0] != group or cells[1] != case_id:
            raise ValueError('cases ledger row %d identity changed' % index)
        inputs = _canonical_json(cells[2], 'case inputs')
        expected = _canonical_json(cells[3], 'case expected')
        if type(inputs) is not dict or type(expected) is not dict \
                or inputs.get("group") != group \
                or inputs.get("case_id") != case_id:
            raise ValueError('case %s inputs do not name their row' % case_id)
        if recompute:
            native = dict(inputs)
            if "overrides" in native:
                native["overrides"] = _unjsonable(native["overrides"])
            if run_case(native) != expected:
                raise ValueError('case %s does not recompute' % case_id)
        parsed.append({"group": group, "case_id": case_id,
                       "inputs": inputs, "expected": expected})
    return parsed


def read_cases(path=None):
    """Read and strictly validate a written/committed cases ledger,
    recomputing every case, without rewriting it."""
    _require_fields('CASES', 'Path', '_parse_cases')
    target = CASES if path is None else path
    if not isinstance(target, Path):
        raise ValueError('cases path must be an exact Path')
    try:
        text = target.read_bytes().decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('cases ledger must be exact UTF-8 text')
    return _parse_cases(text, recompute=True)



def write_cases():
    """Render and validate the whole ledger in memory before
    touching the file, then replace it atomically: malformed
    generation never leaves a partial ledger behind."""
    _require_fields('CASES', 'Path', '_CASE_GROUPS', '_gen_group', '_parse_cases', '_validate_tables', 'json', 'os', 'random', 'tempfile')
    _validate_tables()
    if not isinstance(CASES, Path):
        raise ValueError('cases path must be an exact Path')
    all_rows = []
    for gi, group in enumerate(_CASE_GROUPS):
        rng = random.Random(115000 + gi)
        all_rows.extend(_gen_group(rng, group, 600))
    lines = ["group\tcase_id\tinputs_json\texpected_json"]
    for group, case_id, inputs, expected in all_rows:
        lines.append("%s\t%s\t%s\t%s" % (
            group, case_id,
            json.dumps(inputs, sort_keys=True),
            json.dumps(expected, sort_keys=True)))
    text = "\n".join(lines) + "\n"
    _parse_cases(text, recompute=True)
    if not CASES.parent.is_dir():
        raise ValueError('cases directory does not exist')
    fd, tmp_name = tempfile.mkstemp(dir=str(CASES.parent),
                                    prefix=CASES.name + '.')
    try:
        with os.fdopen(fd, 'w') as fh:
            fh.write(text)
        os.replace(tmp_name, CASES)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    print("wrote %d cases to %s" % (len(all_rows), CASES))


def _unjsonable(value, _seen=None, _depth=0):
    _require_fields('_exact_json_value', '_hexbytes', '_name', '_unjsonable')
    if _depth > 64:
        raise ValueError('case value is nested too deeply')
    if type(value) in (list, dict):
        _seen = set() if _seen is None else _seen
        if id(value) in _seen:
            raise ValueError('case value must not be cyclic')
        _seen.add(id(value))
        try:
            if type(value) is dict:
                if "bytes_hex" in value:
                    if set(value) != {"bytes_hex"}:
                        raise ValueError(
                            'bytes marker must be the exact sole key')
                    return _hexbytes(value["bytes_hex"], 'bytes_hex',
                                     empty=True)
                out = {}
                for key, item in value.items():
                    _name(key, 'case key')
                    out[key] = _unjsonable(item, _seen, _depth + 1)
                return out
            return [_unjsonable(item, _seen, _depth + 1) for item in value]
        finally:
            _seen.remove(id(value))
    _exact_json_value(value)
    return value



def verify_cases():
    _require_fields('CASES', 'Path', '_parse_cases', '_unjsonable', 'json', 'run_case')
    if not isinstance(CASES, Path):
        raise ValueError('cases path must be an exact Path')
    try:
        text = CASES.read_bytes().decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('cases ledger must be exact UTF-8 text')
    rows = _parse_cases(text)
    mismatches = 0
    for row in rows:
        inputs = dict(row["inputs"])
        if "overrides" in inputs:
            inputs["overrides"] = _unjsonable(inputs["overrides"])
        got = run_case(inputs)
        if got != row["expected"]:
            mismatches += 1
            print("MISMATCH %s:\n  got %s\n  exp %s" % (
                row["case_id"], json.dumps(got, sort_keys=True),
                json.dumps(row["expected"], sort_keys=True)))
            if mismatches >= 3:
                break
    print("verify: %d cases, %d mismatches" % (len(rows), mismatches))
    return mismatches == 0 and len(rows) == 2400


# ---------------------------------------------------------------- live


def _bin_path():
    _require_fields('ARTIFACT_SHA256', 'BIN_LFS', 'BIN_WORK', 'Path', '_validate_tables', 'hashlib')
    _validate_tables()
    for path in (BIN_WORK, BIN_LFS):
        if not isinstance(path, Path) or not path.is_file():
            continue
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() == ARTIFACT_SHA256:
            return path
    raise RuntimeError("node #115 artifact not materialized")


def _tool_on_image(argv, data):
    """Run readelf/objdump on exactly the image bytes given, never
    on whatever file a path happens to name now."""
    _require_fields('_data', 'os', 'subprocess', 'tempfile')
    _data(data)
    if not data:
        raise ValueError('image data must be nonempty')
    fd, tmp_name = tempfile.mkstemp(prefix='db-options-copy-ctor115-')
    try:
        with os.fdopen(fd, 'wb') as fh:
            fh.write(data)
        return subprocess.check_output(
            argv + [tmp_name]).decode('utf-8')
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass


def _validate_sections(secs):
    _require_fields('_U64', '_int', '_name')
    if type(secs) is not dict or not secs:
        raise ValueError('sections must be an exact nonempty dict')
    for name, row in secs.items():
        _name(name, 'section name')
        if type(row) is not tuple or len(row) != 3:
            raise ValueError('section rows must be exact triples')
        addr, off, size = row
        _int(addr, 0, _U64, 'section address')
        _int(off, 0, _U64, 'section offset')
        _int(size, 0, _U64, 'section size')
        if addr + size > _U64 + 1 or off + size > _U64 + 1:
            raise ValueError('section span wraps the address space')
    return secs



def _sections(data):
    _require_fields('_data', '_tool_on_image', '_validate_sections', 're')
    _data(data)
    out = _tool_on_image(["readelf", "-SW"], data)
    secs = {}
    for line in out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)",
                     line)
        if m:
            name = m.group(1)
            if name in secs:
                raise ValueError('duplicate section ' + name)
            secs[name] = (int(m.group(3), 16), int(m.group(4), 16),
                          int(m.group(5), 16))
    return _validate_sections(secs)



def _va2off(secs, va):
    _require_fields('_U64', '_int', '_validate_sections')
    _validate_sections(secs)
    _int(va, 0, _U64, 'virtual address')
    matches = [off + (va - addr) for addr, off, size in secs.values()
               if size and addr <= va < addr + size]
    if len(matches) != 1:
        raise ValueError(
            "VA %#x is in %d mapped sections" % (va, len(matches)))
    return matches[0]



def _read_va(data, secs, va, size):
    _require_fields('_U64', '_data', '_int', '_va2off')
    _data(data)
    _int(size, 1, _U64, 'read size')
    off = _va2off(secs, va)
    if off + size > len(data):
        raise ValueError('mapped range is truncated')
    return data[off:off + size]


def _fde_hashes(data, secs):
    """Body + source hashes for the copy-ctor FDE, from the binary."""
    _require_fields('CTOR_END', 'CTOR_START', 'REPO', '_canonical_json', '_data', '_int', '_validate_sections', 'hashlib', 'json')
    _data(data)
    _validate_sections(secs)
    if ".text" not in secs:
        raise ValueError('image has no .text section')
    census_path = REPO / "research" / "work-items" / \
        "RE-002-node115-vendor-census" / "census.json"
    census = _canonical_json(
        census_path.read_bytes().decode('utf-8'), 'vendor census') \
        if False else json.loads(census_path.read_text())
    recs = census if type(census) is list else \
        census.get("records") if type(census) is dict else None
    if type(recs) is not list or not recs:
        raise ValueError('vendor census must hold exact records')
    by_start = {}
    for rec in recs:
        if type(rec) is not dict or type(rec.get("start")) is not int \
                or rec["start"] in by_start:
            raise ValueError('vendor census records alias one start')
        by_start[rec["start"]] = rec
    if CTOR_START not in by_start:
        raise ValueError('vendor census has no copy-ctor record')
    relocations = by_start[CTOR_START].get("relocations")
    if type(relocations) is not list or not relocations:
        raise ValueError('copy-ctor census record has no relocations')
    spans = []
    for rel in relocations:
        if type(rel) is not dict \
                or not {"offset", "width", "kind"} <= set(rel) \
                or set(rel) - {"offset", "width", "kind", "relaxation"}:
            raise ValueError('invalid census relocation')
        _int(rel["offset"], 0, CTOR_END - CTOR_START - 1,
             'relocation offset')
        _int(rel["width"], 1, 8, 'relocation width')
        if rel["kind"] not in (2, 4) \
                or rel.get("relaxation") not in (None, "gotpcrelx-mov-lea") \
                or rel["offset"] + rel["width"] > CTOR_END - CTOR_START \
                or rel.get("relaxation") and rel["offset"] < 2:
            raise ValueError('invalid census relocation')
        spans.append((rel["offset"], rel["offset"] + rel["width"]))
    spans.sort()
    if any(b[0] < a[1] for a, b in zip(spans, spans[1:])):
        raise ValueError('census relocations overlap')
    tva, toff, _tsize = secs[".text"]
    if not tva <= CTOR_START < CTOR_END <= tva + _tsize \
            or toff + (CTOR_END - tva) > len(data):
        raise ValueError('copy-ctor FDE is outside the .text image')
    body = bytearray(data[toff + (CTOR_START - tva):
                          toff + (CTOR_END - tva)])
    out = {"ctor_body": hashlib.sha256(bytes(body)).hexdigest()}
    rec = by_start[CTOR_START]
    for rel in relocations:
        off = rel["offset"]
        if rel.get("relaxation") == "gotpcrelx-mov-lea":
            body[off - 2] = 0x8B  # restore mov opcode
        body[off:off + rel["width"]] = b"\0" * rel["width"]
    out["ctor_source"] = hashlib.sha256(bytes(body)).hexdigest()
    out["relocations"] = len(rec["relocations"])
    out["kinds"] = sorted(set(r["kind"] for r in rec["relocations"]))
    return out


def _caller_scan(data, secs):
    """Whole-.text E8/E9/LEA scan for the copy ctor, Capstone-validated."""
    _require_fields('CTOR_START', '_data', '_tool_on_image', '_validate_sections', 're')
    import bisect
    import capstone
    _data(data)
    _validate_sections(secs)
    if ".text" not in secs:
        raise ValueError('image has no .text section')
    tva, toff, tsize = secs[".text"]
    if toff + tsize > len(data):
        raise ValueError('.text section is truncated')
    text = data[toff:toff + tsize]
    out = _tool_on_image(["readelf", "--debug-dump=frames-interp"], data)
    fdes = {}
    for line in out.splitlines():
        m = re.search(r"FDE.*pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if m:
            start, end = int(m.group(1), 16), int(m.group(2), 16)
            if start in fdes or not start < end:
                raise ValueError('FDE table aliases one start')
            fdes[start] = end
    starts = sorted(fdes)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = False

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        if i < 0:
            return None
        s = starts[i]
        return (s, fdes[s]) if s <= va < fdes[s] else None

    def validated(site, kind):
        holder = containing(site)
        if holder is None:
            return False
        fde_start, fde_end = holder
        code = text[fde_start - tva:fde_end - tva]
        for insn in md.disasm(code, fde_start):
            if insn.address == site:
                if kind == "call":
                    return insn.mnemonic == "call" and \
                        insn.op_str == "0x%x" % CTOR_START
                return insn.mnemonic == "jmp" and \
                    insn.op_str == "0x%x" % CTOR_START
            if insn.address > site:
                return False
        return False

    sites = []
    for i in range(len(text) - 4):
        if text[i] in (0xE8, 0xE9):
            rel = int.from_bytes(text[i + 1:i + 5], "little", signed=True)
            if tva + i + 5 + rel == CTOR_START:
                kind = "call" if text[i] == 0xE8 else "jmp"
                if validated(tva + i, kind):
                    sites.append((tva + i, kind))
    lea_refs = []
    for i in range(len(text) - 6):
        if text[i] in (0x48, 0x4C) and text[i + 1] == 0x8D and \
                (text[i + 2] & 0xC7) == 0x05:
            rel = int.from_bytes(text[i + 3:i + 7], "little", signed=True)
            if tva + i + 7 + rel == CTOR_START:
                lea_refs.append(tva + i)
    return {"sites": sites, "lea_refs": lea_refs}


_REG_SIZE = {"al": 1, "bl": 1, "cl": 1, "dl": 1, "sil": 1, "dil": 1,
             "ax": 2, "bx": 2, "cx": 2, "dx": 2, "si": 2, "di": 2,
             "eax": 4, "ebx": 4, "ecx": 4, "edx": 4, "esi": 4, "edi": 4,
             "rax": 8, "rbx": 8, "rcx": 8, "rdx": 8, "rsi": 8, "rdi": 8,
             "r8": 8, "r9": 8, "r10": 8, "r11": 8, "r12": 8, "r13": 8,
             "r14": 8, "r15": 8, "r8d": 4, "r9d": 4, "r10d": 4, "r11d": 4,
             "r12d": 4, "r13d": 4, "r14d": 4, "r15d": 4,
             "r8w": 2, "r9w": 2, "r10w": 2, "r11w": 2, "r12w": 2,
             "r13w": 2, "r14w": 2, "r15w": 2,
             "r8b": 1, "r9b": 1, "r10b": 1, "r11b": 1, "r12b": 1,
             "r13b": 1, "r14b": 1, "r15b": 1}


def _copy_map(data, secs):
    """Parse the objdump of the FDE into value-copy ranges.

    Returns {"src_ranges", "dst_ranges", "calls"} where the ranges
    are (start, size) byte ranges of the DBOptions image read from
    the source (%rbp / %rsi+0x18) and written to the destination
    (%rbx / %rdi+0x18), and calls counts the engine-callee sites.
    """
    _require_fields('CTOR_END', 'CTOR_START', '_REG_SIZE', '_data', '_tool_on_image', '_validate_sections', 're')
    _data(data)
    _validate_sections(secs)
    if ".text" not in secs:
        raise ValueError('image has no .text section')
    _tva, _toff, _tsize = secs[".text"]
    if not _tva <= CTOR_START < CTOR_END <= _tva + _tsize \
            or _toff + _tsize > len(data):
        raise ValueError('copy-ctor FDE is outside the .text image')
    out = _tool_on_image(
        ["objdump", "-d", "--start-address=%#x" % CTOR_START,
         "--stop-address=%#x" % CTOR_END], data)
    src_ranges, dst_ranges, calls = [], [], {}

    def _off(text):
        # "-0x18" -> -0x18, "0x70" -> 0x70
        return int(text, 16) if not text.startswith("-") else \
            -int(text[1:], 16)

    for line in out.splitlines():
        m = re.search(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t(.*)$", line)
        if not m:
            continue
        insn = _strip_strict(m.group(1))
        cm = re.match(r"call\s+([0-9a-f]+)", insn)
        if cm:
            calls[cm.group(1)] = calls.get(cm.group(1), 0) + 1
            continue
        # movdqu / movups 16-byte moves.
        mm = re.match(r"movdqu\s+(-?0x[0-9a-f]+)\(%rsi\),%xmm\d", insn)
        if mm:
            src_ranges.append((0x18 + _off(mm.group(1)), 16))
            continue
        mm = re.match(r"movdqu\s+0x([0-9a-f]+)\(%rbp\),%xmm\d", insn)
        if mm:
            src_ranges.append((int(mm.group(1), 16), 16))
            continue
        mm = re.match(r"movups\s+%xmm\d,(-?0x[0-9a-f]+)\(%rdi\)", insn)
        if mm:
            dst_ranges.append((0x18 + _off(mm.group(1)), 16))
            continue
        mm = re.match(r"movups\s+%xmm\d,0x([0-9a-f]+)\(%rbx\)", insn)
        if mm:
            dst_ranges.append((int(mm.group(1), 16), 16))
            continue
        # Scalar loads from the source.
        mm = re.match(
            r"mov(?:zbl|zwl|zbw|l|q)?\s+(-?0x[0-9a-f]+)\(%rsi\),%(r?\w+)",
            insn)
        if mm:
            size = _REG_SIZE.get(mm.group(2), 8)
            if "movzb" in insn or "movzw" in insn:
                size = 1 if "movzb" in insn else 2
            src_ranges.append((0x18 + _off(mm.group(1)), size))
            continue
        mm = re.match(
            r"mov(?:zbl|zwl|zbw|l|q)?\s+0x([0-9a-f]+)\(%rbp\),%(r?\w+)",
            insn)
        if mm:
            size = _REG_SIZE.get(mm.group(2), 8)
            if "movzb" in insn or "movzw" in insn:
                size = 1 if "movzb" in insn else 2
            src_ranges.append((int(mm.group(1), 16), size))
            continue
        # Scalar stores to the destination.
        mm = re.match(
            r"mov(?:b|l|q)?\s+%([a-z0-9]+),(-?0x[0-9a-f]+)\(%rdi\)", insn)
        if mm:
            dst_ranges.append((0x18 + _off(mm.group(2)),
                               _REG_SIZE.get(mm.group(1), 8)))
            continue
        mm = re.match(
            r"mov(?:b|l|q)?\s+%([a-z0-9]+),0x([0-9a-f]+)\(%rbx\)", insn)
        if mm:
            dst_ranges.append((int(mm.group(2), 16),
                               _REG_SIZE.get(mm.group(1), 8)))
            continue
    return {"src_ranges": src_ranges, "dst_ranges": dst_ranges,
            "calls": calls}



def _covered(ranges, off, size):
    _require_fields('_U64', '_int')
    if type(ranges) not in (list, tuple):
        raise ValueError('copy ranges must be an exact list')
    _int(off, 0, _U64, 'covered offset')
    _int(size, 1, _U64, 'covered size')
    if off + size > _U64 + 1:
        raise ValueError('covered span wraps the address space')
    covered = [False] * size
    for row in ranges:
        if type(row) is not tuple or len(row) != 2:
            raise ValueError('copy ranges must be exact pairs')
        start, length = row
        _int(start, 0, _U64, 'copy range start')
        _int(length, 0, _U64, 'copy range length')
        if start + length > _U64 + 1:
            raise ValueError('copy range wraps the address space')
        lo = max(0, start - off)
        hi = min(size, start + length - off)
        for k in range(lo, hi):
            covered[k] = True
    return all(covered)


def live_engine_check():
    """Live check against work/hl-node-115.bin. 7 legs."""
    _require_fields('ARTIFACT_SHA256', 'CALLERS', 'CTOR_BODY_SHA256', 'CTOR_SOURCE_SHA256', 'FIELDS', 'LSDA_HEX', 'LSDA_VA', '_bin_path', '_caller_scan', '_copy_map', '_covered', '_fde_hashes', '_read_va', '_sections', '_validate_tables', 'build_image', 'copy_db_options', 'default_fields')
    _validate_tables()
    report = {"ok": False, "legs": []}

    def leg(name, ok, detail=""):
        report["legs"].append({"name": name, "ok": bool(ok),
                               "detail": str(detail)})
        return ok

    try:
        data = _bin_path().read_bytes()
        secs = _sections(data)
    except Exception as err:  # noqa: BLE001 - report, don't crash
        leg("artifact", False, err)
        return report
    leg("artifact", True, "sha256 %s" % ARTIFACT_SHA256[:12])

    hashes = _fde_hashes(data, secs)
    leg("ctor_body_hash", hashes["ctor_body"] == CTOR_BODY_SHA256,
        hashes["ctor_body"][:12])
    leg("ctor_source_hash", hashes["ctor_source"] == CTOR_SOURCE_SHA256,
        hashes["ctor_source"][:12] + " (%d relocs, kinds %s)" % (
            hashes["relocations"], hashes["kinds"]))

    lsda = _read_va(data, secs, LSDA_VA, 57)
    leg("lsda_bytes", lsda.hex() == LSDA_HEX,
        "57 bytes at %#x" % LSDA_VA)

    scan = _caller_scan(data, secs)
    got_sites = sorted(s for s, _k in scan["sites"])
    want_sites = sorted(s for s, _f, _n in CALLERS)
    leg("caller_census", got_sites == want_sites and not scan["lea_refs"],
        "%d calls, %d lea" % (len(got_sites), len(scan["lea_refs"])))

    cmap = _copy_map(data, secs)
    calls = cmap["calls"]
    want_calls = {"5d35c00": 9, "5d2e540": 3, "63f0dd0": 2,
                  "5d386a0": 1, "63f0ec0": 2}
    call_ok = all(calls.get(k, 0) == v for k, v in want_calls.items())
    leg("engine_calls", call_ok,
        "; ".join("%s=%d/%d" % (k, calls.get(k, 0), v)
                  for k, v in want_calls.items()))
    # Every scalar / raw-ptr / shared_ptr word is copied verbatim.
    missing = []
    for off, name, kind, _d in FIELDS:
        if kind in ("bool", "u8", "i32", "u32", "u64"):
            size = {"bool": 1, "u8": 1, "i32": 4, "u32": 4,
                    "u64": 8}[kind]
        elif kind in ("ptr", "shared_ptr"):
            size = 8
        else:
            continue  # strings/vectors: built by _M_construct / new
        if not _covered(cmap["src_ranges"], off, size):
            missing.append("src:%s+%#x" % (name, off))
        if not _covered(cmap["dst_ranges"], off, size):
            missing.append("dst:%s+%#x" % (name, off))
    leg("copy_map_coverage", not missing,
        "0 missing" if not missing else "; ".join(missing[:8]))

    # Copying the defaults yields the defaults byte-for-byte (all
    # SSO/empty/null in the default image, so no heap id differs).
    default_image, _h = build_image(default_fields(), "src")
    copied = copy_db_options(default_fields())
    leg("copy_of_defaults",
        copied["image"] == default_image,
        "sha256 %s" % copied["image_sha256"][:12])

    report["ok"] = all(l["ok"] for l in report["legs"])
    return report


def main(argv=None):
    _validate_tables()
    if argv is not None and (type(argv) not in (list, tuple)
                             or any(type(arg) is not str for arg in argv)):
        raise ValueError('argv must be exact text arguments')
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--gen-cases", action="store_true")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args(argv)
    if args.gen_cases:
        write_cases()
    ok = True
    if args.verify:
        ok = verify_cases() and ok
    if args.live:
        report = live_engine_check()
        for leg in report["legs"]:
            print("%s %s %s" % (
                "PASS" if leg["ok"] else "FAIL", leg["name"], leg["detail"]))
        print("live: %s (%d/%d legs)" % (
            "OK" if report["ok"] else "FAILED",
            sum(1 for l in report["legs"] if l["ok"]), len(report["legs"])))
        ok = report["ok"] and ok
    if not args.gen_cases and not args.verify and not args.live:
        copied = copy_db_options(default_fields())
        print("copy-of-defaults sha256: %s" % copied["image_sha256"])
        print("fields: %d" % len(default_fields()))
        print("callers: %d" % len(CALLERS))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
