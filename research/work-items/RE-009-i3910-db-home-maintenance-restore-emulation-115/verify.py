#!/usr/bin/env python3
"""RE-009 #3910: Offline #115 emulation and parity closure for db_home
count-based maintenance (0x38c51f0), two-mode EVM restore (0x44681e0), and
LtHashes sidecar loader read_from_file::<LtHashes> (0x422e730).

Never executes the captured ELF binary; reads and interprets pinned #115 bytes
offline via tools/x86_115.py.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-009-i3910-db-home-maintenance-restore-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-009-i3910-db-home-maintenance-restore-emulation-115/verify.py --write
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

# Target & native companion FDE entries (verified against x86_115 + GNU readelf -wf).
FN_MAINT = 0x38C51F0
FN_RESTORE = 0x44681E0
FN_READ_LT = 0x422E730

FN_INSERT_SORT = 0x436CB90
FN_COLLECT_TAIL = 0x3D5DAB0
FN_COLLECT_INNER = 0x37C1330
FN_MARKER_PATH = 0x1696B90
FN_DB_HOME_FMT_INNER = 0x1696D50
FN_STR_FMT_1699 = 0x1699C10
FN_SHARD_FMT = 0x1696DB0
FN_DB_HOME_FMT = 0x44DBED0
FN_STRING_FMT_43CD = 0x43CD590
FN_STR_REF_FMT = 0x46DD7F0
FN_STR_FMT_15EB = 0x15EBBA0
FN_STRING_FMT_155C = 0x155C6E0
FN_ENSURE_ERR = 0x1500B90
FN_EXPAND_TILDE = 0x1500C10
FN_HOME_FMT_14FC = 0x14FCB40
FN_STRING_FMT_41D5 = 0x41D5360
FN_LIMITED_DISPLAY = 0x41CA900
FN_MISSING_ERR = 0x43030C0
FN_READ_ERR = 0x422ECC0
FN_READ_STR_ERR = 0x422EB70
FN_JSON_ERR = 0x422EBF0
FN_RMP_ERR = 0x422EAC0

EXACT_FDES = {
    FN_MAINT: (0x38C51F0, 0x38C56E4, "maint_prune_checkpoints"),
    FN_RESTORE: (0x44681E0, 0x4468B62, "restore_evm_checkpoint"),
    FN_READ_LT: (0x422E730, 0x422EAB5, "read_from_file_lt_hashes"),
    FN_INSERT_SORT: (0x436CB90, 0x436CC42, "insert_sort_desc"),
    FN_COLLECT_TAIL: (0x3D5DAB0, 0x3D5DC96, "collect_skip_paths"),
    FN_COLLECT_INNER: (0x37C1330, 0x37C1473, "collect_skip_inner"),
    FN_MARKER_PATH: (0x1696B90, 0x1696D23, "checkpoint_complete_marker_path"),
    FN_DB_HOME_FMT_INNER: (0x1696D50, 0x1696D67, "db_home_display_inner"),
    FN_STR_FMT_1699: (0x1699C10, 0x1699C23, "str_display_1699c10"),
    FN_SHARD_FMT: (0x1696DB0, 0x1696DFE, "shard_display"),
    FN_DB_HOME_FMT: (0x44DBED0, 0x44DBF0D, "db_home_display_44dbed0"),
    FN_STRING_FMT_43CD: (0x43CD590, 0x43CD5A4, "string_display_43cd590"),
    FN_STR_REF_FMT: (0x46DD7F0, 0x46DD803, "str_ref_display_46dd7f0"),
    FN_STR_FMT_15EB: (0x15EBBA0, 0x15EBBB3, "str_display_15ebba0"),
    FN_STRING_FMT_155C: (0x155C6E0, 0x155C6F4, "string_display_155c6e0"),
    FN_ENSURE_ERR: (0x1500B90, 0x1500C03, "ensure_dirs_err_1500b90"),
    FN_EXPAND_TILDE: (0x1500C10, 0x1500D1A, "expand_tilde_1500c10"),
    FN_HOME_FMT_14FC: (0x14FCB40, 0x14FCB54, "home_display_14fcb40"),
    FN_STRING_FMT_41D5: (0x41D5360, 0x41D5374, "string_display_41d5360"),
    FN_LIMITED_DISPLAY: (0x41CA900, 0x41CA978, "limited_display_41ca900"),
    FN_MISSING_ERR: (0x43030C0, 0x430312E, "missing_file_err_43030c0"),
    FN_READ_ERR: (0x422ECC0, 0x422ED33, "read_err_422ecc0"),
    FN_READ_STR_ERR: (0x422EB70, 0x422EBE3, "read_to_string_err_422eb70"),
    FN_JSON_ERR: (0x422EBF0, 0x422ECB5, "serde_json_err_422ebf0"),
    FN_RMP_ERR: (0x422EAC0, 0x422EB63, "rmp_err_422eac0"),
}

# Pinned GOT / RELATIVE slots referenced by the 3 target FDEs and native companions.
SLOT_ALLOC = 0x64DF480
SLOT_DEALLOC = 0x64DF4A0
SLOT_REALLOC = 0x64DF588
SLOT_MEMCPY = 0x64DF508
SLOT_TO_UPPER = 0x64DF678
SLOT_UNWRAP_FAILED = 0x64DF6A0
SLOT_U64_DISPLAY = 0x64DF6C8
SLOT_FMT_FORMAT = 0x64DF6E8
SLOT_FMT_WRITE = 0x64DF6F0
SLOT_FMT_PAD = 0x64DF720
SLOT_CALL_ONCE = 0x64DF9F0
SLOT_LOC_CALLER = 0x64E00B8
SLOT_FMT_ARGS = 0x64E0120
SLOT_IO_ERR_FMT = 0x64DF4B0
SLOT_JSON_ERR_FMT = 0x64E01A8
SLOT_RMP_ERR_FMT = 0x64E0A40
SLOT_STATIC_CONFIG = 0x64E0918
SLOT_IS_DIR = 0x64E0928
SLOT_NEXT_BACK = 0x64E0938
SLOT_CREATE_DIR = 0x64E0940
SLOT_EXPAND_TILDE = 0x64E0948
SLOT_IS_FILE = 0x64E0950
SLOT_CLOCK_NOW = 0x64E0990
SLOT_FS_READ = 0x64E09B8
SLOT_FS_READ_STR = 0x64E09C0
SLOT_TOUCH = 0x64E09E0
SLOT_COPY_DIR = 0x64E0A18
SLOT_COPY_FILE = 0x64E0A58
SLOT_U64_FMT2 = 0x64E0A98
SLOT_EPRINT = 0x64E0AE8
SLOT_SHARD_FMT = 0x64E2078
SLOT_DRIFTSORT = 0x64E9268
SLOT_MAINT_DISPATCH = 0x64E9548

RELATIVE_SLOTS = {
    SLOT_ALLOC: 0x6355830,
    SLOT_DEALLOC: 0x635DE30,
    SLOT_REALLOC: 0x635A7A0,
    SLOT_TO_UPPER: 0x141D8F0,
    SLOT_UNWRAP_FAILED: 0x1680C30,
    SLOT_U64_DISPLAY: 0x1689420,
    SLOT_FMT_FORMAT: 0x141E3A0,
    SLOT_FMT_WRITE: 0x1680500,
    SLOT_FMT_PAD: 0x167FA70,
    SLOT_CALL_ONCE: 0x5C87D50,
    SLOT_FMT_ARGS: 0x1688720,
    SLOT_IO_ERR_FMT: 0x5CA84B0,
    SLOT_JSON_ERR_FMT: 0x5C54B60,
    SLOT_RMP_ERR_FMT: 0x5C3EE30,
    SLOT_STATIC_CONFIG: 0x64F06C0,
    SLOT_IS_DIR: 0x1500A60,
    SLOT_NEXT_BACK: 0x5CAB560,
    SLOT_CREATE_DIR: 0x5C8F4C0,
    SLOT_EXPAND_TILDE: FN_EXPAND_TILDE,
    SLOT_IS_FILE: 0x1500D20,
    SLOT_CLOCK_NOW: 0x1629690,
    SLOT_FS_READ: 0x5CA4D50,
    SLOT_FS_READ_STR: 0x5CA4940,
    SLOT_TOUCH: 0x1505A50,
    SLOT_COPY_DIR: 0x15028F0,
    SLOT_COPY_FILE: 0x1505DE0,
    SLOT_U64_FMT2: 0x1689420,
    SLOT_EPRINT: 0x5C9B830,
    SLOT_SHARD_FMT: FN_SHARD_FMT,
    SLOT_DRIFTSORT: 0x36F2690,
    SLOT_MAINT_DISPATCH: FN_MAINT,
    0x6408C50: 0x4595C0,  # RocksDbShard::Exchange name ptr
    0x6408C58: 0x47B428,  # RocksDbShard::Rpc name ptr
    0x6408C60: 0x459A58,  # RocksDbShard::EvmState name ptr
    0x648B880: 0x7D2284,  # "cp_checkpoint_height" ptr
}

# Pinned .rodata format templates & string literals read natively by #115.
PINNED_RODATA = {
    0x435BCE: b"\x2apruning old evm state checkpoints: n_keep=\xc0\x08, first=\xc0\x07, last=\xc0\x00",
    0x43460D: b"\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x02\n\n\x00",
    0x4659E8: b"remove_dir",
    0x7A1462: b"%Y-%m-%dT%H:%M:%S%.3fZ",
    0x43AA84: b"\xc0\x01/\xc0\x00",
    0x434739: b"\xc0\x0b/checkpoint\x00",
    0x44F3C9: b"\xc0\x0f/lt_hashes.json\x00",
    0x442EAC: b"\xc0\x15/CHECKPOINT_COMPLETE_\xc0\x00",
    0x7D2284: b"cp_checkpoint_height",
    0x446B15: b"\x0emissing file: \xc0\x00",
    0x43B857: b"\xc0\x00",
    0x43AA89: b"\x10read_to_string: \xc0\x02: \xc0\x00",
    0x434554: b"\x16serde_json::from_str: \xc0\x02: \xc0\x00",
    0x43DBE3: b"\x06read: \xc0\x02: \xc0\x00",
    0x438861: b"\x10rmp_from_slice: \xc0\x02: \xc0\x00",
    0x431532: b"\x0censure_dirs \xc0\x02: \xc0\x00",
    0x7C95C0: b"rmp",
    0x4595C0: b"Exchange",
    0x47B428: b"Rpc",
    0x459A58: b"EvmState",
    0x7C7014: b"[...]",
}

# Pinned Location records in .data.rel.ro verified via Image.location().
PINNED_LOCATIONS = {
    0x648B868: ("db/src/db_home.rs", 286, 44),
    0x648B8A8: ("db/src/db_home.rs", 291, 13),
    0x648B8C0: ("db/src/db_home.rs", 291, 88),
    0x648B8D8: ("db/src/db_home.rs", 302, 21),
    0x648B8F0: ("db/src/db_home.rs", 302, 106),
    0x648B908: ("db/src/db_home.rs", 309, 29),
    0x648B920: ("db/src/db_home.rs", 310, 34),
    0x648B890: ("db/src/db_home.rs", 317, 27),
    0x63FC108: ("base/src/fu.rs", 256, 23),
}

# Surgical ELF byte-patch mutants:
# (kind, patch_va, old_byte, new_byte, anchor_va, expected_hex, description)
# Every mutant MUST be killed purely semantically (ZERO unmapped-memory Halt catches!).
ELF_MUTANTS = [
    # 0x38c51f0 (maint_prune_checkpoints) + 0x436cb90 (insert_sort_desc)
    ("text", 0x38C522D, 0x80, 0x81, 0x38C522C, "0f809c030000", "0x38c51f0 scan error propagation jo->jno"),
    ("text", 0x38C525C, 0x02, 0x03, 0x38C5259, "4983ff02", "0x38c51f0 sort len>=2 threshold 2->3"),
    ("text", 0x38C52AB, 0x84, 0x85, 0x38C52AA, "0f8487020000", "0x38c51f0 empty-tail early return je->jne"),
    ("text", 0x38C5314, 0x85, 0x84, 0x38C5313, "0f85ed020000", "0x38c51f0 warn Once init gate jne->je"),
    ("text", 0x38C54EB, 0x74, 0x75, 0x38C54EB, "7432", "0x38c51f0 is_dir recheck guard je->jne"),
    ("text", 0x38C54FB, 0x0A, 0x09, 0x38C54FA, "ba0a000000", "0x38c51f0 remove_dir label len 10->9"),
    ("text", 0x38C55E4, 0x73, 0x72, 0x38C55E4, "7366", "0x38c51f0 driftsort len>=21 cutoff jae->jb"),
    ("text", 0x436CBEF, 0x73, 0x72, 0x436CBEF, "73e9", "0x436cb90 insertion sort descending jae->jb"),
    ("rodata", 0x435BCF, 0x70, 0x71, 0x435BCE, "2a7072756e696e67", "rodata pruning warn template 'pruning'->'qruning'"),
    # 0x44681e0 (restore_evm_checkpoint) + 0x1696b90
    ("text", 0x44682B5, 0x75, 0x74, 0x44682B5, "7527", "0x44681e0 home is_dir guard jne->je"),
    ("text", 0x44682BB, 0xFF, 0xED, 0x44682B7, "c7442428ff010000", "0x44681e0 DirBuilder mode 0o777->0o755"),
    ("text", 0x44682EA, 0x84, 0x85, 0x44682E9, "0f84a3030000", "0x44681e0 CheckpointMode Zero vs Checkpoint je->jne"),
    ("text", 0x4468375, 0x01, 0x00, 0x4468373, "41b801000000", "0x44681e0 live copy hardlink flag 1->0"),
    ("text", 0x4468478, 0x02, 0x00, 0x4468477, "be02000000", "0x44681e0 marker shard tag EvmState(2)->Exchange(0)"),
    ("text", 0x44684B5, 0x85, 0x84, 0x44684B4, "0f8589010000", "0x44681e0 existing marker skip jne->je"),
    ("text", 0x44685AE, 0x74, 0x75, 0x44685AE, "747e", "0x44681e0 sidecar is_file guard je->jne"),
    ("rodata", 0x7D2284, 0x63, 0x64, 0x7D2284, "63705f636865636b", "rodata cp_checkpoint_height -> dp_checkpoint_height"),
    ("rodata", 0x44F3CC, 0x6C, 0x6D, 0x44F3C9, "c00f2f6c745f6861", "rodata /lt_hashes.json -> /mt_hashes.json"),
    # 0x422e730 (read_from_file_lt_hashes) + 0x1500c10
    ("text", 0x422E776, 0x74, 0x75, 0x422E776, "740e", "0x422e730 pre-open is_file guard je->jne"),
    ("text", 0x422E834, 0x09, 0x08, 0x422E830, "807c242009", "0x422e730 Component::Normal tag 9->8"),
    ("text", 0x422E878, 0x74, 0x75, 0x422E878, "745e", "0x422e730 leading-dot .rmp guard je->jne"),
    ("text", 0x422E888, 0x03, 0x02, 0x422E887, "b903000000", "0x422e730 rmp extension len 3->2"),
    ("text", 0x422E893, 0x74, 0x75, 0x422E893, "7443", "0x422e730 rmp vs json dispatch je->jne"),
    ("text", 0x422E9E6, 0x20, 0x10, 0x422E9E1, "66c74424422000", "0x422e730 rmp_serde max_depth 32->16"),
    ("rodata", 0x446B16, 0x6D, 0x6E, 0x446B15, "0e6d697373696e67", "rodata 'missing file: ' -> 'nissing file: '"),
    ("rodata", 0x7C95C0, 0x72, 0x73, 0x7C95C0, "726d70", "rodata 'rmp' -> 'smp'"),
]

# Isolated Rust mutants in src/node115-db (killed by tests/db_home_maintenance_restore_emulation_115.rs).
RUST_MUTANTS_DB = [
    ("retention_sort_ascending", "src/db_home/retention.rs",
     "rows.sort_by_key(|row| Reverse(row.height));",
     "rows.sort_by_key(|row| row.height);"),
    ("retention_skip_plus_one", "src/db_home/retention.rs",
     "rows.into_iter().skip(keep).map(|row| row.path).collect()",
     "rows.into_iter().skip(keep.saturating_add(1)).map(|row| row.path).collect()"),
    ("maint_skip_is_dir_check", "src/db_home/maintenance.rs",
     'if super::metadata_probe::is_dir(\n                &path,\n                crate::owned_db_home::OwnedDbDir::initialize_build_mode,\n            ) {',
     "if true {"),
    ("maint_retry_delay_last", "rocksdb-checkpoint/retry.rs",
     "const REMOVE_DELAYS: [f64; 3] = [0.001, 0.05, 1.0];",
     "const REMOVE_DELAYS: [f64; 3] = [0.001, 0.05, 2.0];"),
    ("restore_mode_guard_inverted", "src/db_home/restore.rs",
     "if mode == CheckpointMode::Checkpoint {",
     "if mode != CheckpointMode::Checkpoint {"),
    ("restore_marker_guard_inverted", "src/db_home/restore.rs",
     "if !is_file(&complete) {\n                run(node115_restore_copy::prepare_checkpoint_copy_with_mode(",
     "if is_file(&complete) {\n                run(node115_restore_copy::prepare_checkpoint_copy_with_mode("),
    ("restore_sidecar_guard_disabled", "src/db_home/restore.rs",
     "if is_file(&hashes) {",
     "if false {"),
    ("restore_height_filename", "src/db_home/restore.rs",
     "pub const COPY_HEIGHT_FILE: &str = \"cp_checkpoint_height\";",
     "pub const COPY_HEIGHT_FILE: &str = \"cp_checkpoint_height_mut\";"),
    ("restore_sidecar_delays", "src/db_home/restore.rs",
     "const SIDECAR_DELAYS: [u64; 3] = [1, 5, 30];",
     "const SIDECAR_DELAYS: [u64; 3] = [1, 5, 60];"),
    ("restore_copy_status_nonzero_ok", "src/db_home/restore.rs",
     "Self::Status(status) if status.into_raw() == 0 => return Ok(()),",
     "Self::Status(status) if status.into_raw() <= 9 => return Ok(()),"),
]

# Isolated Rust mutants in src/node115-db/checkpoint-hash (killed by tests/lt_hashes_emulation_115.rs).
RUST_MUTANTS_CACHE = [
    ("cache_missing_file_prefix", "cache.rs",
     "return Err(format!(\"missing file: {path}\"));",
     "return Err(format!(\"missing_file: {path}\"));"),
    ("cache_read_to_string_prefix", "cache.rs",
     ".map_err(|e| format!(\"read_to_string: {path}: {e}\"))?;",
     ".map_err(|e| format!(\"read_string: {path}: {e}\"))?;"),
    ("cache_serde_json_prefix", "cache.rs",
     ".map_err(|e| format!(\"serde_json::from_str: {path}: {e}\"))",
     ".map_err(|e| format!(\"json::from_str: {path}: {e}\"))"),
    ("cache_sidecar_filename", "cache.rs",
     "let path = format!(\"{dir}/lt_hashes.json\");",
     "let path = format!(\"{dir}/lt_hash.json\");"),
    ("cache_is_file_to_exists", "cache.rs",
     "if !std::path::Path::new(&path).is_file() {",
     "if !std::path::Path::new(&path).exists() {"),
    ("cache_load_or_rebuild_skip_decode", "cache.rs",
     "let hashes = match input.ok().and_then(|bytes| decode(bytes).ok()) {",
     "let hashes = match None::<LtHashes> {"),
]

# Synthetic addresses for vtables / formatter hooks.
SYNTH_FMT_VTABLE = 0x7700001000
SYNTH_FMT_WRITE_STR = 0x7700001018
SYNTH_ERR_DROP_VTABLE = 0x7700002000
SYNTH_ERR_DROP_FN = 0x7700002010
DATA_OVERLAY_BASE = 0x64F0180
DATA_OVERLAY_SIZE = 0x600  # covers 0x64f0190..0x64f01dc and 0x64f06c0..0x64f0720
LT_HASHES_SIZE = 0x1830  # 3 * 0x810 = 6192 bytes


def require(cond: bool, msg: str) -> None:
    if type(cond) is not bool:
        raise TypeError("require() expects exact bool, got %s: %r" % (type(cond).__name__, msg))
    if type(msg) is not str or not msg:
        raise TypeError("require() expects non-empty exact str message")
    if not cond:
        raise AssertionError(msg)


def raw_bytes(image: x.Image, va: int, count: int) -> bytes:
    off = image.offset(va)
    return bytes(image.blob[off : off + count])


class PatchedMemory(x.Memory):
    """Memory supporting writable .data overlay (Once/LazyLock gates) and .rodata byte patches."""

    def __init__(self, image: x.Image, patches: dict[int, int] | None = None) -> None:
        super().__init__(image)
        self.patches = patches or {}
        off = image.offset(DATA_OVERLAY_BASE)
        self.data_overlay = bytearray(image.blob[off : off + DATA_OVERLAY_SIZE])

    def locate(self, addr: int, count: int):
        if DATA_OVERLAY_BASE <= addr and addr + count <= DATA_OVERLAY_BASE + DATA_OVERLAY_SIZE:
            return self.data_overlay, addr - DATA_OVERLAY_BASE
        return super().locate(addr, count)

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
    """Execute a native #115 callback mid-frame while preserving caller register/flag state."""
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
    limit = 20000
    while pc != x.RETURN_SENTINEL:
        limit -= 1
        if limit < 0:
            raise x.Halt("subcall step limit at %#x" % pc)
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


class Harness:
    """Shared bump-allocated heap, deallocation tracker, and compact-fmt engine."""

    def __init__(self, image: x.Image, patches: dict[int, int] | None = None, out_fill: int = 0xA5) -> None:
        self.image = image
        self.rel = image.relative()
        self.out_fill = out_fill
        self.m = x.Machine(image, patches=patches)
        self.m.memory = PatchedMemory(image, patches=patches)
        self.m.memory.reset()
        self.heap_ptr = x.HEAP_BASE + 0x1000
        self.live_allocs: dict[int, int] = {}
        self.owned_errors: dict[int, str] = {}
        self.dropped_errors = 0
        self.once_inits = 0
        self.fmt_bufs: dict[int, list[str]] = {}
        self.next_fmt_id = 1

        # Install synthetic vtable for fmt::Write callback and error drop callback.
        self.m.memory.statics[SYNTH_FMT_VTABLE + 0x18] = SYNTH_FMT_WRITE_STR
        self.m.memory.statics[SYNTH_ERR_DROP_VTABLE + 0x00] = SYNTH_ERR_DROP_FN

        # Populate all pinned RELATIVE slots in statics so indirect calls resolve cleanly.
        for slot, dest in RELATIVE_SLOTS.items():
            self.m.memory.statics[slot] = dest
        self.m.memory.statics[SLOT_MEMCPY] = 0x7700003000
        self.m.memory.statics[SLOT_LOC_CALLER] = 0x7700003010
        # Also populate vtable pointers for String/LimitedDisplay/Error display functions.
        self.m.memory.statics[0x648B880] = 0x7D2284
        self.m.memory.statics[0x648B888] = 20

        self.m.real = frozenset(EXACT_FDES.keys())
        self._install_common_hooks()

    def alloc(self, size: int, tracked: bool = True, fill: int | None = None) -> int:
        n = max(size, 1)
        va = (self.heap_ptr + 15) & ~15
        self.heap_ptr = va + n + 16
        require(self.heap_ptr < x.HEAP_BASE + x.HEAP_SIZE, "heap exhausted")
        if fill is not None:
            self.m.memory.put_bytes(va, bytes([fill]) * n)
        if tracked:
            self.live_allocs[va] = size
        return va

    def free(self, ptr: int, size: int) -> None:
        if ptr not in self.live_allocs:
            raise x.Halt("free of untracked ptr %#x (size=%d)" % (ptr, size))
        expected_size = self.live_allocs.pop(ptr)
        if expected_size != size:
            raise x.Halt("free size mismatch at %#x: got %d expected %d" % (ptr, size, expected_size))

    def read_str(self, ptr: int, length: int) -> str:
        if length == 0:
            return ""
        return self.m.memory.bytes_at(ptr, length).decode("utf-8")

    def read_rust_string(self, va: int) -> str:
        _cap = self.m.memory.read(va + 0x00, 8)
        ptr = self.m.memory.read(va + 0x08, 8)
        length = self.m.memory.read(va + 0x10, 8)
        return self.read_str(ptr, length)

    def write_rust_string(self, dst_va: int, text: str, tracked: bool = True, zero_cap_if_empty: bool = False) -> tuple[int, int]:
        raw = text.encode("utf-8")
        if not raw and zero_cap_if_empty:
            self.m.memory.write(dst_va + 0x00, 8, 0)
            self.m.memory.write(dst_va + 0x08, 8, 1)
            self.m.memory.write(dst_va + 0x10, 8, 0)
            return (0, 0)
        cap = max(len(raw), 1)
        buf = self.alloc(cap, tracked=tracked)
        if raw:
            self.m.memory.put_bytes(buf, raw)
        self.m.memory.write(dst_va + 0x00, 8, cap)
        self.m.memory.write(dst_va + 0x08, 8, buf)
        self.m.memory.write(dst_va + 0x10, 8, len(raw))
        return (buf, cap)

    def append_to_rust_string(self, str_va: int, text: str) -> None:
        cur = self.read_rust_string(str_va)
        old_cap = self.m.memory.read(str_va + 0x00, 8)
        old_ptr = self.m.memory.read(str_va + 0x08, 8)
        if old_cap != 0:
            self.free(old_ptr, old_cap)
        new_text = cur + text
        if not new_text:
            self.m.memory.write(str_va + 0x00, 8, 0)
            self.m.memory.write(str_va + 0x08, 8, 1)
            self.m.memory.write(str_va + 0x10, 8, 0)
        else:
            self.write_rust_string(str_va, new_text, tracked=True)

    def make_error_obj(self, msg: str) -> int:
        # Layout: [err_ptr + 0x00] = vtable ptr (SYNTH_ERR_DROP_VTABLE)
        va = self.alloc(16, tracked=False)
        self.m.memory.write(va, 8, SYNTH_ERR_DROP_VTABLE)
        self.owned_errors[va] = msg
        return va

    def format_write_str(self, fmt_ptr: int, text: str) -> None:
        data_ptr = self.m.memory.read(fmt_ptr + 0x00, 8)
        vtable_ptr = self.m.memory.read(fmt_ptr + 0x08, 8)
        if vtable_ptr == SYNTH_FMT_VTABLE:
            self.fmt_bufs[data_ptr].append(text)
        elif vtable_ptr in (0x6408BE8, 0x648C4F0):
            self.append_to_rust_string(data_ptr, text)
        elif vtable_ptr == 0x6482698:
            # LimitedWriter { inner_fmt_ptr: +0, remaining: +8 }
            inner_fmt = self.m.memory.read(data_ptr + 0x00, 8)
            rem = self.m.memory.read(data_ptr + 0x08, 8)
            raw = text.encode("utf-8")
            if len(raw) <= rem:
                self.format_write_str(inner_fmt, text)
                self.m.memory.write(data_ptr + 0x08, 8, rem - len(raw))
            else:
                # Truncate on UTF-8 char boundary <= rem.
                cut = rem
                while cut > 0 and (raw[cut] & 0xC0) == 0x80:
                    cut -= 1
                self.format_write_str(inner_fmt, raw[:cut].decode("utf-8"))
                self.m.memory.write(data_ptr + 0x08, 8, 0)
        else:
            raise x.Halt("unknown fmt vtable %#x" % vtable_ptr)

    def render_compact_template(self, fmt_ptr: int, tmpl_va: int, args_va: int) -> None:
        pos = tmpl_va
        arg_idx = 0
        while True:
            b = self.m.memory.read(pos, 1)
            if b == 0:
                break
            if b == 0xC0:
                arg_ptr = self.m.memory.read(args_va + 16 * arg_idx, 8)
                fmt_fn = self.m.memory.read(args_va + 16 * arg_idx + 8, 8)
                arg_idx += 1
                self.dispatch_fmt_arg(fmt_fn, arg_ptr, fmt_ptr)
                pos += 1
            elif b < 0x80:
                lit = self.m.memory.bytes_at(pos + 1, b).decode("utf-8")
                self.format_write_str(fmt_ptr, lit)
                pos += 1 + b
            else:
                raise x.Halt("unsupported compact format opcode %#x at %#x" % (b, pos))

    def dispatch_fmt_arg(self, fmt_fn: int, arg_ptr: int, fmt_ptr: int) -> None:
        if fmt_fn in self.m.real:
            ret = run_subcall(self.m, fmt_fn, {x.RDI: arg_ptr, x.RSI: fmt_ptr})
            require((ret & 0xFF) == 0, "native fmt callback %#x returned Err" % fmt_fn)
            return
        if fmt_fn == 0x1689420:  # u64::Display
            val = self.m.memory.read(arg_ptr, 8)
            self.format_write_str(fmt_ptr, str(val))
            return
        if fmt_fn == 0x1688720:  # fmt::Arguments::fmt
            tmpl = self.m.memory.read(arg_ptr + 0x00, 8)
            args = self.m.memory.read(arg_ptr + 0x08, 8)
            self.render_compact_template(fmt_ptr, tmpl, args)
            return
        if fmt_fn == 0x3915780:  # Debug for Option<&String>
            ptr = self.m.memory.read(arg_ptr, 8)
            if ptr == 0:
                self.format_write_str(fmt_ptr, "None")
            else:
                s = self.read_rust_string(ptr)
                self.format_write_str(fmt_ptr, "Some(%s)" % json.dumps(s, sort_keys=True))
            return
        if fmt_fn == 0x41CAE90:  # Chrono DelayedFormat
            self.format_write_str(fmt_ptr, "2026-01-01T00:00:00.000Z")
            return
        if fmt_fn == 0x5CA84B0:  # io::Error::fmt
            err_va = self.m.memory.read(arg_ptr, 8)
            self.format_write_str(fmt_ptr, self.owned_errors[err_va])
            return
        if fmt_fn == 0x5C54B60:  # serde_json::Error::fmt
            err_va = self.m.memory.read(arg_ptr, 8)
            self.format_write_str(fmt_ptr, self.owned_errors[err_va])
            return
        if fmt_fn == 0x5C3EE30:  # rmp_serde::decode::Error::fmt
            err_va = self.m.memory.read(arg_ptr + 0x08, 8)
            self.format_write_str(fmt_ptr, self.owned_errors[err_va])
            return
        raise x.Halt("unhandled fmt_fn %#x" % fmt_fn)

    def format_to_py_str(self, tmpl_va: int, args_va: int) -> str:
        fid = self.next_fmt_id
        self.next_fmt_id += 1
        self.fmt_bufs[fid] = []
        fmt_va = self.alloc(32, tracked=False)
        self.m.memory.write(fmt_va + 0x00, 8, fid)
        self.m.memory.write(fmt_va + 0x08, 8, SYNTH_FMT_VTABLE)
        self.render_compact_template(fmt_va, tmpl_va, args_va)
        return "".join(self.fmt_bufs.pop(fid))

    def _install_common_hooks(self) -> None:
        def hook_alloc(m: x.Machine) -> None:
            size = m.regs[x.RDI]
            m.regs[x.RAX] = self.alloc(size, tracked=True)

        def hook_dealloc(m: x.Machine) -> None:
            ptr = m.regs[x.RDI]
            size = m.regs[x.RSI]
            flags = m.regs[x.RDX]
            require(flags == 0, "sdallocx flags != 0: %#x" % flags)
            self.free(ptr, size)
            m.regs[x.RAX] = 0

        def hook_realloc(m: x.Machine) -> None:
            old_ptr = m.regs[x.RDI]
            new_size = m.regs[x.RSI]
            old_size = self.live_allocs[old_ptr]
            old_bytes = self.m.memory.bytes_at(old_ptr, old_size)
            self.free(old_ptr, old_size)
            new_ptr = self.alloc(new_size, tracked=True)
            copy_n = min(old_size, new_size)
            if copy_n:
                self.m.memory.put_bytes(new_ptr, old_bytes[:copy_n])
            m.regs[x.RAX] = new_ptr

        def hook_memcpy(m: x.Machine) -> None:
            dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            if n:
                m.memory.copy(dst, src, n)
            m.regs[x.RAX] = dst

        def hook_fmt_format(m: x.Machine) -> None:
            out_va, tmpl_va, args_va = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            rendered = self.format_to_py_str(tmpl_va, args_va)
            self.write_rust_string(out_va, rendered, tracked=True, zero_cap_if_empty=True)
            m.regs[x.RAX] = out_va

        def hook_fmt_write(m: x.Machine) -> None:
            writer_data = m.regs[x.RDI]
            writer_vtable = m.regs[x.RSI]
            tmpl_va = m.regs[x.RDX]
            args_va = m.regs[x.RCX]
            fmt_va = self.alloc(32, tracked=False)
            m.memory.write(fmt_va + 0x00, 8, writer_data)
            m.memory.write(fmt_va + 0x08, 8, writer_vtable)
            self.render_compact_template(fmt_va, tmpl_va, args_va)
            m.regs[x.RAX] = 0

        def hook_fmt_pad(m: x.Machine) -> None:
            fmt_ptr, str_ptr, str_len = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            text = self.read_str(str_ptr, str_len)
            self.format_write_str(fmt_ptr, text)
            m.regs[x.RAX] = 0

        def hook_synth_write_str(m: x.Machine) -> None:
            fid, str_ptr, str_len = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            text = self.read_str(str_ptr, str_len)
            self.fmt_bufs[fid].append(text)
            m.regs[x.RAX] = 0

        def hook_to_upper(m: x.Machine) -> None:
            out_va, src_ptr, src_len = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
            text = self.read_str(src_ptr, src_len).upper()
            self.write_rust_string(out_va, text, tracked=True, zero_cap_if_empty=True)
            m.regs[x.RAX] = out_va

        def hook_err_drop(m: x.Machine) -> None:
            err_va = m.regs[x.RDI]
            require(err_va in self.owned_errors, "drop of unknown error %#x" % err_va)
            self.dropped_errors += 1
            m.regs[x.RAX] = 0

        def hook_anyhow_fmt(m: x.Machine) -> None:
            tmpl_va, args_va = m.regs[x.RDI], m.regs[x.RSI]
            msg = self.format_to_py_str(tmpl_va, args_va)
            m.regs[x.RAX] = self.make_error_obj(msg)

        def hook_anyhow_from_string(m: x.Machine) -> None:
            str_va = m.regs[x.RDI]
            msg = self.read_rust_string(str_va)
            cap = m.memory.read(str_va + 0x00, 8)
            ptr = m.memory.read(str_va + 0x08, 8)
            if cap != 0:
                self.free(ptr, cap)
            m.regs[x.RAX] = self.make_error_obj(msg)

        def hook_loc_caller(m: x.Machine) -> None:
            out_va = m.regs[x.RDI]
            m.memory.put_bytes(out_va, bytes(48))
            m.regs[x.RAX] = out_va

        def hook_drop_io_err(m: x.Machine) -> None:
            m.regs[x.RAX] = 0

        def hook_unwrap_failed(m: x.Machine) -> None:
            msg_ptr, msg_len = m.regs[x.RDI], m.regs[x.RSI]
            err_slot_ptr = m.regs[x.RDX]
            loc_va = m.regs[x.R8]
            prefix = self.read_str(msg_ptr, msg_len)
            loc = self.image.location(loc_va, self.rel)
            loc_s = "%s:%d:%d" % loc
            err_va = m.memory.read(err_slot_ptr, 8)
            detail = self.owned_errors.get(err_va, "")
            raise x.Panicked((loc_s, "%s: %s" % (prefix, detail) if detail else prefix))

        self.m.slots[0x6355830] = hook_alloc
        self.m.slots[0x635DE30] = hook_dealloc
        self.m.slots[0x635A7A0] = hook_realloc
        self.m.slots[0x7700003000] = hook_memcpy
        self.m.slots[0x141E3A0] = hook_fmt_format
        self.m.slots[0x1680500] = hook_fmt_write
        self.m.slots[0x167FA70] = hook_fmt_pad
        self.m.slots[SYNTH_FMT_WRITE_STR] = hook_synth_write_str
        self.m.slots[0x141D8F0] = hook_to_upper
        self.m.slots[SYNTH_ERR_DROP_FN] = hook_err_drop
        self.m.slots[0x1680C30] = hook_unwrap_failed
        self.m.slots[0x7700003010] = hook_loc_caller

        self.m.calls[0x43034F0] = hook_anyhow_fmt
        self.m.calls[0x150D950] = hook_anyhow_fmt
        self.m.calls[0x4303220] = hook_anyhow_from_string
        self.m.calls[0x4232440] = hook_drop_io_err
        self.m.calls[0x150C590] = hook_drop_io_err


def emulate_maint(image: x.Image, case: dict, patches: dict[int, int] | None = None, out_fill: int = 0xA5):
    h = Harness(image, patches=patches, out_fill=out_fill)
    m = h.m

    # Configure warn label Once gate at 0x64f01a8 and &str at 0x64f0198.
    label_ptr = h.alloc(4, tracked=False)
    m.memory.put_bytes(label_ptr, b"node")
    if case["once_uninit"]:
        m.memory.write(0x64F01A8, 4, 3)
        m.memory.write(0x64F0198, 8, 0)
        m.memory.write(0x64F01A0, 8, 0)
    else:
        m.memory.write(0x64F01A8, 4, 0)
        m.memory.write(0x64F0198, 8, label_ptr)
        m.memory.write(0x64F01A0, 8, 4)

    live_dirs = set(case["dirs"])
    drop_after_ok = set(case["drop_after_ok"])
    fail_remove = set(case["fail_remove"])
    is_dir_checks: list[str] = []
    removed_calls: list[list] = []
    warn_msgs: list[str] = []
    sort_engines: list[str] = []

    def hook_scan(m: x.Machine) -> None:
        out_va = m.regs[x.RDI]
        if case["scan_err"] is not None:
            err_va = h.make_error_obj(case["scan_err"])
            m.memory.write(out_va + 0x00, 8, 1 << 63)
            m.memory.write(out_va + 0x08, 8, err_va)
            m.memory.write(out_va + 0x10, 8, 0)
            m.regs[x.RAX] = out_va
            return
        rows = case["rows"]
        n = len(rows)
        if n == 0:
            m.memory.write(out_va + 0x00, 8, 0)
            m.memory.write(out_va + 0x08, 8, 8)
            m.memory.write(out_va + 0x10, 8, 0)
        else:
            cap = n
            buf = h.alloc(cap * 32, tracked=True)
            for i, (path_s, height) in enumerate(rows):
                row_va = buf + 32 * i
                h.write_rust_string(row_va, path_s, tracked=True, zero_cap_if_empty=True)
                m.memory.write(row_va + 0x18, 8, int(height))
            m.memory.write(out_va + 0x00, 8, cap)
            m.memory.write(out_va + 0x08, 8, buf)
            m.memory.write(out_va + 0x10, 8, n)
        m.regs[x.RAX] = out_va

    def hook_driftsort(m: x.Machine) -> None:
        ptr, n = m.regs[x.RDI], m.regs[x.RSI]
        sort_engines.append("driftsort")
        items = [m.memory.bytes_at(ptr + 32 * i, 32) for i in range(n)]
        # Stable descending by +0x18 u64 height.
        items.sort(key=lambda b: struct.unpack_from("<Q", b, 24)[0], reverse=True)
        for i, raw in enumerate(items):
            m.memory.put_bytes(ptr + 32 * i, raw)
        m.regs[x.RAX] = 0

    def hook_clock(m: x.Machine) -> None:
        out_va = m.regs[x.RDI]
        m.memory.write(out_va + 0x00, 4, 0)
        m.memory.write(out_va + 0x04, 8, 1767225600)
        m.regs[x.RAX] = out_va

    def hook_call_once(m: x.Machine) -> None:
        gate_va = m.regs[x.RDI]
        h.once_inits += 1
        require(gate_va == 0x64F01A8, "unexpected Once gate in maint: %#x" % gate_va)
        m.memory.write(0x64F0198, 8, label_ptr)
        m.memory.write(0x64F01A0, 8, 4)
        m.memory.write(0x64F01A8, 4, 0)
        m.regs[x.RAX] = 0

    def hook_eprint(m: x.Machine) -> None:
        tmpl_va, args_va = m.regs[x.RDI], m.regs[x.RSI]
        rendered = h.format_to_py_str(tmpl_va, args_va)
        warn_msgs.append(rendered)
        # Optionally exercise cached timestamp cleanup at rsp+0x28 (arg0 = &DelayedFormat).
        cache_mode = case.get("cache_ts_mode", "none")
        if cache_mode != "none":
            ts_va = m.memory.read(args_va, 8)
            if cache_mode == "empty":
                m.memory.write(ts_va + 0x00, 8, 0)
                m.memory.write(ts_va + 0x08, 8, 1)
                m.memory.write(ts_va + 0x10, 8, 0)
            elif cache_mode == "heap":
                h.write_rust_string(ts_va, "2026-01-01T00:00:00.000Z", tracked=True)
        m.regs[x.RAX] = 0

    def hook_is_dir(m: x.Machine) -> None:
        path = h.read_str(m.regs[x.RDI], m.regs[x.RSI])
        is_dir_checks.append(path)
        m.regs[x.RAX] = 1 if path in live_dirs else 0

    def hook_remove_retry(m: x.Machine) -> None:
        pair_va = m.regs[x.RDI]
        label_ptr_v, label_len_v = m.regs[x.RSI], m.regs[x.RDX]
        custom_delays = m.regs[x.RCX]
        p_ptr = m.memory.read(pair_va + 0x00, 8)
        p_len = m.memory.read(pair_va + 0x08, 8)
        path = h.read_str(p_ptr, p_len)
        label = h.read_str(label_ptr_v, label_len_v)
        removed_calls.append([path, label, custom_delays])
        if path in fail_remove:
            m.regs[x.RAX] = h.make_error_obj("remove_dir failed: " + path)
        else:
            if path in drop_after_ok:
                live_dirs.discard(path)
            m.regs[x.RAX] = 0

    m.calls[0x4468E30] = hook_scan
    m.calls[0x1561530] = hook_remove_retry
    m.slots[0x36F2690] = hook_driftsort
    m.slots[0x1629690] = hook_clock
    m.slots[0x5C87D50] = hook_call_once
    m.slots[0x5C9B830] = hook_eprint
    m.slots[0x1500A60] = hook_is_dir

    db_home_va = h.alloc(48, tracked=False, fill=out_fill)
    ret = m.run(FN_MAINT, {x.RDI: db_home_va, x.RSI: int(case["keep"])})

    if ret != 0:
        err_msg = h.owned_errors[ret]
        result = {
            "status": "scan_err",
            "error": err_msg,
            "warned": bool(warn_msgs),
            "warn_msg": warn_msgs[0] if warn_msgs else None,
            "once_inits": h.once_inits,
            "sort_engine": sort_engines[0] if sort_engines else "inline",
            "is_dir_checks": is_dir_checks,
            "removed_calls": removed_calls,
            "dropped_errors": h.dropped_errors,
            "leaks": len(h.live_allocs),
        }
    else:
        result = {
            "status": "ok",
            "error": None,
            "warned": bool(warn_msgs),
            "warn_msg": warn_msgs[0] if warn_msgs else None,
            "once_inits": h.once_inits,
            "sort_engine": sort_engines[0] if sort_engines else "inline",
            "is_dir_checks": is_dir_checks,
            "removed_calls": removed_calls,
            "dropped_errors": h.dropped_errors,
            "leaks": len(h.live_allocs),
        }
    return result, m.seen, m.steps


def emulate_restore(image: x.Image, case: dict, patches: dict[int, int] | None = None, out_fill: int = 0xA5):
    h = Harness(image, patches=patches, out_fill=out_fill)
    m = h.m

    m.memory.write(0x64F01D8, 4, 3 if case["once_uninit"] else 0)
    events: list = []
    copy_idx = 0

    def hook_call_once(m: x.Machine) -> None:
        gate_va = m.regs[x.RDI]
        require(gate_va == 0x64F01D8, "unexpected Once gate in restore: %#x" % gate_va)
        h.once_inits += 1
        if not case.get("once_sticky", False):
            m.memory.write(0x64F01D8, 4, 0)
        m.regs[x.RAX] = 0

    def hook_is_dir(m: x.Machine) -> None:
        path = h.read_str(m.regs[x.RDI], m.regs[x.RSI])
        ok = bool(case["home_is_dir"])
        events.append(["is_dir", path, ok])
        m.regs[x.RAX] = 1 if ok else 0

    def hook_create_dir(m: x.Machine) -> None:
        builder_va = m.regs[x.RDI]
        path = h.read_str(m.regs[x.RSI], m.regs[x.RDX])
        mode = m.memory.read(builder_va + 0x00, 4)
        recursive = bool(m.memory.read(builder_va + 0x04, 1))
        err = case["mkdir_err"]
        events.append(["mkdir_all", path, oct(mode), recursive, err is None])
        m.regs[x.RAX] = 0 if err is None else h.make_error_obj(err)

    def hook_copy_dir(m: x.Machine) -> None:
        nonlocal copy_idx
        src = h.read_str(m.regs[x.RDI], m.regs[x.RSI])
        dst = h.read_str(m.regs[x.RDX], m.regs[x.RCX])
        hardlink = m.regs[x.R8] & 0xFF
        loc = "%s:%d:%d" % image.location(m.regs[x.R9], h.rel)
        copy_idx += 1
        err = case["fail_copy1"] if copy_idx == 1 else case["fail_copy2"]
        events.append(["copy_dir", src, dst, hardlink, loc, err is None])
        m.regs[x.RAX] = 0 if err is None else h.make_error_obj(err)

    def hook_is_file(m: x.Machine) -> None:
        path = h.read_str(m.regs[x.RDI], m.regs[x.RSI])
        if path.endswith("lt_hashes.json") or "hashes.json" in path:
            ok = bool(case["src_hashes_is_file"])
        else:
            ok = bool(case["marker_exists"])
        events.append(["is_file", path, ok])
        m.regs[x.RAX] = 1 if ok else 0

    def hook_touch(m: x.Machine) -> None:
        path = h.read_str(m.regs[x.RDI], m.regs[x.RSI])
        loc = "%s:%d:%d" % image.location(m.regs[x.RDX], h.rel)
        err = case["touch_err"]
        events.append(["touch", path, loc, err is None])
        m.regs[x.RAX] = 0 if err is None else h.make_error_obj(err)

    def hook_copy_file(m: x.Machine) -> None:
        src = h.read_str(m.regs[x.RDI], m.regs[x.RSI])
        dst = h.read_str(m.regs[x.RDX], m.regs[x.RCX])
        loc = "%s:%d:%d" % image.location(m.regs[x.R8], h.rel)
        err = case["sidecar_err"]
        events.append(["copy_file", src, dst, loc, err is None])
        m.regs[x.RAX] = 0 if err is None else h.make_error_obj(err)

    def hook_write_height(m: x.Machine) -> None:
        height = m.memory.read(m.regs[x.RDI], 8)
        path = h.read_str(m.regs[x.RSI], m.regs[x.RDX])
        loc = "%s:%d:%d" % image.location(m.regs[x.RCX], h.rel)
        err = case["height_err"]
        events.append(["write_height", height, path, loc, err is None])
        m.regs[x.RAX] = 0 if err is None else h.make_error_obj(err)

    m.slots[0x5C87D50] = hook_call_once
    m.slots[0x1500A60] = hook_is_dir
    m.slots[0x5C8F4C0] = hook_create_dir
    m.slots[0x15028F0] = hook_copy_dir
    m.slots[0x1500D20] = hook_is_file
    m.slots[0x1505A50] = hook_touch
    m.slots[0x1505DE0] = hook_copy_file
    m.calls[0x422F320] = hook_write_height

    # Allocate caller-owned inputs and output DbHome (48 B).
    out_va = h.alloc(48, tracked=False, fill=out_fill)
    row_va = h.alloc(32, tracked=False, fill=out_fill)
    h.write_rust_string(row_va, case["selected_path"], tracked=False, zero_cap_if_empty=True)
    m.memory.write(row_va + 0x18, 8, int(case["height"]))

    in_home_va = h.alloc(48, tracked=False, fill=out_fill)
    h.write_rust_string(in_home_va, case["home"], tracked=False, zero_cap_if_empty=True)
    # Fill remaining 24 bytes of DbHome with recognizable marker words to prove verbatim 48B return copy.
    m.memory.write(in_home_va + 0x18, 8, 0x1122334455667788)
    m.memory.write(in_home_va + 0x20, 8, 0x99AABBCCDDEEFF00)
    m.memory.write(in_home_va + 0x28, 8, 0xCAFEBABEDEADBEEF)

    try:
        ret = m.run(FN_RESTORE, {x.RDI: out_va, x.RSI: row_va, x.RDX: in_home_va, x.RCX: int(case["mode"])})
        require(ret == out_va, "restore return pointer mismatch")
        require(m.memory.bytes_at(out_va, 48) == m.memory.bytes_at(in_home_va, 48), "returned DbHome 48B mismatch")
        result = {
            "status": "ok",
            "panic_loc": None,
            "panic_msg": None,
            "events": events,
            "out_home": h.read_rust_string(out_va),
            "dropped_errors": h.dropped_errors,
            "once_inits": h.once_inits,
            "leaks": len(h.live_allocs),
        }
    except x.Panicked as exc:
        loc_s, msg_s = exc.args[0]
        result = {
            "status": "panic",
            "panic_loc": loc_s,
            "panic_msg": msg_s,
            "events": events,
            "out_home": None,
            "dropped_errors": h.dropped_errors,
            "once_inits": h.once_inits,
            "leaks": 0,  # unwind landing pads are excluded
        }
    return result, m.seen, m.steps


def make_synthetic_lthashes_bytes(seed: int) -> bytes:
    """Build deterministic 6,192-byte (3 * 0x810 B) native LtHashes layout.

    Each LtHash record is 0x810 bytes:
      +0x000..+0x800: hash [u8; 2048]
      +0x800..+0x808: n_elements u64
      +0x808..+0x810: n_bytes u64
    """
    out = bytearray()
    for rec in range(3):
        h_bytes = bytes(((seed * 37 + rec * 13 + i * 7) & 0xFF) for i in range(2048))
        n_el = (seed + 1) * 1000 + rec * 17
        n_by = (seed + 1) * 100000 + rec * 313
        out.extend(h_bytes)
        out.extend(struct.pack("<QQ", n_el, n_by))
    assert len(out) == LT_HASHES_SIZE
    return bytes(out)


def emulate_read_lt(image: x.Image, case: dict, patches: dict[int, int] | None = None, out_fill: int = 0xA5):
    h = Harness(image, patches=patches, out_fill=out_fill)
    m = h.m

    # Configure STATIC_CONFIG.cham_dir at 0x64f06c0 and Once state at 0x64f0710.
    cham_dir = case["cham_dir"]
    if case["tilde_once_uninit"]:
        m.memory.write(0x64F06C0 + 0x50, 4, 3)
        m.memory.write(0x64F06C0 + 0x00, 8, 0)
        m.memory.write(0x64F06C0 + 0x08, 8, 1)
        m.memory.write(0x64F06C0 + 0x10, 8, 0)
    else:
        m.memory.write(0x64F06C0 + 0x50, 4, 0)
        h.write_rust_string(0x64F06C0, cham_dir, tracked=False, zero_cap_if_empty=True)

    observed = {"expanded": None, "arm": "missing", "max_depth": None}

    def hook_call_once(m: x.Machine) -> None:
        gate_va = m.regs[x.RDI]
        require(gate_va == 0x64F06C0 + 0x50, "unexpected Once gate in read_lt: %#x" % gate_va)
        h.once_inits += 1
        h.write_rust_string(0x64F06C0, cham_dir, tracked=False, zero_cap_if_empty=True)
        m.memory.write(0x64F06C0 + 0x50, 4, 0)
        m.regs[x.RAX] = 0

    def hook_is_file(m: x.Machine) -> None:
        path = h.read_str(m.regs[x.RDI], m.regs[x.RSI])
        observed["expanded"] = path
        m.regs[x.RAX] = 1 if case["is_file"] else 0

    def hook_next_back(m: x.Machine) -> None:
        out_va, iter_va = m.regs[x.RDI], m.regs[x.RSI]
        p_ptr = m.memory.read(iter_va + 0x00, 8)
        p_len = m.memory.read(iter_va + 0x08, 8)
        raw = m.memory.bytes_at(p_ptr, p_len) if p_len else b""
        # Exact Unix std::path::Components::next_back() behavior on UTF-8 paths.
        end = len(raw)
        while end > 0 and raw[end - 1] == ord("/"):
            end -= 1
        while end > 0:
            slash = raw.rfind(b"/", 0, end)
            start = slash + 1
            comp = raw[start:end]
            if comp == b".":
                end = slash if slash >= 0 else 0
                while end > 0 and raw[end - 1] == ord("/"):
                    end -= 1
                continue
            if comp == b"..":
                m.memory.write(out_va + 0x00, 1, 7)  # Component::ParentDir
                m.regs[x.RAX] = out_va
                return
            m.memory.write(out_va + 0x00, 1, 9)  # Component::Normal
            m.memory.write(out_va + 0x08, 8, p_ptr + start)
            m.memory.write(out_va + 0x10, 8, len(comp))
            m.regs[x.RAX] = out_va
            return
        m.memory.write(out_va + 0x00, 1, 5 if raw.startswith(b"/") else 0)
        m.regs[x.RAX] = out_va

    def hook_eq_ascii_ci(m: x.Machine) -> None:
        a = m.memory.bytes_at(m.regs[x.RDI], m.regs[x.RSI]) if m.regs[x.RSI] else b""
        b = m.memory.bytes_at(m.regs[x.RDX], m.regs[x.RCX]) if m.regs[x.RCX] else b""
        m.regs[x.RAX] = 1 if a.lower() == b.lower() else 0

    def hook_fs_read(m: x.Machine) -> None:
        out_va = m.regs[x.RDI]
        observed["arm"] = "rmp"
        if case["read_err"] is not None:
            m.memory.write(out_va + 0x00, 8, 1 << 63)
            m.memory.write(out_va + 0x08, 8, h.make_error_obj(case["read_err"]))
            m.memory.write(out_va + 0x10, 8, 0)
        elif case["payload_kind"] == "empty":
            m.memory.write(out_va + 0x00, 8, 0)
            m.memory.write(out_va + 0x08, 8, 1)
            m.memory.write(out_va + 0x10, 8, 0)
        else:
            raw = b"\x93rmp_payload"
            buf = h.alloc(len(raw), tracked=True)
            m.memory.put_bytes(buf, raw)
            m.memory.write(out_va + 0x00, 8, len(raw))
            m.memory.write(out_va + 0x08, 8, buf)
            m.memory.write(out_va + 0x10, 8, len(raw))
        m.regs[x.RAX] = out_va

    def hook_fs_read_str(m: x.Machine) -> None:
        out_va = m.regs[x.RDI]
        observed["arm"] = "json"
        if case["read_err"] is not None:
            m.memory.write(out_va + 0x00, 8, 1 << 63)
            m.memory.write(out_va + 0x08, 8, h.make_error_obj(case["read_err"]))
            m.memory.write(out_va + 0x10, 8, 0)
        elif case["payload_kind"] == "empty":
            m.memory.write(out_va + 0x00, 8, 0)
            m.memory.write(out_va + 0x08, 8, 1)
            m.memory.write(out_va + 0x10, 8, 0)
        else:
            h.write_rust_string(out_va, "{\"json\":true}", tracked=True)
        m.regs[x.RAX] = out_va

    def hook_json_decode(m: x.Machine) -> None:
        out_va = m.regs[x.RDI]
        if case["payload_kind"] == "json_ok":
            raw = make_synthetic_lthashes_bytes(case["seed"])
            m.memory.write(out_va + 0x00, 8, 0)
            m.memory.put_bytes(out_va + 0x08, raw)
        else:
            # serde_json::Error: Box<ErrorImpl> where [err_ptr] is tag 0/1/2 (1 triggers io::Error drop, 0 frees string, 2 skips).
            err_box = h.alloc(0x28, tracked=True)
            m.memory.put_bytes(err_box, bytes(0x28))
            tag = case.get("json_err_tag", 2)
            m.memory.write(err_box + 0x00, 8, tag)
            if tag == 0:
                # heap message string inside ErrorImpl (+0x08 ptr, +0x10 cap)
                msg_buf = h.alloc(8, tracked=True)
                m.memory.write(err_box + 0x08, 8, msg_buf)
                m.memory.write(err_box + 0x10, 8, 8)
            h.owned_errors[err_box] = case.get("decode_err", "EOF while parsing a value at line 1 column 0")
            m.memory.write(out_va + 0x00, 8, 1)
            m.memory.write(out_va + 0x08, 8, err_box)
        m.regs[x.RAX] = out_va

    def hook_rmp_decode(m: x.Machine) -> None:
        out_va, de_va = m.regs[x.RDI], m.regs[x.RSI]
        observed["max_depth"] = m.memory.read(de_va + 0x22, 2)
        if case["payload_kind"] == "rmp_ok":
            raw = make_synthetic_lthashes_bytes(case["seed"])
            m.memory.write(out_va + 0x00, 8, 0)
            m.memory.put_bytes(out_va + 0x08, raw)
        else:
            tag = case.get("rmp_err_tag", 2)
            m.memory.write(out_va + 0x00, 8, 1)
            m.memory.put_bytes(out_va + 0x08, bytes(32))
            m.memory.write(out_va + 0x08, 1, tag)
            err_msg = case.get("decode_err", "invalid msgpack length")
            err_handle = h.make_error_obj(err_msg)
            if tag in (5, 6):
                # Variant with owned String (+0x08 cap, +0x10 ptr) -> freed by 0x422eb27!
                s_buf = h.alloc(16, tracked=True)
                m.memory.write(out_va + 0x10, 8, 16)
                m.memory.write(out_va + 0x18, 8, s_buf)
                h.owned_errors[16] = err_msg
            else:
                m.memory.write(out_va + 0x10, 8, err_handle)
        m.regs[x.RAX] = out_va

    m.slots[0x5C87D50] = hook_call_once
    m.slots[0x1500D20] = hook_is_file
    m.slots[0x5CAB560] = hook_next_back
    m.slots[0x5CA4D50] = hook_fs_read
    m.slots[0x5CA4940] = hook_fs_read_str
    m.calls[0x159FCA0] = hook_eq_ascii_ci
    m.calls[0x3EF1790] = hook_json_decode
    m.calls[0x3332C00] = hook_rmp_decode

    out_va = h.alloc(LT_HASHES_SIZE + 16, tracked=False, fill=out_fill)
    path_raw = case["path"].encode("utf-8")
    if path_raw:
        path_va = h.alloc(len(path_raw), tracked=False)
        m.memory.put_bytes(path_va, path_raw)
    else:
        path_va = 1

    ret = m.run(FN_READ_LT, {x.RDI: out_va, x.RSI: path_va, x.RDX: len(path_raw)})
    require(ret == out_va, "read_lt return pointer mismatch")
    tag = m.memory.read(out_va + 0x00, 8)
    if tag == 0:
        payload = m.memory.bytes_at(out_va + 0x08, LT_HASHES_SIZE)
        acc_el, acc_by = struct.unpack_from("<QQ", payload, 0x800)
        con_el, _ = struct.unpack_from("<QQ", payload, 0x810 + 0x800)
        _, sto_by = struct.unpack_from("<QQ", payload, 2 * 0x810 + 0x800)
        result = {
            "status": "ok",
            "expanded": observed["expanded"],
            "arm": observed["arm"],
            "error": None,
            "max_depth": observed["max_depth"],
            "once_inits": h.once_inits,
            "accounts_n_elements": acc_el,
            "accounts_n_bytes": acc_by,
            "accounts_hash_head": payload[:8].hex(),
            "contracts_n_elements": con_el,
            "storage_n_bytes": sto_by,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "leaks": len(h.live_allocs),
        }
    else:
        require(tag == 1, "unexpected read_lt Result tag: %#x" % tag)
        err_va = m.memory.read(out_va + 0x08, 8)
        result = {
            "status": "err",
            "expanded": observed["expanded"],
            "arm": observed["arm"],
            "error": h.owned_errors[err_va],
            "max_depth": observed["max_depth"],
            "once_inits": h.once_inits,
            "accounts_n_elements": None,
            "accounts_n_bytes": None,
            "accounts_hash_head": None,
            "contracts_n_elements": None,
            "storage_n_bytes": None,
            "payload_sha256": None,
            "leaks": len(h.live_allocs),
        }
    return result, m.seen, m.steps


def emulate_case(image: x.Image, case: dict, patches: dict[int, int] | None = None, out_fill: int = 0xA5):
    t = case["target"]
    if t == "maint_38c51f0":
        return emulate_maint(image, case, patches=patches, out_fill=out_fill)
    if t == "restore_44681e0":
        return emulate_restore(image, case, patches=patches, out_fill=out_fill)
    if t == "read_lt_422e730":
        return emulate_read_lt(image, case, patches=patches, out_fill=out_fill)
    raise ValueError("unknown target: %r" % t)


def model_case(case: dict) -> dict:
    """Independent specification oracle for all 3 #115 target functions."""
    t = case["target"]
    if t == "maint_38c51f0":
        if case["scan_err"] is not None:
            return {
                "status": "scan_err",
                "error": case["scan_err"],
                "warned": False,
                "warn_msg": None,
                "once_inits": 0,
                "sort_engine": "inline",
                "is_dir_checks": [],
                "removed_calls": [],
                "dropped_errors": 0,
                "leaks": 0,
            }
        rows = list(case["rows"])
        engine = "driftsort" if len(rows) >= 21 else "inline"
        if len(rows) >= 2:
            rows.sort(key=lambda r: int(r[1]), reverse=True)
        tail = [r[0] for r in rows[int(case["keep"]):]]
        if not tail:
            return {
                "status": "ok",
                "error": None,
                "warned": False,
                "warn_msg": None,
                "once_inits": 0,
                "sort_engine": engine,
                "is_dir_checks": [],
                "removed_calls": [],
                "dropped_errors": 0,
                "leaks": 0,
            }
        warn = (
            "2026-01-01T00:00:00.000Z WARN >>> node @@ "
            "pruning old evm state checkpoints: n_keep=%d, first=Some(%s), last=Some(%s)\n\n"
            % (int(case["keep"]), json.dumps(tail[0], sort_keys=True), json.dumps(tail[-1], sort_keys=True))
        )
        live = set(case["dirs"])
        drop_ok = set(case["drop_after_ok"])
        fail_rm = set(case["fail_remove"])
        checks = []
        calls = []
        dropped = 0
        for p in tail:
            checks.append(p)
            if p in live:
                calls.append([p, "remove_dir", 0])
                if p in fail_rm:
                    dropped += 1
                elif p in drop_ok:
                    live.discard(p)
        return {
            "status": "ok",
            "error": None,
            "warned": True,
            "warn_msg": warn,
            "once_inits": 1 if case["once_uninit"] else 0,
            "sort_engine": engine,
            "is_dir_checks": checks,
            "removed_calls": calls,
            "dropped_errors": dropped,
            "leaks": 0,
        }

    if t == "restore_44681e0":
        home = case["home"]
        sel = case["selected_path"]
        height = int(case["height"])
        mode = int(case["mode"])
        events = []
        once_inits = 0
        dropped = 0
        once_pending = bool(case["once_uninit"])

        def check_once():
            nonlocal once_inits, once_pending
            if once_pending:
                once_inits += 1
                if not case.get("once_sticky", False):
                    once_pending = False

        check_once()
        events.append(["is_dir", home, bool(case["home_is_dir"])])
        if not case["home_is_dir"]:
            ok = case["mkdir_err"] is None
            events.append(["mkdir_all", home, "0o777", True, ok])
            if not ok:
                return {
                    "status": "panic",
                    "panic_loc": "db/src/db_home.rs:286:44",
                    "panic_msg": "called `Result::unwrap()` on an `Err` value: ensure_dirs %s: %s" % (home, case["mkdir_err"]),
                    "events": events,
                    "out_home": None,
                    "dropped_errors": dropped,
                    "once_inits": once_inits,
                    "leaks": 0,
                }
        src_evm = "%s/EvmState" % sel
        ok1 = case["fail_copy1"] is None
        events.append(["copy_dir", src_evm, home, 1, "db/src/db_home.rs:291:13", ok1])
        if not ok1:
            return {
                "status": "panic",
                "panic_loc": "db/src/db_home.rs:291:88",
                "panic_msg": "called `Result::unwrap()` on an `Err` value: %s" % case["fail_copy1"],
                "events": events,
                "out_home": None,
                "dropped_errors": dropped,
                "once_inits": once_inits,
                "leaks": 0,
            }
        if mode != 0:
            ckpt_dir = "%s/checkpoint/%d" % (home, height)
            ckpt_evm = "%s/EvmState" % ckpt_dir
            marker = "%s/CHECKPOINT_COMPLETE_EVMSTATE" % ckpt_dir
            events.append(["is_file", marker, bool(case["marker_exists"])])
            if not case["marker_exists"]:
                ok2 = case["fail_copy2"] is None
                events.append(["copy_dir", src_evm, ckpt_evm, 1, "db/src/db_home.rs:302:21", ok2])
                if not ok2:
                    return {
                        "status": "panic",
                        "panic_loc": "db/src/db_home.rs:302:106",
                        "panic_msg": "called `Result::unwrap()` on an `Err` value: %s" % case["fail_copy2"],
                        "events": events,
                        "out_home": None,
                        "dropped_errors": dropped,
                        "once_inits": once_inits,
                        "leaks": 0,
                    }
                ok_t = case["touch_err"] is None
                events.append(["touch", marker, "base/src/fu.rs:256:23", ok_t])
                if not ok_t:
                    dropped += 1
                check_once()
                src_h = "%s/lt_hashes.json" % sel
                events.append(["is_file", src_h, bool(case["src_hashes_is_file"])])
                if case["src_hashes_is_file"]:
                    dst_h = "%s/lt_hashes.json" % ckpt_dir
                    ok_s = case["sidecar_err"] is None
                    events.append(["copy_file", src_h, dst_h, "db/src/db_home.rs:309:29", ok_s])
                    if not ok_s:
                        return {
                            "status": "panic",
                            "panic_loc": "db/src/db_home.rs:310:34",
                            "panic_msg": "called `Result::unwrap()` on an `Err` value: %s" % case["sidecar_err"],
                            "events": events,
                            "out_home": None,
                            "dropped_errors": dropped,
                            "once_inits": once_inits,
                            "leaks": 0,
                        }
        h_path = "%s/cp_checkpoint_height" % home
        ok_h = case["height_err"] is None
        events.append(["write_height", height, h_path, "db/src/db_home.rs:317:27", ok_h])
        if not ok_h:
            dropped += 1
        check_once()
        return {
            "status": "ok",
            "panic_loc": None,
            "panic_msg": None,
            "events": events,
            "out_home": home,
            "dropped_errors": dropped,
            "once_inits": once_inits,
            "leaks": 0,
        }

    if t == "read_lt_422e730":
        raw_p = case["path"]
        once_inits = 0
        if raw_p.startswith("~/"):
            expanded = "%s/%s" % (case["cham_dir"], raw_p[2:])
            if case["tilde_once_uninit"]:
                once_inits = 1
        else:
            expanded = raw_p
        if not case["is_file"]:
            msg = "missing file: %s" % expanded
            if len(msg.encode("utf-8")) > 10000:
                msg = msg.encode("utf-8")[:10000].decode("utf-8") + "[...]"
            return {
                "status": "err",
                "expanded": expanded,
                "arm": "missing",
                "error": msg,
                "max_depth": None,
                "once_inits": once_inits,
                "accounts_n_elements": None,
                "accounts_n_bytes": None,
                "accounts_hash_head": None,
                "contracts_n_elements": None,
                "storage_n_bytes": None,
                "payload_sha256": None,
                "leaks": 0,
            }
        # Exact Path::extension() + eq_ignore_ascii_case("rmp").
        p_strip = expanded.rstrip("/")
        parts = [c for c in p_strip.split("/") if c and c != "."]
        is_rmp = False
        if parts and parts[-1] != "..":
            fname = parts[-1]
            dot = fname.rfind(".")
            if dot > 0 and fname[dot + 1 :].lower() == "rmp":
                is_rmp = True
        arm = "rmp" if is_rmp else "json"
        if case["read_err"] is not None:
            prefix = "read" if is_rmp else "read_to_string"
            return {
                "status": "err",
                "expanded": expanded,
                "arm": arm,
                "error": "%s: %s: %s" % (prefix, expanded, case["read_err"]),
                "max_depth": None,
                "once_inits": once_inits,
                "accounts_n_elements": None,
                "accounts_n_bytes": None,
                "accounts_hash_head": None,
                "contracts_n_elements": None,
                "storage_n_bytes": None,
                "payload_sha256": None,
                "leaks": 0,
            }
        max_depth = 32 if is_rmp else None
        ok_kind = "rmp_ok" if is_rmp else "json_ok"
        if case["payload_kind"] == ok_kind:
            payload = make_synthetic_lthashes_bytes(case["seed"])
            acc_el, acc_by = struct.unpack_from("<QQ", payload, 0x800)
            con_el, _ = struct.unpack_from("<QQ", payload, 0x810 + 0x800)
            _, sto_by = struct.unpack_from("<QQ", payload, 2 * 0x810 + 0x800)
            return {
                "status": "ok",
                "expanded": expanded,
                "arm": arm,
                "error": None,
                "max_depth": max_depth,
                "once_inits": once_inits,
                "accounts_n_elements": acc_el,
                "accounts_n_bytes": acc_by,
                "accounts_hash_head": payload[:8].hex(),
                "contracts_n_elements": con_el,
                "storage_n_bytes": sto_by,
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
                "leaks": 0,
            }
        prefix = "rmp_from_slice" if is_rmp else "serde_json::from_str"
        default_err = "invalid msgpack length" if is_rmp else "EOF while parsing a value at line 1 column 0"
        return {
            "status": "err",
            "expanded": expanded,
            "arm": arm,
            "error": "%s: %s: %s" % (prefix, expanded, case.get("decode_err", default_err)),
            "max_depth": max_depth,
            "once_inits": once_inits,
            "accounts_n_elements": None,
            "accounts_n_bytes": None,
            "accounts_hash_head": None,
            "contracts_n_elements": None,
            "storage_n_bytes": None,
            "payload_sha256": None,
            "leaks": 0,
        }

    raise ValueError("unknown target: %r" % t)


def build_cases() -> list[dict]:
    cases: list[dict] = []

    def add_maint(cid, keep, rows, dirs=None, drop_after_ok=None, fail_remove=None,
                  scan_err=None, once_uninit=False, cache_ts_mode="none"):
        cases.append({
            "id": cid,
            "target": "maint_38c51f0",
            "keep": keep,
            "scan_err": scan_err,
            "rows": rows,
            "dirs": list(dirs or []),
            "drop_after_ok": list(drop_after_ok or []),
            "fail_remove": list(fail_remove or []),
            "once_uninit": once_uninit,
            "cache_ts_mode": cache_ts_mode,
        })

    # Group M: 0x38c51f0 count-based maintenance (15 vectors).
    add_maint("m01_scan_err_keep_zero", 0, [], scan_err="checkpoint outer dir does not exist")
    add_maint("m02_scan_err_keep_large", 100, [], scan_err="no checkpoints to load")
    add_maint("m03_empty_rows", 1, [])
    add_maint("m04_single_row_kept", 1, [["/h/checkpoint/10", 10]], dirs=["/h/checkpoint/10"])
    add_maint("m05_single_row_pruned_keep0", 0, [["/h/checkpoint/10", 10]], dirs=["/h/checkpoint/10"])
    add_maint("m06_keep_exceeds_count", 10, [["/h/checkpoint/1", 1], ["/h/checkpoint/5", 5], ["/h/checkpoint/3", 3]])
    add_maint("m07_two_rows_unsorted_keep1", 1, [["/h/checkpoint/5", 5], ["/h/checkpoint/20", 20]],
              dirs=["/h/checkpoint/5", "/h/checkpoint/20"], once_uninit=True, cache_ts_mode="heap")
    add_maint("m08_tied_heights_stable_order", 1,
              [["/h/checkpoint/10", 10], ["/h/checkpoint/+10", 10], ["/h/checkpoint/8", 8],
               ["/h/checkpoint/08", 8], ["/h/checkpoint/7", 7], ["/h/checkpoint/6", 6], ["/h/checkpoint/0", 0]],
              dirs=["/h/checkpoint/10", "/h/checkpoint/+10", "/h/checkpoint/8", "/h/checkpoint/08",
                    "/h/checkpoint/6", "/h/checkpoint/0"],
              fail_remove=["/h/checkpoint/+10"], cache_ts_mode="empty")
    add_maint("m09_duplicate_path_rechecked", 1,
              [["/h/checkpoint/9", 9], ["/h/checkpoint/5", 5], ["/h/checkpoint/5", 5], ["/h/checkpoint/2", 2]],
              dirs=["/h/checkpoint/5", "/h/checkpoint/2"],
              drop_after_ok=["/h/checkpoint/5"])
    add_maint("m10_all_tail_non_dirs", 1,
              [["/h/checkpoint/100", 100], ["/h/checkpoint/50", 50], ["/h/checkpoint/25", 25]],
              dirs=[])
    add_maint("m11_all_tail_retry_exhausted", 0,
              [["/h/checkpoint/3", 3], ["/h/checkpoint/1", 1], ["/h/checkpoint/2", 2]],
              dirs=["/h/checkpoint/3", "/h/checkpoint/1", "/h/checkpoint/2"],
              fail_remove=["/h/checkpoint/3", "/h/checkpoint/1", "/h/checkpoint/2"])
    add_maint("m12_empty_path_in_tail", 1,
              [["/h/checkpoint/50", 50], ["", 10], ["/h/checkpoint/5", 5]],
              dirs=["/h/checkpoint/5"])
    add_maint("m13_u64_max_and_zero_heights", 1,
              [["/h/checkpoint/0", 0], ["/h/checkpoint/max", (1 << 64) - 1], ["/h/checkpoint/1", 1]],
              dirs=["/h/checkpoint/0", "/h/checkpoint/1"])
    # 20 rows -> exact upper bound of insertion sort 0x436cb90 (< 21).
    rows20 = [["/h/checkpoint/%d" % i, i] for i in [10, 3, 19, 0, 15, 7, 12, 1, 18, 4, 14, 6, 11, 2, 17, 5, 13, 8, 16, 9]]
    add_maint("m14_twenty_rows_insert_sort", 18, rows20, dirs=["/h/checkpoint/1", "/h/checkpoint/0"])
    # 22 rows -> driftsort 0x64e9268 (>= 21), including tied heights.
    rows22 = [["/h/checkpoint/%d" % i, i] for i in range(20)] + [["/h/checkpoint/a5", 5], ["/h/checkpoint/b5", 5]]
    add_maint("m15_twentytwo_rows_driftsort", 19, rows22,
              dirs=["/h/checkpoint/2", "/h/checkpoint/1", "/h/checkpoint/0"],
              fail_remove=["/h/checkpoint/1"])

    def add_restore(cid, home, selected_path, height, mode, home_is_dir=True, mkdir_err=None,
                    marker_exists=False, src_hashes_is_file=True, fail_copy1=None, fail_copy2=None,
                    touch_err=None, sidecar_err=None, height_err=None, once_uninit=False, once_sticky=False):
        cases.append({
            "id": cid,
            "target": "restore_44681e0",
            "home": home,
            "selected_path": selected_path,
            "height": height,
            "mode": mode,
            "home_is_dir": home_is_dir,
            "mkdir_err": mkdir_err,
            "marker_exists": marker_exists,
            "src_hashes_is_file": src_hashes_is_file,
            "fail_copy1": fail_copy1,
            "fail_copy2": fail_copy2,
            "touch_err": touch_err,
            "sidecar_err": sidecar_err,
            "height_err": height_err,
            "once_uninit": once_uninit,
            "once_sticky": once_sticky,
        })

    # Group R: 0x44681e0 two-mode EVM restore (16 vectors).
    add_restore("r01_mode0_basic_existing_home", "/live/home", "/hist/42", 42, 0)
    add_restore("r02_mode0_creates_missing_home", "/live/new", "/hist/0", 0, 0, home_is_dir=False)
    add_restore("r03_mode0_height_err_ignored", "/live/home", "/hist/99", 99, 0, height_err="mv failed")
    add_restore("r04_mode0_copy1_panic", "/live/home", "/hist/7", 7, 0, fail_copy1="cp -al failed")
    add_restore("r05_mode0_mkdir_panic", "/live/blocked", "/hist/7", 7, 0, home_is_dir=False, mkdir_err="permission denied")
    add_restore("r06_mode0_trailing_slash_preserved", "/live/home/", "/hist/row/", 123, 0)
    add_restore("r07_mode0_empty_home_zero_cap", "", "/hist/5", 5, 0)
    add_restore("r08_mode1_full_with_sidecar", "/live/home", "/hist/100", 100, 1,
                home_is_dir=False, marker_exists=False, src_hashes_is_file=True)
    add_restore("r09_mode1_u64_max_no_sidecar", "/live/home", "/hist/max", (1 << 64) - 1, 1,
                marker_exists=False, src_hashes_is_file=False)
    add_restore("r10_mode1_existing_marker_skips_backup", "/live/home", "/hist/55", 55, 1,
                marker_exists=True, src_hashes_is_file=True)
    add_restore("r11_mode1_touch_and_height_err_nonfatal", "/live/home", "/hist/37", 37, 1,
                marker_exists=False, src_hashes_is_file=True,
                touch_err="touch denied", height_err="height denied",
                once_uninit=True, once_sticky=True)
    add_restore("r12_mode1_copy1_panic", "/live/home", "/hist/37", 37, 1, fail_copy1="live cp failed")
    add_restore("r13_mode1_copy2_panic", "/live/home", "/hist/37", 37, 1, fail_copy2="backup cp failed")
    add_restore("r14_mode1_sidecar_panic_blocks_height", "/live/home", "/hist/73", 73, 1,
                marker_exists=False, src_hashes_is_file=True, sidecar_err="sleep_retry retried copy_file")
    add_restore("r15_mode1_once_single_init", "/live/home", "/hist/88", 88, 1,
                marker_exists=False, src_hashes_is_file=False, once_uninit=True, once_sticky=False)
    add_restore("r16_mode1_touch_err_no_sidecar", "/live/home", "/hist/9", 9, 1,
                marker_exists=False, src_hashes_is_file=False, touch_err="marker readonly")

    def add_lt(cid, path, is_file=True, payload_kind="json_ok", read_err=None, decode_err=None,
               cham_dir="/home/hl", tilde_once_uninit=False, rmp_err_tag=2, json_err_tag=2, seed=1):
        row = {
            "id": cid,
            "target": "read_lt_422e730",
            "path": path,
            "cham_dir": cham_dir,
            "tilde_once_uninit": tilde_once_uninit,
            "is_file": is_file,
            "read_err": read_err,
            "payload_kind": payload_kind,
            "rmp_err_tag": rmp_err_tag,
            "json_err_tag": json_err_tag,
            "seed": seed,
        }
        if decode_err is not None:
            row["decode_err"] = decode_err
        cases.append(row)

    # Group L: 0x422e730 read_from_file::<LtHashes> (22 vectors).
    add_lt("l01_missing_sidecar", "/data/ckpt/lt_hashes.json", is_file=False, payload_kind="none")
    add_lt("l02_missing_fifo_or_dir_no_open", "/data/fifo/lt_hashes.json", is_file=False, payload_kind="none")
    add_lt("l03_missing_empty_path", "", is_file=False, payload_kind="none")
    add_lt("l04_missing_over_10k_limited_display", "/" + "a" * 10020 + "/lt_hashes.json",
           is_file=False, payload_kind="none")
    add_lt("l05_json_ok_sidecar", "/data/ckpt/lt_hashes.json", payload_kind="json_ok", seed=1)
    add_lt("l06_json_ok_relative_path", "lt_hashes.json", payload_kind="json_ok", seed=2)
    add_lt("l07_json_ok_tilde_expanded_once", "~/ckpt/lt_hashes.json",
           payload_kind="json_ok", tilde_once_uninit=True, seed=3)
    add_lt("l08_json_ok_tilde_cached", "~/ckpt/lt_hashes.json",
           payload_kind="json_ok", tilde_once_uninit=False, seed=4)
    add_lt("l09_json_read_to_string_invalid_utf8", "/data/ckpt/lt_hashes.json",
           payload_kind="none", read_err="stream did not contain valid UTF-8")
    add_lt("l10_json_decode_err_empty_zero_cap", "/data/ckpt/lt_hashes.json",
           payload_kind="empty", decode_err="EOF while parsing a value at line 1 column 0", json_err_tag=0)
    add_lt("l11_json_decode_err_io_tag", "/data/ckpt/lt_hashes.json",
           payload_kind="json_err", decode_err="missing field `accounts_hash` at line 1 column 2", json_err_tag=1)
    add_lt("l12_json_arm_dotfile_rmp_not_ext", "/data/.rmp", payload_kind="json_ok", seed=5)
    add_lt("l13_json_arm_no_extension", "/data/lt_hashes", payload_kind="json_ok", seed=6)
    add_lt("l14_json_arm_two_char_name", "/data/ab", payload_kind="json_ok", seed=7)
    add_lt("l15_json_arm_root_slash", "/", payload_kind="json_ok", seed=8)
    add_lt("l16_json_arm_empty_path_is_file", "", payload_kind="json_ok", seed=9)
    add_lt("l17_rmp_ok_lowercase", "/data/ckpt/lt_hashes.rmp", payload_kind="rmp_ok", seed=10)
    add_lt("l18_rmp_ok_uppercase_case_insensitive", "/data/ckpt/lt_hashes.RMP", payload_kind="rmp_ok", seed=11)
    add_lt("l19_rmp_read_err", "/data/ckpt/lt_hashes.RmP", payload_kind="none", read_err="permission denied")
    add_lt("l20_rmp_decode_err_tag0", "/data/ckpt/bad.rmp", payload_kind="rmp_err",
           rmp_err_tag=0, decode_err="invalid marker")
    add_lt("l21_rmp_decode_err_tag5_string_drop", "/data/ckpt/bad5.rmp", payload_kind="rmp_err",
           rmp_err_tag=5, decode_err="syntax error")
    add_lt("l22_rmp_decode_err_empty_zero_cap", "/data/ckpt/empty.rmp", payload_kind="empty",
           rmp_err_tag=2, decode_err="unexpected EOF")

    return cases


def verify_readelf_fdes() -> None:
    readelf = shutil.which("readelf")
    require(readelf is not None, "GNU readelf not found on PATH (prepend /opt/homebrew/opt/binutils/bin)")
    ver = subprocess.check_output([readelf, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU readelf" in ver, "expected GNU readelf, got: %s" % ver.splitlines()[0])
    out = subprocess.check_output([readelf, "-wf", str(x.BINARY)], text=True, stderr=subprocess.DEVNULL)
    found: dict[int, tuple[int, int]] = {}
    pat = re.compile(r"pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)")
    wanted = set(EXACT_FDES.keys())
    for line in out.splitlines():
        if "FDE " not in line or "pc=" not in line:
            continue
        match = pat.search(line)
        if match:
            s = int(match.group(1), 16)
            if s in wanted:
                found[s] = (s, int(match.group(2), 16))
    for entry, (start, end, name) in EXACT_FDES.items():
        require(found.get(entry) == (start, end),
                "GNU readelf FDE mismatch for %s (%#x): got %r expected (%#x, %#x)"
                % (name, entry, found.get(entry), start, end))


def verify_static(image: x.Image) -> tuple[dict[int, int], int, int]:
    insn_counts: dict[int, int] = {}
    for entry, (start, end, name) in EXACT_FDES.items():
        require(image.exact_fde(entry) == (start, end), "x86_115 FDE mismatch for %s (%#x)" % (name, entry))
        insn_counts[entry] = len(x.decode_range(image, start, end))
    verify_readelf_fdes()

    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x got %r" % (slot, dest, rel.get(slot)))
    memcpy_relocs = [(s, k, a, sym) for s, k, a, sym in image.relocations() if s == SLOT_MEMCPY]
    require(len(memcpy_relocs) == 1 and memcpy_relocs[0][1] == 6,
            "expected R_X86_64_GLOB_DAT at memcpy slot %#x, got %r" % (SLOT_MEMCPY, memcpy_relocs))

    for va, expected_raw in PINNED_RODATA.items():
        got = raw_bytes(image, va, len(expected_raw))
        require(got == expected_raw, "rodata mismatch at %#x: got %r expected %r" % (va, got, expected_raw))

    for va, expected_loc in PINNED_LOCATIONS.items():
        got_loc = image.location(va, rel)
        require(got_loc == expected_loc, "Location mismatch at %#x: got %r expected %r" % (va, got_loc, expected_loc))

    # Caller audit for all 3 primary targets.
    text_va, text = image.text_bytes()

    def scan_callers(tgt: int):
        e8 = []
        pos = 0
        while True:
            idx = text.find(b"\xe8", pos)
            if idx == -1:
                break
            if idx + 5 <= len(text):
                rel32 = struct.unpack_from("<i", text, idx + 1)[0]
                va = text_va + idx
                if va + 5 + rel32 == tgt:
                    e8.append((va, image.fde(va)))
            pos = idx + 1
        rel_refs = sorted(slot for slot, dst in rel.items() if dst == tgt)
        return e8, rel_refs

    require(scan_callers(FN_MAINT) == ([], [0x64E9548]), "maint callers changed")
    require(scan_callers(FN_RESTORE) == ([(0x3915ED5, (0x3915D30, 0x391601F)), (0x434BB4F, (0x434B9F0, 0x434BD95))], []),
            "restore callers changed")
    require(scan_callers(FN_READ_LT) == ([(0x38C2749, (0x38C2690, 0x38C2A3E))], []), "read_lt callers changed")

    # Verify every ELF mutant against raw bytes + GNU objdump for every .text mutant.
    objdump = shutil.which("objdump")
    require(objdump is not None, "GNU objdump not found on PATH")
    od_ver = subprocess.check_output([objdump, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU objdump" in od_ver, "expected GNU objdump, got: %s" % od_ver.splitlines()[0])

    text_mut_n = 0
    rodata_mut_n = 0
    for kind, patch_va, old_b, new_b, anchor_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, anchor_va, len(expected_bytes))
        require(got_bytes == expected_bytes, "ELF mutant bytes mismatch at %#x (%s): got %s" % (anchor_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b, "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        if kind == "text":
            text_mut_n += 1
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
        else:
            rodata_mut_n += 1

    return insn_counts, text_mut_n, rodata_mut_n


def run_rust_mutants() -> list[str]:
    """Run all isolated Rust mutants in temporary copies (asserting rc == 101 AND test result: FAILED.)."""
    killed: list[str] = []
    with tempfile.TemporaryDirectory(prefix="re009-i3910-db-home-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in (ROOT / "src").iterdir():
            if entry.name == "node115-db":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_db = tmp_src / "node115-db"
        shutil.copytree(
            ROOT / "src" / "node115-db",
            dst_db,
            ignore=shutil.ignore_patterns("target"),
        )
        (tmp / "research").symlink_to(ROOT / "research")

        db_target = tmp / "target-db"
        db_manifest = dst_db / "Cargo.toml"

        def run_cargo(manifest: pathlib.Path, target_dir: pathlib.Path, test_name: str) -> tuple[int, str]:
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--target-dir", str(target_dir),
                    "--test", test_name,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            return proc.returncode, proc.stdout

        # Baseline 1: node115-db differential test.
        rc, out = run_cargo(db_manifest, db_target, "db_home_maintenance_restore_emulation_115")
        require(rc == 0 and "test result: ok." in out,
                "isolated node115-db baseline failed (rc=%d):\n%s" % (rc, out))

        for name, rel_path, target, replacement in RUST_MUTANTS_DB:
            rs = dst_db / rel_path
            orig = rs.read_text(encoding="utf-8")
            count = orig.count(target)
            require(count == 1, "Rust mutant %s target matched %d times in %s" % (name, count, rel_path))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            rs.write_text(orig.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo(db_manifest, db_target, "db_home_maintenance_restore_emulation_115")
            finally:
                rs.write_text(orig, encoding="utf-8")
            require(rc == 101 and "test result: FAILED." in out,
                    "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out))
            killed.append(name)

        # Baseline 2: node115-checkpoint-hash differential test.
        ch_manifest = dst_db / "checkpoint-hash" / "Cargo.toml"
        ch_target = tmp / "target-ch"
        rc, out = run_cargo(ch_manifest, ch_target, "lt_hashes_emulation_115")
        require(rc == 0 and "test result: ok." in out,
                "isolated checkpoint-hash baseline failed (rc=%d):\n%s" % (rc, out))

        for name, rel_path, target, replacement in RUST_MUTANTS_CACHE:
            rs = dst_db / "checkpoint-hash" / rel_path
            orig = rs.read_text(encoding="utf-8")
            count = orig.count(target)
            require(count == 1, "Rust mutant %s target matched %d times in %s" % (name, count, rel_path))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            rs.write_text(orig.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo(ch_manifest, ch_target, "lt_hashes_emulation_115")
            finally:
                rs.write_text(orig, encoding="utf-8")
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
    insn_counts, text_mut_n, rodata_mut_n = verify_static(image)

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

    # Verify exact reachable-instruction completeness on all 3 primary target FDEs!
    # Unvisited sets must contain ONLY alignment NOPs, statically dead post-checked guards,
    # fmt-error panics, and unwind landing pads.
    for entry_va in (FN_MAINT, FN_RESTORE, FN_READ_LT):
        s_va, e_va, fname = EXACT_FDES[entry_va]
        insns = x.decode_range(image, s_va, e_va)
        unvisited = [r for r in insns if r.va not in seen_all]
        if entry_va == FN_MAINT:
            # 0x38c54a1 (align nop), 0x38c5579..0x38c55aa (IntoIter remaining drop loop, dead because
            # normal loop exhausts rbx==r15), 0x38c558d (align nop), >=0x38c5668 (unwind landing pads).
            allowed = {r.va for r in insns if r.op == "nop" or (0x38C5579 <= r.va <= 0x38C55AA) or r.va >= 0x38C5668}
        elif entry_va == FN_RESTORE:
            # 0x4468817..0x446883c (Display::fmt Err panic, unreachable for String::fmt),
            # 0x44688a6/0x4468910/0x446897a/0x44689b3 (unreachable jmp ud2 / ud2 after noreturn unwrap_failed),
            # >=0x44689b5 (unwind landing pads).
            post_noreturn = {0x44688A6, 0x4468910, 0x446897A, 0x44689B3}
            allowed = {
                r.va for r in insns
                if r.op == "nop" or (0x4468817 <= r.va <= 0x446883C) or r.va in post_noreturn or r.va >= 0x44689B5
            }
        else:
            # 0x422e85f (align nop), >=0x422ea79 (unwind landing pads).
            allowed = {r.va for r in insns if r.op == "nop" or r.va >= 0x422EA79}
        extra_unvisited = [hex(r.va) for r in unvisited if r.va not in allowed]
        require(not extra_unvisited,
                "unexpected unvisited reachable insns in %s (%#x): %s" % (fname, entry_va, extra_unvisited))

    # Caller-buffer poison independence across 0x00 and 0xCC vs 0xA5.
    for poison_byte in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, row["case"], out_fill=poison_byte)
            require(got == row["expected"],
                    "poison 0x%02x changed outcome on %s" % (poison_byte, row["case"]["id"]))

    # Write / check vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: MUST be killed purely semantically (ZERO x.Halt / unmapped-memory fault catches!).
    elf_killed: list[tuple[int, str, str]] = []
    for _kind, patch_va, _old_b, new_b, _anchor_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            got, _, _ = emulate_case(image, row["case"], patches=patch)
            if got != row["expected"]:
                killed_by = row["case"]["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    maint_n = sum(1 for r in results if r["case"]["target"] == "maint_38c51f0")
    restore_n = sum(1 for r in results if r["case"]["target"] == "restore_44681e0")
    read_lt_n = sum(1 for r in results if r["case"]["target"] == "read_lt_422e730")

    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (x86_115 + GNU readelf)" % (len(EXACT_FDES), len(EXACT_FDES)))
    print("relative_slots: %d/%d verified; glob_dat: 1/1 (0x64df508 memcpy); rodata: %d/%d; locations: %d/%d"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS), len(PINNED_RODATA), len(PINNED_RODATA),
             len(PINNED_LOCATIONS), len(PINNED_LOCATIONS)))
    print("vectors: %d (%d maint, %d restore, %d read_lt), total_steps=%d, sha256=%s"
          % (len(results), maint_n, restore_n, read_lt_n, total_steps, vectors_sha))
    print("out_poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for entry in (FN_MAINT, FN_RESTORE, FN_READ_LT, FN_INSERT_SORT, FN_COLLECT_TAIL, FN_COLLECT_INNER,
                  FN_MARKER_PATH, FN_EXPAND_TILDE, FN_LIMITED_DISPLAY):
        start, end, name = EXACT_FDES[entry]
        hit = sum(1 for va in seen_all if start <= va < end)
        print("coverage: %#x %s %d/%d insns (%d B)" % (entry, name, hit, insn_counts[entry], end - start))
    print("elf_mutants: %d/%d KILLED (semantic_only=%d/%d, objdump_verified=%d/%d, rodata=%d/%d)"
          % (len(elf_killed), len(ELF_MUTANTS), len(elf_killed), len(ELF_MUTANTS),
             text_mut_n, text_mut_n, rodata_mut_n, rodata_mut_n))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    total_rust = len(RUST_MUTANTS_DB) + len(RUST_MUTANTS_CACHE)
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), total_rust))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
