#!/usr/bin/env python3
"""RE-009 #3910: Offline #115 Emulation & Parity Closure for block_reader / archive-block:
  - 0x2698f40..0x26990ca (394 B, 93 insns)  — BlockReader::point
  - 0x26985d0..0x269875e (398 B, 94 insns)  — decode_stored (MsgPack + base64 diagnostic)
  - 0x2698760..0x2698b16 (950 B, 224 insns) — Table::read<EvmTxLookup>
  - 0x41d5d90..0x41d60cc (828 B, 153 insns) — CheckedBlock::try_from (admission & header-number validation)
via tools/x86_115.py.

Never executes the captured ELF binary; interprets pinned #115 bytes offline only.
All domain routines — key/prefix concatenation (0x26990d0, 0x2697f20, 0x231fef0),
OwnedDatabase::get_pinned wrapper (0x2a0d810), EvmTxLookup & CheckedArchiveRow MessagePack
deserializers (0x1a17fb0, 0x1968f20), base64 encoder (0x26e2a80, 0x1607710), alloc::fmt::format
with rmp_serde::decode::Error::fmt & String::fmt (0x141e3a0, 0x5c3ee30, 0x262da70), error drop
glue (0x26ae520, 0x26ae850), SealedBlockWire assembly (0x176cc20), Header::hash_slow + RLP +
Keccak-f[1600] (0x1426dc0, 0x1427910, 0x633a380, 0x633a000), ommers/tx/withdrawals trie roots
(0x432b940, 0x43140f0, 0x1439bc0), and BlockBody drop glue (0x4231a30) — execute natively as
real #115 machine code. Only jemalloc/libc/RocksDB C FFI GOT slots are hooked.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-009-i3910-block-reader-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-009-i3910-block-reader-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import base64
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
U64_MAX = (1 << 64) - 1

# Primary 4 target entry points.
FN_POINT = 0x2698F40
FN_DECODE_STORED = 0x26985D0
FN_TX_READ = 0x2698760
FN_CHECKED_TRY_FROM = 0x41D5D90

# Direct native helper FDEs (all verified against tools/x86_115.py + GNU readelf -wf).
FN_KEY = 0x26990D0
FN_KEY_PREFIX = 0x2697F20
FN_CONCAT = 0x231FEF0
FN_GET_PINNED = 0x2A0D810
FN_BASE64_ENCODE = 0x26E2A80
FN_BASE64_ENGINE = 0x1607710
FN_RMP_ERR_FMT = 0x5C3EE30
FN_STR_FMT = 0x262DA70
FN_IO_ERR_DROP = 0x26AE520
FN_RMP_ERR_DROP = 0x26AE850
FN_DE_TX_LOOKUP = 0x1A17FB0
FN_DE_ARCHIVE_ROW = 0x1968F20
FN_ASSEMBLE = 0x176CC20
FN_HEADER_HASH = 0x1426DC0
FN_HEADER_RLP = 0x1427910
FN_OMMERS_ROOT = 0x432B940
FN_TX_ROOT = 0x43140F0
FN_WITHDRAWALS_ROOT = 0x1439BC0
FN_BODY_DROP = 0x4231A30
FN_ONCE_SLOW = 0x43CCD70

# Exact .eh_frame [start, end) FDE intervals.
DECODED_FDES = {
    FN_POINT: (0x2698F40, 0x26990CA, "block_reader_point"),
    FN_DECODE_STORED: (0x26985D0, 0x269875E, "decode_stored"),
    FN_TX_READ: (0x2698760, 0x2698B16, "table_read_evm_tx_lookup"),
    FN_CHECKED_TRY_FROM: (0x41D5D90, 0x41D60CC, "checked_block_try_from"),
    FN_KEY: (0x26990D0, 0x26991C1, "block_reader_key"),
    FN_KEY_PREFIX: (0x2697F20, 0x2698000, "block_reader_key_prefix"),
    FN_CONCAT: (0x231FEF0, 0x2320078, "slice_vec_concat"),
    FN_GET_PINNED: (0x2A0D810, 0x2A0DA50, "owned_db_get_pinned"),
    FN_BASE64_ENCODE: (0x26E2A80, 0x26E2C2E, "base64_encode"),
    FN_BASE64_ENGINE: (0x1607710, 0x1607C70, "base64_engine_encode_slice"),
    FN_RMP_ERR_FMT: (0x5C3EE30, 0x5C3EFF6, "rmp_decode_error_fmt"),
    FN_STR_FMT: (0x262DA70, 0x262DA84, "string_display_fmt"),
    FN_IO_ERR_DROP: (0x26AE520, 0x26AE5EE, "io_error_drop"),
    FN_DE_TX_LOOKUP: (0x1A17FB0, 0x1A194EC, "rmp_de_evm_tx_lookup"),
    FN_DE_ARCHIVE_ROW: (0x1968F20, 0x196BEFF, "rmp_de_checked_archive_row"),
    FN_ASSEMBLE: (0x176CC20, 0x176CE7D, "checked_block_assemble"),
    FN_HEADER_HASH: (0x1426DC0, 0x1426F96, "header_hash_slow"),
    FN_HEADER_RLP: (0x1427910, 0x1427E74, "header_rlp_encode"),
    FN_OMMERS_ROOT: (0x432B940, 0x432BB89, "calculate_ommers_root"),
    FN_TX_ROOT: (0x43140F0, 0x43144D7, "calculate_transaction_root"),
    FN_BODY_DROP: (0x4231A30, 0x4231BDD, "block_body_drop"),
}

# Unwind/unreachable-only callees verified statically (.eh_frame + readelf -wf + linear decode).
STATIC_ONLY_FDES = {
    FN_RMP_ERR_DROP: (0x26AE850, 0x26AE888, "rmp_decode_error_drop"),
    FN_ONCE_SLOW: (0x43CCD70, 0x43CCDB7, "once_cell_get_or_init_slow"),
}

ALL_FDES = dict(DECODED_FDES)
ALL_FDES.update(STATIC_ONLY_FDES)
ALL_FDES[FN_WITHDRAWALS_ROOT] = (0x1439BC0, 0x143A658, "calculate_withdrawals_root")

# Pinned R_X86_64_RELATIVE GOT slots.
RELATIVE_SLOTS = {
    0x64DF480: 0x6355830,        # _rjem_malloc / __rust_alloc
    0x64DF598: 0x6355900,        # _rjem_calloc / __rust_alloc_zeroed
    0x64DF4A0: 0x635DE30,        # _rjem_sdallocx / __rust_dealloc
    0x64DF588: 0x635A7A0,        # _rjem_realloc / __rust_realloc
    0x64DF498: 0x141E264,        # handle_alloc_error
    0x64DF4C0: 0x1680CAB,        # panic_cannot_unwind
    0x64DF6E8: 0x141E3A0,        # alloc::fmt::format
    0x64DF640: 0x141CA00,        # String::from_utf8_lossy
    0x64E0A40: FN_RMP_ERR_FMT,   # rmp_serde::decode::Error::fmt
    0x64E1938: FN_BASE64_ENGINE, # base64 engine encode_slice
    0x64E22D8: FN_ASSEMBLE,      # SealedBlockWire -> CheckedBlock assemble
    0x64E25A8: FN_CHECKED_TRY_FROM,  # CheckedBlock::try_from
    0x64DF880: FN_HEADER_HASH,   # Header::hash_slow
    0x64DF888: FN_HEADER_RLP,    # Header::encode
    0x64DF7C8: 0x633A380,        # SHA3_absorb (Keccak-f[1600])
    0x64DF7D0: 0x633A460,        # SHA3_squeeze
    0x64E61A0: 0x5D34C90,        # rocksdb_readoptions_create
    0x64E5B88: 0x5D34D20,        # rocksdb_readoptions_destroy
    0x64E6F60: 0x5D34E40,        # rocksdb_get_pinned
    0x64E61B0: 0x5D35050,        # rocksdb_pinnableslice_value
    0x64E61B8: 0x5D35010,        # rocksdb_pinnableslice_destroy
}

# Pinned R_X86_64_GLOB_DAT GOT slots (libc).
GLOB_DAT_SLOTS = {
    0x64DF508: "memcpy",
    0x64DF568: "memmove",
    0x64DF750: "memset",
    0x64DFB50: "memcmp",
    0x64DF698: "strlen",
    0x64E20D8: "free",
}

EMPTY_ROOT_HASH = bytes.fromhex("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")
EMPTY_OMMER_HASH = bytes.fromhex("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347")

PINNED_RODATA = {
    0x457C40: EMPTY_ROOT_HASH,
    0x457D80: EMPTY_OMMER_HASH,
    0x4304A5: b"\xc0\x02: \xc0\x00",
    0x7DDEB9: b"EVM block hash mismatch",
}

EXPECTED_JT_5F2B14 = [0x26986D3, 0x26986D3, 0x269870B, 0x269870B, 0x269870B, 0x26986F4, 0x26986F4]

# Surgical 1-byte ELF mutants across all 4 targets + key builder 0x26990d0.
# Tuple: (patch_va, old_byte, new_byte, insn_va, expected_insn_hex, description)
ELF_MUTANTS = [
    (0x2698F88, 0x81, 0x80, 0x2698F87, "0f8188000000", "0x2698f40 point: get_pinned Err jno -> jo"),
    (0x2698F91, 0x01, 0x02, 0x2698F8D, "837c241801", "0x2698f40 point: Option::Some tag 1 -> 2"),
    (0x2698FED, 0x75, 0x74, 0x2698FED, "754e", "0x2698f40 point: decode_stored Err jne -> je"),
    (0x2698FFB, 0x02, 0x03, 0x2698FF8, "48c70302000000", "0x2698f40 point: decode Err None tag 2 -> 3"),
    (0x2699037, 0x02, 0x03, 0x2699036, "bd02000000", "0x2698f40 point: Ok(None) tag 2 -> 3"),
    (0x26990FE, 0xCF, 0xC8, 0x26990FC, "490fcf", "0x26990d0 key: bswap r15 -> bswap r8 (breaks BE height)"),
    (0x269860A, 0x20, 0x04, 0x2698605, "66c74424422000", "0x26985d0 decode_stored: max_depth 32 -> 4"),
    (0x26986E6, 0x03, 0x02, 0x26986E4, "bae0030000", "0x26985d0 decode_stored: Ok memcpy len 0x3e0 -> 0x2e0"),
    (0x269870F, 0x04, 0x05, 0x269870B, "48c7430804000000", "0x26985d0 decode_stored: StoredDecodeError tag 4 -> 5"),
    (0x2698716, 0x02, 0x03, 0x2698713, "48c70302000000", "0x26985d0 decode_stored: Result::Err tag 2 -> 3"),
    (0x26987F7, 0x20, 0x10, 0x26987F2, "48c744242820000000", "0x2698760 tx_read: tx hash slice len 32 -> 16"),
    (0x26988AB, 0x81, 0x80, 0x26988AA, "0f818e000000", "0x2698760 tx_read: get_pinned Err jno -> jo"),
    (0x26988B4, 0x01, 0x02, 0x26988B0, "837c246001", "0x2698760 tx_read: Option::Some tag 1 -> 2"),
    (0x26988FD, 0x20, 0x04, 0x26988F8, "66c74424222000", "0x2698760 tx_read: max_depth 32 -> 4"),
    (0x269891D, 0x60, 0x68, 0x2698919, "0f10442460", "0x2698760 tx_read: EvmTxLookup load offset +0x60 -> +0x68"),
    (0x2698938, 0x01, 0x00, 0x2698937, "b801000000", "0x2698760 tx_read: Option::Some return tag 1 -> 0"),
    (0x41D5E12, 0x85, 0x84, 0x41D5E11, "0f856e010000", "0x41d5d90 checked: header hash_slow jne -> je"),
    (0x41D5E5A, 0x70, 0x71, 0x41D5E5A, "701a", "0x41d5d90 checked: withdrawals None skip jo -> jno"),
    (0x41D5ECB, 0x74, 0x75, 0x41D5ECB, "740a", "0x41d5d90 checked: header.number == 0 override je -> jne"),
    (0x41D5F19, 0x75, 0x74, 0x41D5F19, "756a", "0x41d5d90 checked: state_root mismatch jne -> je"),
    (0x41D5F24, 0x75, 0x74, 0x41D5F24, "755f", "0x41d5d90 checked: non-empty ommers jne -> je"),
    (0x41D5F52, 0x75, 0x74, 0x41D5F52, "7531", "0x41d5d90 checked: ommers_hash mismatch jne -> je"),
    (0x41D5F83, 0x74, 0x75, 0x41D5F83, "744e", "0x41d5d90 checked: transactions_root match je -> jne"),
    (0x41D5F89, 0x65, 0x64, 0x41D5F85, "66c743106501", "0x41d5d90 checked: error discriminant 0x165 -> 0x164"),
    (0x41D6011, 0x74, 0x75, 0x41D6011, "7443", "0x41d5d90 checked: header.withdrawals_root None je -> jne"),
    (0x41D604F, 0x85, 0x84, 0x41D604E, "0f8531ffffff", "0x41d5d90 checked: withdrawals_root bytes jne -> je"),
    (0x41D6059, 0x85, 0x84, 0x41D6058, "0f8527ffffff", "0x41d5d90 checked: withdrawals_root None expected Some jne -> je"),
]

# Isolated Rust mutants across all 5 archive-block implementation files.
# Tuple: (name, rel_path_in_crate, target, replacement)
RUST_MUTANTS = [
    (
        "reader_key_le_bytes",
        "reader.rs",
        "[self.key_prefix(), height.to_be_bytes().to_vec()].concat()",
        "[self.key_prefix(), height.to_le_bytes().to_vec()].concat()",
    ),
    (
        "reader_point_drop_prefix",
        "reader.rs",
        "[self.prefix.clone(), Vec::new()].concat()",
        "Vec::new()",
    ),
    (
        "lib_decode_max_depth_4",
        "lib.rs",
        "deserializer.set_max_depth(32);",
        "deserializer.set_max_depth(4);",
    ),
    (
        "stored_error_separator_wrong",
        "stored.rs",
        'StoredDecodeError::Message(format!("{err}: {}", encoded_input(input)))',
        'StoredDecodeError::Message(format!("{err}; {}", encoded_input(input)))',
    ),
    (
        "stored_error_omit_base64",
        "stored.rs",
        'StoredDecodeError::Message(format!("{err}: {}", encoded_input(input)))',
        'StoredDecodeError::Message(format!("{err}: "))',
    ),
    (
        "index_lookup_max_depth_4",
        "index.rs",
        "                de.set_max_depth(32);\n                T::deserialize(&mut de)",
        "                de.set_max_depth(4);\n                T::deserialize(&mut de)",
    ),
    (
        "index_read_drop_prefix",
        "index.rs",
        "            let found = match db.get_pinned({\n                [\n                    {\n                        let length = self.prefix.len();\n                        debug_assert!(length <= isize::MAX as usize);\n                        let prefix = [self.prefix.clone(), hash.to_vec()].concat();",
        "            let found = match db.get_pinned({\n                [\n                    {\n                        let length = self.prefix.len();\n                        debug_assert!(length <= isize::MAX as usize);\n                        let prefix = hash.to_vec();",
    ),
    (
        "index_lookup_return_none",
        "index.rs",
        "                Ok(value) => Ok(Some(value)),",
        "                Ok(_value) => Ok(None),",
    ),
    (
        "checked_invalid_text_wrong",
        "checked.rs",
        'const INVALID: &str = "EVM block hash mismatch";',
        'const INVALID: &str = "invalid archived block";',
    ),
    (
        "checked_skip_hash_slow",
        "checked.rs",
        "        if header.hash_slow() != block.hash() {",
        "        if false && header.hash_slow() != block.hash() {",
    ),
    (
        "checked_genesis_check_inverted",
        "checked.rs",
        "        let (state, withdrawals) = if header.number == 0 {",
        "        let (state, withdrawals) = if header.number != 0 {",
    ),
    (
        "checked_skip_state_root",
        "checked.rs",
        "        if header.state_root != state",
        "        if false && header.state_root != state",
    ),
    (
        "checked_skip_ommers_empty",
        "checked.rs",
        "            || !body.ommers.is_empty()",
        "            || false",
    ),
    (
        "checked_skip_ommers_hash",
        "checked.rs",
        "            || header.ommers_hash != ommers",
        "            || false",
    ),
    (
        "checked_skip_tx_root",
        "checked.rs",
        "            || header.transactions_root != transactions",
        "            || false",
    ),
    (
        "checked_skip_withdrawals_root",
        "checked.rs",
        "            || header.withdrawals_root != withdrawals",
        "            || false",
    ),
]


def require(cond, msg):
    if not isinstance(cond, bool):
        raise TypeError("require expects bool: " + str(msg))
    if not cond:
        raise SystemExit("FAIL: " + msg)


def raw_bytes(image, va, count):
    off = image.offset(va)
    return bytes(image.blob[off : off + count])


# ---- Pure-Python Keccak-256 & Ethereum RLP / Trie helpers (for test vector construction) ----

def _keccak_rc():
    r = 1
    out = []
    for _ in range(24):
        c = 0
        for j in range(7):
            bit = r & 1
            r = ((r << 1) ^ (0x71 if (r & 0x80) else 0)) & 0xFF
            if bit:
                c |= 1 << ((1 << j) - 1)
        out.append(c)
    return tuple(out)


KECCAK_RC = _keccak_rc()
KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rol64(v, s):
    return ((v << s) | (v >> (64 - s))) & U64_MAX


def keccak256(data):
    rate = 136
    pad = bytearray(data)
    pad.append(0x01)
    while len(pad) % rate != rate - 1:
        pad.append(0)
    pad.append(0x80)
    st = [0] * 25
    for off in range(0, len(pad), rate):
        for i in range(rate // 8):
            st[i] ^= struct.unpack_from("<Q", pad, off + 8 * i)[0]
        a = [[st[x0 + 5 * y0] for y0 in range(5)] for x0 in range(5)]
        for rc in KECCAK_RC:
            c = [a[x0][0] ^ a[x0][1] ^ a[x0][2] ^ a[x0][3] ^ a[x0][4] for x0 in range(5)]
            d = [c[(x0 - 1) % 5] ^ _rol64(c[(x0 + 1) % 5], 1) for x0 in range(5)]
            a = [[a[x0][y0] ^ d[x0] for y0 in range(5)] for x0 in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x0 in range(5):
                for y0 in range(5):
                    b[y0][(2 * x0 + 3 * y0) % 5] = _rol64(a[x0][y0], KECCAK_ROT[x0][y0])
            a = [
                [b[x0][y0] ^ ((~b[(x0 + 1) % 5][y0] & U64_MAX) & b[(x0 + 2) % 5][y0]) for y0 in range(5)]
                for x0 in range(5)
            ]
            a[0][0] ^= rc
        st = [a[x0][y0] for y0 in range(5) for x0 in range(5)]
    return b"".join(struct.pack("<Q", st[i]) for i in range(4))


def rlp_bytes(b):
    if len(b) == 1 and b[0] < 0x80:
        return b
    if len(b) <= 55:
        return bytes([0x80 + len(b)]) + b
    lb = len(b).to_bytes((len(b).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(lb)]) + lb + b


def rlp_uint(n):
    if n == 0:
        return b"\x80"
    return rlp_bytes(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def rlp_list(items):
    body = b"".join(items)
    if len(body) <= 55:
        return bytes([0xC0 + len(body)]) + body
    lb = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([0xF7 + len(lb)]) + lb + body


def single_leaf_trie_root(val):
    # Ordered trie with 1 element at key RLP(0) = 0x80 -> compact path 0x20 0x80
    return keccak256(rlp_list([rlp_bytes(b"\x20\x80"), rlp_bytes(val)]))


def mbin(data):
    n = len(data)
    if n < 256:
        return bytes([0xC4, n]) + data
    return bytes([0xC5, (n >> 8) & 0xFF, n & 0xFF]) + data


def mstr(text):
    b = text.encode("utf-8")
    require(len(b) < 32, "mstr fixstr only")
    return bytes([0xA0 | len(b)]) + b


def build_header(
    number,
    state_root=None,
    ommers_hash=EMPTY_OMMER_HASH,
    tx_root=EMPTY_ROOT_HASH,
    receipts_root=EMPTY_ROOT_HASH,
    withdrawals_root="auto",
):
    if state_root is None:
        state_root = EMPTY_ROOT_HASH if number == 0 else bytes(32)
    if withdrawals_root == "auto":
        withdrawals_root = EMPTY_ROOT_HASH if number == 0 else None

    hdr = bytearray([0xDC, 0, 23])
    rlp_fields = []
    for f in (bytes(32), ommers_hash, bytes(20), state_root, tx_root, receipts_root, bytes(256)):
        hdr.extend(mbin(f))
        rlp_fields.append(rlp_bytes(f))
    # difficulty = 0
    hdr.extend(mbin(bytes(32)))
    rlp_fields.append(rlp_uint(0))
    # number, gas_limit, gas_used, timestamp
    for n in (number, 0, 0, 0):
        hdr.extend(mbin(struct.pack(">Q", n)))
        rlp_fields.append(rlp_uint(n))
    # extra_data = b"", mix_hash = 0, nonce = 0
    hdr.extend(mbin(b""))
    hdr.extend(mbin(bytes(32)))
    hdr.extend(mbin(bytes(8)))
    rlp_fields.extend([rlp_bytes(b""), rlp_bytes(bytes(32)), rlp_bytes(bytes(8))])
    if withdrawals_root is not None:
        # base_fee_per_gas = Some(0), withdrawals_root = Some(...)
        hdr.extend(mbin(bytes(8)))
        hdr.extend(mbin(withdrawals_root))
        hdr.extend([0xC0] * 6)
        rlp_fields.extend([rlp_uint(0), rlp_bytes(withdrawals_root)])
    else:
        hdr.extend([0xC0] * 8)

    rlp = rlp_list(rlp_fields)
    return bytes(hdr), rlp, keccak256(rlp)


def build_signed_tx_and_2718(kind):
    """Build (msgpack_signed_tx, eip2718_bytes) matching tests/support/mod.rs & tests/admission.rs."""
    sig_r = bytes([1] * 32)
    sig_s = bytes([2] * 32)
    sig_y_parity = 0  # odd_y_parity = false -> v = 0 (or 27 + 0 / chain_id*2 + 35)

    chain_id = int.from_bytes(bytes([1] * 8), "big")
    nonce = int.from_bytes(bytes([2] * 8), "big")
    gas_price = int.from_bytes(bytes([3] * 16), "big")
    gas_limit = int.from_bytes(bytes([4] * 8), "big")
    max_fee = int.from_bytes(bytes([5] * 16), "big")
    max_prio = int.from_bytes(bytes([6] * 16), "big")
    to_addr = bytes([7] * 20)
    value = int.from_bytes(bytes([8] * 32), "big")
    blob_hash = bytes([9] * 32)
    max_blob_fee = int.from_bytes(bytes([10] * 16), "big")
    inp = bytes([11])

    # TransactionWire MsgPack:
    tx_mp = bytearray([0x81]) + mstr(kind)
    tx_mp.append({
        "Legacy": 0x97,
        "Eip2930": 0x98,
        "Eip1559": 0x99,
        "Eip4844": 0x9B,
        "Eip7702": 0x9A,
    }[kind])
    tx_mp.extend(mbin(bytes([1] * 8)))
    tx_mp.extend(mbin(bytes([2] * 8)))
    if kind in ("Legacy", "Eip2930"):
        tx_mp.extend(mbin(bytes([3] * 16)))
        tx_mp.extend(mbin(bytes([4] * 8)))
    else:
        tx_mp.extend(mbin(bytes([4] * 8)))
        tx_mp.extend(mbin(bytes([5] * 16)))
        tx_mp.extend(mbin(bytes([6] * 16)))
    tx_mp.extend(mbin(to_addr))
    tx_mp.extend(mbin(bytes([8] * 32)))
    if kind != "Legacy":
        tx_mp.append(0x90)  # empty access_list
    if kind == "Eip4844":
        tx_mp.append(0x91)
        tx_mp.extend(mbin(blob_hash))
        tx_mp.extend(mbin(bytes([10] * 16)))
    if kind == "Eip7702":
        tx_mp.append(0x90)  # empty authorization_list
    tx_mp.extend(mbin(inp))

    # TransactionSignedWire: [ [r, s, y_parity(8B)], tx ]
    signed_mp = bytearray([0x92, 0x93])
    signed_mp.extend(mbin(sig_r))
    signed_mp.extend(mbin(sig_s))
    signed_mp.extend(mbin(bytes(8)))
    signed_mp.extend(tx_mp)

    # EIP-2718 envelope bytes:
    r_int = int.from_bytes(sig_r, "big")
    s_int = int.from_bytes(sig_s, "big")
    if kind == "Legacy":
        v_eip155 = chain_id * 2 + 35 + sig_y_parity
        env = rlp_list([
            rlp_uint(nonce),
            rlp_uint(gas_price),
            rlp_uint(gas_limit),
            rlp_bytes(to_addr),
            rlp_uint(value),
            rlp_bytes(inp),
            rlp_uint(v_eip155),
            rlp_uint(r_int),
            rlp_uint(s_int),
        ])
    elif kind == "Eip2930":
        env = b"\x01" + rlp_list([
            rlp_uint(chain_id),
            rlp_uint(nonce),
            rlp_uint(gas_price),
            rlp_uint(gas_limit),
            rlp_bytes(to_addr),
            rlp_uint(value),
            rlp_bytes(inp),
            rlp_list([]),
            rlp_uint(sig_y_parity),
            rlp_uint(r_int),
            rlp_uint(s_int),
        ])
    elif kind == "Eip1559":
        env = b"\x02" + rlp_list([
            rlp_uint(chain_id),
            rlp_uint(nonce),
            rlp_uint(max_prio),
            rlp_uint(max_fee),
            rlp_uint(gas_limit),
            rlp_bytes(to_addr),
            rlp_uint(value),
            rlp_bytes(inp),
            rlp_list([]),
            rlp_uint(sig_y_parity),
            rlp_uint(r_int),
            rlp_uint(s_int),
        ])
    elif kind == "Eip4844":
        env = b"\x03" + rlp_list([
            rlp_uint(chain_id),
            rlp_uint(nonce),
            rlp_uint(max_prio),
            rlp_uint(max_fee),
            rlp_uint(gas_limit),
            rlp_bytes(to_addr),
            rlp_uint(value),
            rlp_bytes(inp),
            rlp_list([]),
            rlp_uint(max_blob_fee),
            rlp_list([rlp_bytes(blob_hash)]),
            rlp_uint(sig_y_parity),
            rlp_uint(r_int),
            rlp_uint(s_int),
        ])
    elif kind == "Eip7702":
        env = b"\x04" + rlp_list([
            rlp_uint(chain_id),
            rlp_uint(nonce),
            rlp_uint(max_prio),
            rlp_uint(max_fee),
            rlp_uint(gas_limit),
            rlp_bytes(to_addr),
            rlp_uint(value),
            rlp_bytes(inp),
            rlp_list([]),
            rlp_list([]),
            rlp_uint(sig_y_parity),
            rlp_uint(r_int),
            rlp_uint(s_int),
        ])
    else:
        raise ValueError(kind)
    return bytes(signed_mp), env


def build_archive_row(
    number,
    *,
    state_root=None,
    ommers_hash=EMPTY_OMMER_HASH,
    tx_root=EMPTY_ROOT_HASH,
    receipts_root=EMPTY_ROOT_HASH,
    withdrawals_root="auto",
    corrupt_hash_xor=0,
    tx_kind=None,
    tx_root_override=None,
    include_ommer=False,
    body_withdrawals=None,
    as_map=False,
    unknown_depth=None,
    trailing=b"",
    bad_receipt_neg_gas=False,
):
    if tx_kind is not None:
        tx_mp, tx_env = build_signed_tx_and_2718(tx_kind)
        computed_tx_root = single_leaf_trie_root(tx_env)
        tx_root = computed_tx_root if tx_root_override is None else tx_root_override
        txs_mp = b"\x91" + tx_mp
    else:
        txs_mp = b"\x90"

    if include_ommer:
        om_hdr_mp, om_hdr_rlp, _ = build_header(1)
        ommers_hash = keccak256(rlp_list([om_hdr_rlp]))
        ommers_mp = b"\x91" + om_hdr_mp
    else:
        ommers_mp = b"\x90"

    if body_withdrawals is None:
        w_mp = b"\xc0"
    elif len(body_withdrawals) == 0:
        w_mp = b"\x90"
    else:
        buf = bytearray([0x90 + len(body_withdrawals)])
        for idx, val_idx, addr, amt in body_withdrawals:
            buf.append(0x94)
            buf.extend(mbin(struct.pack(">Q", idx)))
            buf.extend(mbin(struct.pack(">Q", val_idx)))
            buf.extend(mbin(addr))
            buf.extend(mbin(struct.pack(">Q", amt)))
        w_mp = bytes(buf)

    hdr_mp, _, hhash = build_header(
        number,
        state_root=state_root,
        ommers_hash=ommers_hash,
        tx_root=tx_root,
        receipts_root=receipts_root,
        withdrawals_root=withdrawals_root,
    )
    if corrupt_hash_xor:
        hb = bytearray(hhash)
        hb[0] ^= corrupt_hash_xor
        hhash = bytes(hb)

    blk_mp = bytearray(b"\x81\xa7Reth115\x92\x92")
    blk_mp.extend(mbin(hhash))
    blk_mp.extend(hdr_mp)
    blk_mp.append(0x93)
    blk_mp.extend(txs_mp)
    blk_mp.extend(ommers_mp)
    blk_mp.extend(w_mp)

    if bad_receipt_neg_gas:
        # ReceiptWire = [tx_type="Eip1559", success=true, cumulative_gas_used=-1 (0xff -> OutOfRange), logs=[]]
        receipts_mp = b"\x91\x94\xa7Eip1559\xc3\xff\x90"
    else:
        receipts_mp = b"\x90"

    if as_map:
        if unknown_depth is not None:
            out = bytearray([0x83])
            out.extend(mstr("block"))
            out.extend(blk_mp)
            out.extend(mstr("extra"))
            out.extend(b"\x91" * unknown_depth + b"\x90")
            out.extend(mstr("receipts"))
            out.extend(receipts_mp)
        else:
            out = bytearray([0x82])
            out.extend(mstr("block"))
            out.extend(blk_mp)
            out.extend(mstr("receipts"))
            out.extend(receipts_mp)
    else:
        out = bytearray([0x95])
        out.extend(blk_mp)
        out.extend(receipts_mp)
        out.extend([0x90, 0x80, 0xC0])

    out.extend(trailing)
    return bytes(out), hhash.hex()


# ---- Extended decoder / Machine subclass for 2 SSE2 instructions in 0x1439bc0 + architectural bsr(0) ----

def decode_ext(read, va):
    try:
        return x.decode(read, va)
    except x.EvidenceError:
        w = read(va, 16)
        pos, rex, opsize, rep = 0, 0, False, False
        while w[pos] in (0x66, 0xF3, 0xF2, 0xF0, 0x2E):
            if w[pos] == 0x66:
                opsize = True
            elif w[pos] == 0xF3:
                rep = True
            pos += 1
        if 0x40 <= w[pos] <= 0x4F:
            rex = w[pos]
            pos += 1
        if w[pos] == 0x0F and w[pos + 1] in (0x70, 0x68):
            two = w[pos + 1]
            pos += 2
            mrm = w[pos]
            pos += 1
            require((mrm >> 6) == 3, "unexpected memory modrm in SSE2 ext at %#x" % va)
            reg = ((mrm >> 3) & 7) | ((rex & 4) << 1)
            rhs = ("x", (mrm & 7) | ((rex & 1) << 3))
            if two == 0x70 and rep:
                imm = w[pos]
                pos += 1
                return x.Insn(va, pos, "pshufhw", ("x", reg), rhs, 16, target=imm)
            if two == 0x68 and opsize:
                return x.Insn(va, pos, "punpckhbw", ("x", reg), rhs, 16)
        raise


class DbMachine(x.Machine):
    """x86_115.Machine subclass adding Intel/AMD bsr(0) flag semantics plus pshufhw/punpckhbw for 0x1439bc0."""

    def run(self, entry, args, stack=()):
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
                row = decode_ext(self.read_code, pc)
                cache[pc] = row
            self.seen.add(pc)
            self.steps += 1
            pc = self.step(row)
        if self.regs[x.RSP] != top + 8:
            raise x.Halt("unbalanced stack")
        for reg, value in saved.items():
            if self.regs[reg] != value:
                raise x.Halt("callee-saved register changed")
        return self.regs[x.RAX]

    def step(self, row):
        if row.op == "bsr":
            source = self.get(row.b, row.width)
            self.zf = source == 0
            self.unsupported_flags.discard("zf")
            self.unsupported_flags.update(("cf", "of", "sf", "pf"))
            if source != 0:
                self.put(row.a, row.width, source.bit_length() - 1)
            return row.next
        if row.op == "pshufhw":
            source = self.vector(row.b)
            hi = source >> 64
            words = [(hi >> (16 * i)) & 0xFFFF for i in range(4)]
            new_hi = sum(words[(row.target >> (2 * i)) & 3] << (16 * i) for i in range(4))
            self.xmm[row.a[1]] = (source & x.MASK[8]) | (new_hi << 64)
            return row.next
        if row.op == "punpckhbw":
            left = self.xmm[row.a[1]].to_bytes(16, "little")
            right = self.vector(row.b).to_bytes(16, "little")
            self.xmm[row.a[1]] = int.from_bytes(
                bytes(byte for pair in zip(left[8:], right[8:]) for byte in pair), "little"
            )
            return row.next
        return super().step(row)


def emulate_case(image, rel, starts, case, patches=None, poison_byte=x.STACK_MARK):
    m = DbMachine(image, patches=patches)
    m.step_limit = 600000 if not patches else 200000
    m.memory.fresh = (bytes([poison_byte]) * x.STACK_SIZE, bytes([poison_byte]) * x.HEAP_SIZE)
    m.memory.reset()
    # Populate all ELF RELATIVE relocations so .got & .data.rel.ro vtables/fn pointers resolve natively.
    m.memory.statics.update(rel)
    m.real = starts

    heap = [x.HEAP_BASE + 0x10000]
    live = {}

    def alloc(sz):
        at = (heap[0] + 15) & ~15
        end = at + max(sz, 16)
        require(end <= x.HEAP_BASE + x.HEAP_SIZE, "emulator heap exhausted")
        heap[0] = end
        live[at] = sz
        return at

    def bind(slot, fn, sid):
        tgt = x.MARK_BASE + sid * 0x10
        m.memory.statics[slot] = tgt
        m.slots[tgt] = fn

    db_queries = []
    pins = {}
    pins_destroyed = [0]
    ropts = set()
    next_pin = [0x50000]
    next_ropt = [0x90000]

    db_outcome = case.get("db_outcome", "some")
    payload = bytes.fromhex(case["payload_hex"])
    db_err_bytes = bytes.fromhex(case.get("db_err_hex", ""))

    def h_alloc(mc):
        mc.regs[x.RAX] = alloc(mc.regs[x.RDI])

    def h_calloc(mc):
        sz = mc.regs[x.RDI] * mc.regs[x.RSI]
        p = alloc(sz)
        if sz:
            mc.memory.put_bytes(p, bytes(sz))
        mc.regs[x.RAX] = p

    def h_dealloc(mc):
        live.pop(mc.regs[x.RDI], None)

    def h_realloc(mc):
        old_p, new_n = mc.regs[x.RDI], mc.regs[x.RSI]
        old_n = live.pop(old_p, 0)
        p = alloc(new_n)
        if old_p and old_n and new_n:
            mc.memory.copy(p, old_p, min(old_n, new_n))
        mc.regs[x.RAX] = p

    def h_memcpy(mc):
        if mc.regs[x.RDX]:
            mc.memory.copy(mc.regs[x.RDI], mc.regs[x.RSI], mc.regs[x.RDX])
        mc.regs[x.RAX] = mc.regs[x.RDI]

    def h_memset(mc):
        if mc.regs[x.RDX]:
            mc.memory.put_bytes(mc.regs[x.RDI], bytes([mc.regs[x.RSI] & 0xFF]) * mc.regs[x.RDX])
        mc.regs[x.RAX] = mc.regs[x.RDI]

    def h_memcmp(mc):
        a = mc.memory.bytes_at(mc.regs[x.RDI], mc.regs[x.RDX])
        b = mc.memory.bytes_at(mc.regs[x.RSI], mc.regs[x.RDX])
        mc.regs[x.RAX] = 0 if a == b else (1 if a > b else U64_MAX)

    def h_strlen(mc):
        p = mc.regs[x.RDI]
        n = 0
        while mc.memory.read(p + n, 1) != 0:
            n += 1
        mc.regs[x.RAX] = n

    def h_free(mc):
        live.pop(mc.regs[x.RDI], None)

    def h_ropt_create(mc):
        h = next_ropt[0]
        next_ropt[0] += 8
        ropts.add(h)
        mc.regs[x.RAX] = h

    def h_ropt_destroy(mc):
        ropts.discard(mc.regs[x.RDI])

    def h_get_pinned(mc):
        kptr, klen, errptr = mc.regs[x.RDX], mc.regs[x.RCX], mc.regs[x.R8]
        key = mc.memory.bytes_at(kptr, klen) if klen else b""
        db_queries.append(key.hex())
        if db_outcome == "err":
            ep = alloc(len(db_err_bytes) + 1)
            mc.memory.put_bytes(ep, db_err_bytes + b"\x00")
            mc.memory.write(errptr, 8, ep)
            mc.regs[x.RAX] = 0
        elif db_outcome == "none":
            mc.memory.write(errptr, 8, 0)
            mc.regs[x.RAX] = 0
        else:
            mc.memory.write(errptr, 8, 0)
            ph = next_pin[0]
            next_pin[0] += 8
            vp = alloc(max(len(payload), 1))
            if payload:
                mc.memory.put_bytes(vp, payload)
            pins[ph] = (vp, len(payload))
            mc.regs[x.RAX] = ph

    def h_pin_value(mc):
        ph, lenptr = mc.regs[x.RDI], mc.regs[x.RSI]
        vp, vl = pins[ph]
        mc.memory.write(lenptr, 8, vl)
        mc.regs[x.RAX] = vp

    def h_pin_destroy(mc):
        ph = mc.regs[x.RDI]
        require(ph in pins, "pin_destroy called on unknown pin %#x" % ph)
        del pins[ph]
        pins_destroyed[0] += 1

    def h_fail(_mc):
        raise x.Halt("unexpected panic/alloc-error slot reached")

    bind(0x64DF480, h_alloc, 1)
    bind(0x64DF598, h_calloc, 2)
    bind(0x64DF4A0, h_dealloc, 3)
    bind(0x64DF588, h_realloc, 4)
    bind(0x64DF508, h_memcpy, 5)
    bind(0x64DF568, h_memcpy, 6)
    bind(0x64DF750, h_memset, 7)
    bind(0x64DFB50, h_memcmp, 8)
    bind(0x64DF698, h_strlen, 9)
    bind(0x64E20D8, h_free, 10)
    bind(0x64E61A0, h_ropt_create, 11)
    bind(0x64E5B88, h_ropt_destroy, 12)
    bind(0x64E6F60, h_get_pinned, 13)
    bind(0x64E61B0, h_pin_value, 14)
    bind(0x64E61B8, h_pin_destroy, 15)
    bind(0x64DF498, h_fail, 16)
    bind(0x64DF4C0, h_fail, 17)

    kind = case["kind"]
    if kind == "point":
        prefix = bytes.fromhex(case["prefix_hex"])
        arc_inner = alloc(0x60)
        m.memory.put_bytes(arc_inner, bytes(0x60))
        m.memory.write(arc_inner + 0x40, 8, 0xCAFE0001)
        reader_va = alloc(0x30)
        if prefix:
            pp = alloc(len(prefix))
            m.memory.put_bytes(pp, prefix)
            m.memory.put_bytes(reader_va, struct.pack("<QQQQ", len(prefix), pp, len(prefix), arc_inner))
        else:
            m.memory.put_bytes(reader_va, struct.pack("<QQQQ", 0, 1, 0, arc_inner))
        out_va = alloc(0x400)
        ret = m.run(FN_POINT, {x.RDI: out_va, x.RSI: reader_va, x.RDX: case["height"]})
        require(ret == out_va, "point sret mismatch")
        if patches is None:
            require(len(pins) == 0 and len(ropts) == 0, "leaked pin or readoptions")
        tag = m.memory.read(out_va, 8)
        if tag == 2:
            result = {
                "status": "none",
                "queried_key_hex": db_queries[0] if db_queries else "",
                "pins_destroyed": pins_destroyed[0],
            }
        else:
            hdr_num = m.memory.read(out_va + 0x220, 8)
            cached_hash = m.memory.bytes_at(out_va + 0x309, 32).hex()
            result = {
                "status": "some",
                "header_number": hdr_num,
                "block_hash_hex": cached_hash,
                "queried_key_hex": db_queries[0] if db_queries else "",
                "pins_destroyed": pins_destroyed[0],
            }

    elif kind in ("decode_stored", "checked_block"):
        inp_va = alloc(max(len(payload), 1))
        if payload:
            m.memory.put_bytes(inp_va, payload)
        out_va = alloc(0x400)
        m.run(FN_DECODE_STORED, {x.RDI: out_va, x.RSI: inp_va, x.RDX: len(payload)})
        tag = m.memory.read(out_va, 8)
        if tag == 2:
            err_tag = m.memory.read(out_va + 8, 8)
            _cap, ptr, ln = struct.unpack("<QQQ", m.memory.bytes_at(out_va + 0x10, 24))
            msg = m.memory.bytes_at(ptr, ln).decode("utf-8") if ln else ""
            result = {
                "status": "err",
                "error_tag": err_tag,
                "error_message": msg,
            }
        else:
            hdr_num = m.memory.read(out_va + 0x220, 8)
            cached_hash = m.memory.bytes_at(out_va + 0x309, 32).hex()
            tx_len = m.memory.read(out_va + 0x340, 8)
            result = {
                "status": "ok",
                "header_number": hdr_num,
                "block_hash_hex": cached_hash,
                "tx_count": tx_len,
            }

    elif kind == "tx_index":
        prefix = bytes.fromhex(case["prefix_hex"])
        tx_hash = bytes.fromhex(case["tx_hash_hex"])
        require(len(tx_hash) == 32, "tx_hash must be 32 bytes")
        arc_inner = alloc(0x60)
        m.memory.put_bytes(arc_inner, bytes(0x60))
        m.memory.write(arc_inner + 0x40, 8, 0xCAFE0002)
        table_va = alloc(0x30)
        if prefix:
            pp = alloc(len(prefix))
            m.memory.put_bytes(pp, prefix)
            m.memory.put_bytes(table_va, struct.pack("<QQQQ", len(prefix), pp, len(prefix), arc_inner))
        else:
            m.memory.put_bytes(table_va, struct.pack("<QQQQ", 0, 1, 0, arc_inner))
        hash_va = alloc(32)
        m.memory.put_bytes(hash_va, tx_hash)
        out_va = alloc(0x20)
        ret = m.run(FN_TX_READ, {x.RDI: out_va, x.RSI: table_va, x.RDX: hash_va})
        require(ret == out_va, "tx_read sret mismatch")
        if patches is None:
            require(len(pins) == 0 and len(ropts) == 0, "leaked pin or readoptions")
        tag, bn, idx = struct.unpack("<QQQ", m.memory.bytes_at(out_va, 24))
        if tag == 1:
            result = {
                "status": "some",
                "block_number": bn,
                "index": idx,
                "queried_key_hex": db_queries[0] if db_queries else "",
                "pins_destroyed": pins_destroyed[0],
            }
        else:
            if patches is None:
                require(tag == 0, "unexpected Option tag %d in tx_read" % tag)
            result = {
                "status": "none" if tag == 0 else "bad_tag_%d" % tag,
                "queried_key_hex": db_queries[0] if db_queries else "",
                "pins_destroyed": pins_destroyed[0],
            }
    else:
        raise ValueError("unknown kind: " + kind)

    return result, m.seen, m.steps


def build_cases():
    require(keccak256(b"\x80") == EMPTY_ROOT_HASH, "keccak256 EMPTY_ROOT_HASH self-check failed")
    require(keccak256(b"\xc0") == EMPTY_OMMER_HASH, "keccak256 EMPTY_OMMER_HASH self-check failed")

    w1 = [(1, 2, bytes(20), 3)]
    w1_rlp = rlp_list([rlp_uint(1), rlp_uint(2), rlp_bytes(bytes(20)), rlp_uint(3)])
    w1_root = single_leaf_trie_root(w1_rlp)
    require(w1_root != EMPTY_ROOT_HASH, "non-empty withdrawal root must differ from empty root")

    row0, hash0 = build_archive_row(0)
    row1, hash1 = build_archive_row(1)
    row7, hash7 = build_archive_row(7)
    row12, hash12 = build_archive_row(12)
    row1_bad_hash, _ = build_archive_row(1, corrupt_hash_xor=1)
    row1_bad_hash_trunc = row1_bad_hash[:-4]
    row1_trailing, hash1_tr = build_archive_row(1, trailing=b"\xde\xad\xbe\xef")
    row1_map, hash1_map = build_archive_row(1, as_map=True)
    row1_map_d28, hash1_d28 = build_archive_row(1, as_map=True, unknown_depth=28)
    row1_map_d33, _ = build_archive_row(1, as_map=True, unknown_depth=33)
    row1_neg_gas, _ = build_archive_row(1, bad_receipt_neg_gas=True)

    TX_HASH_A = bytes(range(32)).hex()
    TX_HASH_B = bytes([0xAA] * 32).hex()

    cases = []

    def add_point(cid, prefix, height, db_outcome, payload=b"", db_err=b"", expect=None):
        cases.append({
            "case": {
                "id": cid,
                "kind": "point",
                "prefix_hex": prefix.hex(),
                "height": height,
                "db_outcome": db_outcome,
                "payload_hex": payload.hex(),
                "db_err_hex": db_err.hex(),
            },
            "model": expect,
        })

    def add_stored(cid, kind, payload, expect):
        cases.append({
            "case": {
                "id": cid,
                "kind": kind,
                "payload_hex": payload.hex(),
            },
            "model": expect,
        })

    def add_tx(cid, prefix, tx_hash_hex, db_outcome, payload=b"", db_err=b"", expect=None):
        cases.append({
            "case": {
                "id": cid,
                "kind": "tx_index",
                "prefix_hex": prefix.hex(),
                "tx_hash_hex": tx_hash_hex,
                "db_outcome": db_outcome,
                "payload_hex": payload.hex(),
                "db_err_hex": db_err.hex(),
            },
            "model": expect,
        })

    # ---- Group A: 0x2698f40 BlockReader::point (10 vectors) ----
    add_point("point_genesis_ok", b"Eb", 0, "some", row0, expect={
        "status": "some", "header_number": 0, "block_hash_hex": hash0,
        "queried_key_hex": (b"Eb" + struct.pack(">Q", 0)).hex(), "pins_destroyed": 1,
    })
    add_point("point_height1_ok", b"Eb", 1, "some", row1, expect={
        "status": "some", "header_number": 1, "block_hash_hex": hash1,
        "queried_key_hex": (b"Eb" + struct.pack(">Q", 1)).hex(), "pins_destroyed": 1,
    })
    add_point("point_height_endian_ok", b"Eb", 0x0102030405060708, "some", row7, expect={
        "status": "some", "header_number": 7, "block_hash_hex": hash7,
        "queried_key_hex": (b"Eb" + struct.pack(">Q", 0x0102030405060708)).hex(), "pins_destroyed": 1,
    })
    add_point("point_height_u64max_ok", b"Eb", U64_MAX, "some", row12, expect={
        "status": "some", "header_number": 12, "block_hash_hex": hash12,
        "queried_key_hex": (b"Eb" + struct.pack(">Q", U64_MAX)).hex(), "pins_destroyed": 1,
    })
    add_point("point_empty_prefix_ok", b"", 42, "some", row1, expect={
        "status": "some", "header_number": 1, "block_hash_hex": hash1,
        "queried_key_hex": struct.pack(">Q", 42).hex(), "pins_destroyed": 1,
    })
    add_point("point_missing_none", b"Eb", 99, "none", expect={
        "status": "none", "queried_key_hex": (b"Eb" + struct.pack(">Q", 99)).hex(), "pins_destroyed": 0,
    })
    add_point("point_db_err_nonempty", b"Eb", 5, "err", db_err=b"IO error: disk read", expect={
        "status": "none", "queried_key_hex": (b"Eb" + struct.pack(">Q", 5)).hex(), "pins_destroyed": 0,
    })
    add_point("point_db_err_empty", b"Eb", 6, "err", db_err=b"", expect={
        "status": "none", "queried_key_hex": (b"Eb" + struct.pack(">Q", 6)).hex(), "pins_destroyed": 0,
    })
    add_point("point_decode_err_corrupt_msgpack", b"Eb", 7, "some", b"\xc1", expect={
        "status": "none", "queried_key_hex": (b"Eb" + struct.pack(">Q", 7)).hex(), "pins_destroyed": 1,
    })
    add_point("point_decode_err_bad_admission", b"Eb", 8, "some", row1_bad_hash, expect={
        "status": "none", "queried_key_hex": (b"Eb" + struct.pack(">Q", 8)).hex(), "pins_destroyed": 1,
    })

    # ---- Group B: 0x26985d0 decode_stored (14 vectors) ----
    def err_msg(prefix, raw):
        return f"{prefix}: {base64.b64encode(raw).decode('ascii')}"

    add_stored("stored_ok_genesis", "decode_stored", row0, {
        "status": "ok", "header_number": 0, "block_hash_hex": hash0, "tx_count": 0,
    })
    add_stored("stored_ok_height1", "decode_stored", row1, {
        "status": "ok", "header_number": 1, "block_hash_hex": hash1, "tx_count": 0,
    })
    add_stored("stored_ok_trailing_bytes", "decode_stored", row1_trailing, {
        "status": "ok", "header_number": 1, "block_hash_hex": hash1_tr, "tx_count": 0,
    })
    add_stored("stored_ok_map_defaults", "decode_stored", row1_map, {
        "status": "ok", "header_number": 1, "block_hash_hex": hash1_map, "tx_count": 0,
    })
    add_stored("stored_ok_map_depth_28", "decode_stored", row1_map_d28, {
        "status": "ok", "header_number": 1, "block_hash_hex": hash1_d28, "tx_count": 0,
    })
    add_stored("stored_err_empty_marker_read", "decode_stored", b"", {
        "status": "err", "error_tag": 4,
        "error_message": err_msg("IO error while reading marker: failed to fill whole buffer", b""),
    })
    trunc = b"\x95\x81\xa7Reth"
    add_stored("stored_err_trunc_data_read", "decode_stored", trunc, {
        "status": "err", "error_tag": 4,
        "error_message": err_msg("IO error while reading data: unexpected end of file", trunc),
    })
    add_stored("stored_err_reserved_type_mismatch", "decode_stored", b"\xc1", {
        "status": "err", "error_tag": 4,
        "error_message": err_msg("wrong msgpack marker Reserved", b"\xc1"),
    })
    add_stored("stored_err_negative_u64_syntax", "decode_stored", row1_neg_gas, {
        "status": "err", "error_tag": 4,
        "error_message": err_msg("invalid value: integer `-1`, expected u64", row1_neg_gas),
    })
    bad_utf8 = b"\x95\x81\xa2\xff\xfe"
    add_stored("stored_err_bad_utf8", "decode_stored", bad_utf8, {
        "status": "err", "error_tag": 4,
        "error_message": err_msg(
            "string found to be invalid utf8: invalid utf-8 sequence of 1 bytes from index 0",
            bad_utf8,
        ),
    })
    bad_var = b"\x95\x81\xa7BadName"
    add_stored("stored_err_unknown_variant_syntax", "decode_stored", bad_var, {
        "status": "err", "error_tag": 4,
        "error_message": err_msg("unknown variant `BadName`, expected `Reth115`", bad_var),
    })
    add_stored("stored_err_depth_exceeded", "decode_stored", row1_map_d33, {
        "status": "err", "error_tag": 4,
        "error_message": err_msg("depth limit exceeded", row1_map_d33),
    })
    add_stored("stored_err_admission_hash_mismatch", "decode_stored", row1_bad_hash, {
        "status": "err", "error_tag": 4,
        "error_message": err_msg("EVM block hash mismatch", row1_bad_hash),
    })
    add_stored("stored_err_admission_before_trailing_fields", "decode_stored", row1_bad_hash_trunc, {
        "status": "err", "error_tag": 4,
        "error_message": err_msg("EVM block hash mismatch", row1_bad_hash_trunc),
    })

    # ---- Group C: 0x2698760 Table::read<EvmTxLookup> (22 vectors) ----
    key_et_a = (b"Et" + bytes.fromhex(TX_HASH_A)).hex()
    key_et_b = (b"Et" + bytes.fromhex(TX_HASH_B)).hex()

    add_tx("tx_arr_ok", b"Et", TX_HASH_A, "some", b"\x92\x0c\x03", expect={
        "status": "some", "block_number": 12, "index": 3, "queried_key_hex": key_et_a, "pins_destroyed": 1,
    })
    add_tx("tx_arr_zero", b"Et", TX_HASH_A, "some", b"\x92\x00\x00", expect={
        "status": "some", "block_number": 0, "index": 0, "queried_key_hex": key_et_a, "pins_destroyed": 1,
    })
    add_tx("tx_arr_u64max", b"Et", TX_HASH_B, "some",
           b"\x92\xcf\xff\xff\xff\xff\xff\xff\xff\xff\xcf\xff\xff\xff\xff\xff\xff\xff\xfe", expect={
        "status": "some", "block_number": U64_MAX, "index": U64_MAX - 1,
        "queried_key_hex": key_et_b, "pins_destroyed": 1,
    })
    add_tx("tx_arr_trailing", b"Et", TX_HASH_A, "some", b"\x92\x0c\x03\xde\xad", expect={
        "status": "some", "block_number": 12, "index": 3, "queried_key_hex": key_et_a, "pins_destroyed": 1,
    })
    add_tx("tx_map_camel", b"Et", TX_HASH_A, "some", b"\x82\xabblockNumber\xcd\x01\x00\xa5index\x07", expect={
        "status": "some", "block_number": 256, "index": 7, "queried_key_hex": key_et_a, "pins_destroyed": 1,
    })
    add_tx("tx_map_reversed", b"Et", TX_HASH_A, "some", b"\x82\xa5index\x09\xabblockNumber\x2a", expect={
        "status": "some", "block_number": 42, "index": 9, "queried_key_hex": key_et_a, "pins_destroyed": 1,
    })
    add_tx("tx_map_unknown_depth_28", b"Et", TX_HASH_A, "some",
           b"\x83\xabblockNumber\x0c\xa1x" + b"\x91" * 28 + b"\x90\xa5index\x03", expect={
        "status": "some", "block_number": 12, "index": 3, "queried_key_hex": key_et_a, "pins_destroyed": 1,
    })
    add_tx("tx_map_int_keys", b"Et", TX_HASH_A, "some", b"\x82\x00\x37\x01\x42", expect={
        "status": "some", "block_number": 55, "index": 66, "queried_key_hex": key_et_a, "pins_destroyed": 1,
    })
    add_tx("tx_empty_prefix_ok", b"", TX_HASH_A, "some", b"\x92\x07\x08", expect={
        "status": "some", "block_number": 7, "index": 8, "queried_key_hex": TX_HASH_A, "pins_destroyed": 1,
    })
    add_tx("tx_missing_none", b"Et", TX_HASH_A, "none", expect={
        "status": "none", "queried_key_hex": key_et_a, "pins_destroyed": 0,
    })
    add_tx("tx_db_err_nonempty", b"Et", TX_HASH_A, "err", db_err=b"db io error", expect={
        "status": "none", "queried_key_hex": key_et_a, "pins_destroyed": 0,
    })
    add_tx("tx_db_err_empty", b"Et", TX_HASH_A, "err", db_err=b"", expect={
        "status": "none", "queried_key_hex": key_et_a, "pins_destroyed": 0,
    })
    for cid, raw in (
        ("tx_err_empty_marker", b""),
        ("tx_err_truncated_u64", b"\x92\xcf\x01\x02"),
        ("tx_err_reserved_c1", b"\xc1"),
        ("tx_err_negative_u64", b"\x92\xff\x03"),
        ("tx_err_arr_len1", b"\x91\x0c"),
        ("tx_err_arr_len3", b"\x93\x0c\x03\x09"),
        ("tx_err_map_snake", b"\x82\xacblock_number\x0c\xa5index\x03"),
        ("tx_err_map_dup", b"\x83\xabblockNumber\x0c\xabblockNumber\x0d\xa5index\x03"),
        ("tx_err_depth_exceeded", b"\x83\xabblockNumber\x0c\xa1x" + b"\x91" * 33 + b"\xa5index\x03"),
        ("tx_err_bad_utf8", b"\x82\xa2\xff\xfe\x01\xa5index\x03"),
    ):
        add_tx(cid, b"Et", TX_HASH_A, "some", raw, expect={
            "status": "none", "queried_key_hex": key_et_a, "pins_destroyed": 1,
        })

    # ---- Group D: 0x41d5d90 CheckedBlock::try_from admission & header-number validation (23 vectors) ----
    def add_chk_ok(cid, raw, hhash, num, tx_count=0):
        add_stored(cid, "checked_block", raw, {
            "status": "ok", "header_number": num, "block_hash_hex": hhash, "tx_count": tx_count,
        })

    def add_chk_err(cid, raw):
        add_stored(cid, "checked_block", raw, {
            "status": "err", "error_tag": 4,
            "error_message": err_msg("EVM block hash mismatch", raw),
        })

    r, h = build_archive_row(0, withdrawals_root=EMPTY_ROOT_HASH, body_withdrawals=None)
    add_chk_ok("chk_genesis_ok_no_body_w", r, h, 0)

    r, h = build_archive_row(0, withdrawals_root=EMPTY_ROOT_HASH, body_withdrawals=w1)
    add_chk_ok("chk_genesis_ok_overrides_body_w", r, h, 0)

    r, _ = build_archive_row(0, withdrawals_root=None, body_withdrawals=None)
    add_chk_err("chk_genesis_reject_hdr_w_none", r)

    r, _ = build_archive_row(0, withdrawals_root=w1_root, body_withdrawals=w1)
    add_chk_err("chk_genesis_reject_hdr_w_computed", r)

    r, _ = build_archive_row(0, state_root=bytes(32), withdrawals_root=EMPTY_ROOT_HASH)
    add_chk_err("chk_genesis_reject_zero_state", r)

    r, h = build_archive_row(1, withdrawals_root=None, body_withdrawals=None)
    add_chk_ok("chk_nonzero_ok_none_w", r, h, 1)

    r, h = build_archive_row(1, withdrawals_root=EMPTY_ROOT_HASH, body_withdrawals=[])
    add_chk_ok("chk_nonzero_ok_empty_w", r, h, 1)

    r, h = build_archive_row(1, withdrawals_root=w1_root, body_withdrawals=w1)
    add_chk_ok("chk_nonzero_ok_nonempty_w", r, h, 1)

    r, h = build_archive_row(1, receipts_root=bytes([7] * 32))
    add_chk_ok("chk_nonzero_ok_mutated_receipts_root", r, h, 1)

    r, _ = build_archive_row(1, corrupt_hash_xor=0x80)
    add_chk_err("chk_nonzero_reject_hash_mismatch", r)

    r, _ = build_archive_row(1, state_root=EMPTY_ROOT_HASH)
    add_chk_err("chk_nonzero_reject_state_empty_trie", r)

    r, _ = build_archive_row(1, include_ommer=True)
    add_chk_err("chk_nonzero_reject_nonempty_ommers", r)

    r, _ = build_archive_row(1, ommers_hash=bytes(32))
    add_chk_err("chk_nonzero_reject_wrong_ommers_hash", r)

    r, _ = build_archive_row(1, tx_root=bytes(32))
    add_chk_err("chk_nonzero_reject_wrong_tx_root", r)

    r, _ = build_archive_row(1, withdrawals_root=EMPTY_ROOT_HASH, body_withdrawals=None)
    add_chk_err("chk_nonzero_reject_hdr_w_some_body_none", r)

    r, _ = build_archive_row(1, withdrawals_root=None, body_withdrawals=[])
    add_chk_err("chk_nonzero_reject_hdr_w_none_body_some", r)

    r, _ = build_archive_row(1, withdrawals_root=EMPTY_ROOT_HASH, body_withdrawals=w1)
    add_chk_err("chk_nonzero_reject_hdr_w_wrong_bytes", r)

    for tx_kind in ("Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"):
        r, h = build_archive_row(1, tx_kind=tx_kind)
        add_chk_ok(f"chk_nonzero_ok_tx_{tx_kind.lower()}", r, h, 1, tx_count=1)

    r, _ = build_archive_row(1, tx_kind="Eip1559", tx_root_override=EMPTY_ROOT_HASH)
    add_chk_err("chk_nonzero_reject_tx_eip1559_bad_root", r)

    return cases


def verify_static(image):
    # 1. Exact .eh_frame FDE bounds + linear decode on decoded FDEs.
    insn_counts = {}
    for entry, (start, end, name) in DECODED_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        rows = x.decode_range(image, start, end)
        insn_counts[entry] = len(rows)
    for entry, (start, end, name) in STATIC_ONLY_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        rows = x.decode_range(image, start, end)
        insn_counts[entry] = len(rows)
    got_w = image.exact_fde(FN_WITHDRAWALS_ROOT)
    require(got_w == ALL_FDES[FN_WITHDRAWALS_ROOT][:2], "FDE mismatch for calculate_withdrawals_root")

    # 2. Cross-check ALL FDE bounds against GNU readelf --debug-dump=frames.
    readelf_checked = 0
    readelf_bin = shutil.which("readelf")
    require(readelf_bin is not None, "GNU readelf not found on PATH")
    out = subprocess.check_output(
        [readelf_bin, "--debug-dump=frames", str(x.BINARY)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    fde_re = re.compile(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)")
    readelf_fdes = {}
    for m in fde_re.finditer(out):
        s_va = int(m.group(1), 16)
        e_va = int(m.group(2), 16)
        readelf_fdes[s_va] = max(readelf_fdes.get(s_va, 0), e_va)
    for entry, (start, end, name) in ALL_FDES.items():
        require(
            readelf_fdes.get(start) == end,
            "GNU readelf FDE mismatch for %s (%#x): expected %#x, got %r"
            % (name, start, end, readelf_fdes.get(start)),
        )
        readelf_checked += 1

    # 3. Pinned R_X86_64_RELATIVE and R_X86_64_GLOB_DAT GOT slots.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))

    dynsym = image.named[".dynsym"]
    dynstr = image.named[".dynstr"]

    def sym_name(idx):
        if idx == 0:
            return ""
        off = dynsym["offset"] + idx * 24
        st_name = struct.unpack_from("<I", image.blob, off)[0]
        s = dynstr["offset"] + st_name
        e = image.blob.index(b"\x00", s)
        return image.blob[s:e].decode("ascii")

    glob_map = {
        slot: sym_name(sym)
        for slot, kind, _addend, sym in image.relocations()
        if kind == 6
    }
    for slot, expected_sym in GLOB_DAT_SLOTS.items():
        require(
            glob_map.get(slot) == expected_sym,
            "GLOB_DAT slot %#x: expected %s, got %r" % (slot, expected_sym, glob_map.get(slot)),
        )

    # 4. Pinned .rodata constants and 7-entry jump table at 0x5f2b14.
    for va, expected in PINNED_RODATA.items():
        got = raw_bytes(image, va, len(expected))
        require(got == expected, "rodata %#x: expected %r, got %r" % (va, expected, got))
    jt_off = image.offset(0x5F2B14)
    jt_targets = [0x5F2B14 + disp for disp in struct.unpack_from("<7i", image.blob, jt_off)]
    require(jt_targets == EXPECTED_JT_5F2B14, "jump table 0x5f2b14 mismatch: %r" % (jt_targets,))

    # 5. Direct .text E8 caller scan for the 3 directly called targets + RELATIVE ref for 0x41d5d90.
    text_va, text = image.text_bytes()
    callers = {FN_POINT: [], FN_DECODE_STORED: [], FN_TX_READ: [], FN_CHECKED_TRY_FROM: []}
    pos = 0
    while True:
        idx = text.find(b"\xe8", pos)
        if idx == -1:
            break
        if idx + 5 <= len(text):
            rel32 = struct.unpack_from("<i", text, idx + 1)[0]
            va = text_va + idx
            dst = va + 5 + rel32
            if dst in callers:
                callers[dst].append((va, image.fde(va)))
        pos = idx + 1
    require(callers[FN_POINT] == [(0x2B2C078, (0x2B2BE60, 0x2B2C4F1))],
            "direct callers of 0x2698f40 changed: %r" % (callers[FN_POINT],))
    require(callers[FN_DECODE_STORED] == [
        (0x2698337, (0x2698000, 0x26985CC)),
        (0x2698FC4, (0x2698F40, 0x26990CA)),
    ], "direct callers of 0x26985d0 changed: %r" % (callers[FN_DECODE_STORED],))
    require(callers[FN_TX_READ] == [
        (0x2A26AD5, (0x2A267A0, 0x2A26D3C)),
        (0x2A2712C, (0x2A26D40, 0x2A28300)),
    ], "direct callers of 0x2698760 changed: %r" % (callers[FN_TX_READ],))
    require(callers[FN_CHECKED_TRY_FROM] == [], "unexpected direct callers of 0x41d5d90")
    rel_refs_checked = sorted(sl for sl, dst in rel.items() if dst == FN_CHECKED_TRY_FROM)
    require(rel_refs_checked == [0x64E25A8], "RELATIVE refs to 0x41d5d90 changed: %r" % (rel_refs_checked,))

    # 6. Verify every surgical ELF mutant against exact ELF bytes AND GNU objdump.
    objdump_bin = shutil.which("objdump")
    require(objdump_bin is not None, "GNU objdump not found on PATH")
    objdump_checked = 0
    for patch_va, old_b, new_b, insn_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, insn_va, len(expected_bytes))
        require(
            got_bytes == expected_bytes,
            "ELF mutant insn bytes mismatch at %#x (%s): got %s" % (insn_va, desc, got_bytes.hex()),
        )
        require(
            image.blob[image.offset(patch_va)] == old_b,
            "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc),
        )
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        out = subprocess.check_output(
            [
                objdump_bin, "-d", "-Mintel", "--insn-width=16",
                "--start-address=%#x" % insn_va,
                "--stop-address=%#x" % (insn_va + len(expected_bytes)),
                str(x.BINARY),
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        prefix = "%x:" % insn_va
        matched = [line for line in out.splitlines() if line.strip().startswith(prefix)]
        require(len(matched) == 1, "GNU objdump did not anchor instruction at %#x" % insn_va)
        hex_tokens = " ".join("%02x" % b for b in expected_bytes)
        require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (insn_va, matched[0]))
        objdump_checked += 1

    return insn_counts, readelf_checked, objdump_checked


def run_rust_mutants():
    """Run all surgical Rust mutants in an isolated temp dir (never touching the worktree)."""
    with tempfile.TemporaryDirectory(prefix="re009-block-reader-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in (ROOT / "src").iterdir():
            if entry.name == "node115-db":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        tmp_db = tmp_src / "node115-db"
        tmp_db.mkdir()
        for entry in (ROOT / "src" / "node115-db").iterdir():
            if entry.name == "archive-block":
                continue
            (tmp_db / entry.name).symlink_to(entry)
        dst_crate = tmp_db / "archive-block"
        shutil.copytree(
            ROOT / "src" / "node115-db" / "archive-block",
            dst_crate,
            ignore=shutil.ignore_patterns("target"),
        )
        (tmp / "research").symlink_to(ROOT / "research")
        target_dir = tmp / "target"
        manifest = dst_crate / "Cargo.toml"

        def run_cargo():
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--features", "archive-index",
                    "--test", "block_reader_emulation_115",
                    "--target-dir", str(target_dir),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            return proc.returncode, proc.stdout

        base_rc, base_out = run_cargo()
        require(
            base_rc == 0 and "test result: ok." in base_out,
            "unmutated isolated Rust baseline failed (rc=%d):\n%s" % (base_rc, base_out),
        )

        killed = []
        for name, rel_file, target, replacement in RUST_MUTANTS:
            src_file = dst_crate / rel_file
            original = src_file.read_text(encoding="utf-8")
            count = original.count(target)
            require(count == 1, "Rust mutant %s target matched %d times in %s (expected 1)" % (name, count, rel_file))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            src_file.write_text(original.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo()
            finally:
                src_file.write_text(original, encoding="utf-8")
            require(
                rc == 101 and "test result: FAILED." in out,
                "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out),
            )
            killed.append(name)
        return killed


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify vectors, model, ELF and Rust mutants (default)")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts, readelf_checked, objdump_checked = verify_static(image)
    rel = image.relative()
    starts = frozenset(image.starts)

    case_specs = build_cases()
    results = []
    seen_all = set()
    total_steps = 0
    for spec in case_specs:
        case = spec["case"]
        expected = spec["model"]
        actual, seen, steps = emulate_case(image, rel, starts, case)
        require(
            actual == expected,
            "model mismatch on %s:\n  actual:   %r\n  expected: %r" % (case["id"], actual, expected),
        )
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    # Verify 100% reachable-instruction coverage across all 4 target FDEs:
    # Unvisited instructions are strictly dead OOM/unwind/unreachable-enum-tag/OnceCell-uninit blocks.
    dead_sets = {
        FN_POINT: (
            {0x26990AC, 0x26990AF, 0x26990B2, 0x26990B4}                        # anyhow error tag 2 drop
            | {0x26990B6, 0x26990B9, 0x26990BC, 0x26990C2, 0x26990C5}           # _Unwind_Resume pad
        ),
        FN_DECODE_STORED: (
            {0x2698729, 0x269872C, 0x2698731, 0x2698734, 0x2698736, 0x269873B,
             0x269873D, 0x2698743, 0x2698745, 0x2698748, 0x269874B, 0x2698750,
             0x2698753, 0x2698758}                                              # _Unwind_Resume pad
        ),
        FN_TX_READ: (
            {0x2698970, 0x2698975, 0x269897A, 0x2698980}                        # OOM handle_alloc_error (hash)
            | {0x2698A85, 0x2698A8A, 0x2698A8D}                                 # OOM handle_alloc_error (prefix)
            | {0x2698A93, 0x2698A96, 0x2698A9B, 0x2698A9E, 0x2698AA0, 0x2698AA8,
               0x2698AAA, 0x2698AB0, 0x2698AB2, 0x2698AB5, 0x2698ABA, 0x2698ABF,
               0x2698AC1, 0x2698AC7, 0x2698ACA, 0x2698ACD, 0x2698AD3, 0x2698AD6,
               0x2698ADB, 0x2698ADD, 0x2698AE0, 0x2698AE3, 0x2698AE8, 0x2698AEB,
               0x2698AF0, 0x2698AF3, 0x2698AF6, 0x2698AF8, 0x2698AFB, 0x2698B00,
               0x2698B03, 0x2698B06, 0x2698B08, 0x2698B0E, 0x2698B11}           # _Unwind_Resume pads
        ),
        FN_CHECKED_TRY_FROM: (
            {0x41D6081, 0x41D6089, 0x41D6091, 0x41D6096}                        # OnceCell uninit slow path
            | {0x41D609B, 0x41D609E, 0x41D60A1, 0x41D60A6, 0x41D60A8, 0x41D60AE,
               0x41D60B1, 0x41D60B9, 0x41D60BE, 0x41D60C1, 0x41D60C6}           # _Unwind_Resume pads
        ),
    }
    for fn, expected_dead in dead_sets.items():
        s_va, e_va, fn_name = DECODED_FDES[fn]
        rows = x.decode_range(image, s_va, e_va)
        unvisited = {r.va for r in rows if r.va not in seen_all}
        require(
            unvisited == expected_dead,
            "unexpected unvisited instructions in %#x (%s): got=%s expected=%s"
            % (fn, fn_name, [hex(v) for v in sorted(unvisited)], [hex(v) for v in sorted(expected_dead)]),
        )

    # Caller-buffer / stack / heap poison-independence check across ALL vectors (0x00 & 0xCC vs 0xA5).
    for poison in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, rel, starts, row["case"], poison_byte=poison)
            require(
                got == row["expected"],
                "poison 0x%02x changed result on %s" % (poison, row["case"]["id"]),
            )

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: every mutant must semantically alter at least one vector outcome (no crashes/faults).
    elf_killed = []
    for patch_va, old_b, new_b, _insn_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            got, _, _ = emulate_case(image, rel, starts, case, patches=patch)
            if got != row["expected"]:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    # Deterministic verification report.
    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (readelf_verified=%d/%d)"
          % (len(ALL_FDES), len(ALL_FDES), readelf_checked, len(ALL_FDES)))
    print("direct_callers: 0x2698f40=[0x2b2c078@0x2b2be60], "
          "0x26985d0=[0x2698337@0x2698000,0x2698fc4@0x2698f40], "
          "0x2698760=[0x2a26ad5@0x2a267a0,0x2a2712c@0x2a26d40], "
          "0x41d5d90=relative[0x64e25a8]")
    print("relative_slots: %d/%d verified; glob_dat_slots: %d/%d verified; "
          "rodata: %d/%d verified; jump_table_0x5f2b14: 7/7 verified"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS),
             len(GLOB_DAT_SLOTS), len(GLOB_DAT_SLOTS),
             len(PINNED_RODATA), len(PINNED_RODATA)))
    print("vectors: %d (%d point, %d decode_stored, %d tx_index, %d checked_block), total_steps=%d, sha256=%s"
          % (len(results),
             sum(1 for r in results if r["case"]["kind"] == "point"),
             sum(1 for r in results if r["case"]["kind"] == "decode_stored"),
             sum(1 for r in results if r["case"]["kind"] == "tx_index"),
             sum(1 for r in results if r["case"]["kind"] == "checked_block"),
             total_steps,
             vectors_sha))
    print("poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for fn in (FN_POINT, FN_DECODE_STORED, FN_TX_READ, FN_CHECKED_TRY_FROM):
        start, end, name = DECODED_FDES[fn]
        hit = sum(1 for va in seen_all if start <= va < end)
        reachable = insn_counts[fn] - len(dead_sets[fn])
        print("target_coverage: %#x %s %d/%d insns (%d/%d reachable, %d B)"
              % (fn, name, hit, insn_counts[fn], hit, reachable, end - start))
    for entry, (start, end, name) in DECODED_FDES.items():
        if entry in (FN_POINT, FN_DECODE_STORED, FN_TX_READ, FN_CHECKED_TRY_FROM):
            continue
        hit = sum(1 for va in seen_all if start <= va < end)
        print("helper_coverage: %#x %s %d/%d insns (%d B)" % (entry, name, hit, insn_counts[entry], end - start))
    w_s, w_e, w_name = ALL_FDES[FN_WITHDRAWALS_ROOT]
    w_hit = sum(1 for va in seen_all if w_s <= va < w_e)
    print("helper_coverage: %#x %s %d insns executed (%d B)" % (FN_WITHDRAWALS_ROOT, w_name, w_hit, w_e - w_s))
    print("static_only_fdes: %d/%d verified (%s)"
          % (len(STATIC_ONLY_FDES), len(STATIC_ONLY_FDES),
             ", ".join("%#x %s" % (va, name) for va, (_, _, name) in STATIC_ONLY_FDES.items())))
    print("elf_mutants: %d/%d KILLED (semantic=27/27, objdump_verified=%d/%d)"
          % (len(elf_killed), len(ELF_MUTANTS), objdump_checked, len(ELF_MUTANTS)))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
