#!/usr/bin/env python3
"""RE-005 #3907: Offline #115 emulation & wire parity closure for unemulated
encoders in src/bincode-fork (batch.rs, selector.rs, forward.rs):
  - 0x5823210..0x582347d (621 B)   -- two-pass encode_to_vec batch wrapper (batch.rs)
  - 0x581d360..0x581dc24 (2,244 B) -- 9-variant batch::Entry::encode writer (batch.rs)
  - 0x58235d0..0x5823744 (372 B)   -- specialized SelectorFrame encoder (selector.rs)
  - 0x581f160..0x581f797 (1,591 B) -- 7-variant ForwardFrame writer (forward.rs)
plus their entire transitive native helper closure (64 .eh_frame FDEs total)
via tools/x86_115.py.

Never executes the captured ELF binary; interprets pinned #115 bytes offline only.
All 64 FDEs (including SizeWriter pass 0x581dc30, RawVec growth 0x5963a10/0x5963650,
Ring and BTreeMap/BTreeSet encoders, header calendar timestamp conversion 0x4ecaba0,
and all varint/fixed encoders) execute natively as real #115 machine code. Only
runtime allocator/panic RELATIVE GOT slots and the memcpy GLOB_DAT slot are hooked.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-005-i3907-wire-encoders-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-005-i3907-wire-encoders-emulation-115/verify.py --write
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
U64_MAX = (1 << 64) - 1
NICHE = 1 << 63
OK_TAG = 8

# Primary target entry points.
FN_BATCH_WRAPPER = 0x5823210
FN_BATCH_ENTRY_WRITE = 0x581D360
FN_SELECTOR_WRAPPER = 0x58235D0
FN_FORWARD_WRITE = 0x581F160

# Exact transitive closure: all 64 .eh_frame FDEs verified and executed natively.
ALL_FDES = {
    0x4DE6670: (0x4DE6670, 0x4DE6699, "tc_votes_dispatch_size"),
    0x4DE66A0: (0x4DE66A0, 0x4DE66C9, "tc_votes_dispatch_write"),
    0x4E05550: (0x4E05550, 0x4E055CF, "option_quorum_size"),
    0x4E055D0: (0x4E055D0, 0x4E056F3, "option_commit_proof_write"),
    0x4E05700: (0x4E05700, 0x4E057DC, "option_quorum_write"),
    0x4E057E0: (0x4E057E0, 0x4E05937, "snapshot_map_and_set_write"),
    0x4E059D0: (0x4E059D0, 0x4E05AC2, "snapshot_map_and_set_size"),
    0x4E05AD0: (0x4E05AD0, 0x4E05C0D, "option_snapshot_write"),
    0x4ECABA0: (0x4ECABA0, 0x4ECACA4, "header_time_write"),
    0x4ECACB0: (0x4ECACB0, 0x4ECADB4, "header_time_size"),
    0x4FB64C0: (0x4FB64C0, 0x4FB65E1, "client_wire_size"),
    0x4FB65F0: (0x4FB65F0, 0x4FB672D, "client_wire_write"),
    0x51FF790: (0x51FF790, 0x51FFA9D, "btree_addr_u64_write"),
    0x51FFAA0: (0x51FFAA0, 0x51FFDE0, "btree_qc_votes_write"),
    0x51FFDE0: (0x51FFDE0, 0x520018C, "btree_tc_votes_write"),
    0x5200190: (0x5200190, 0x5200489, "btree_addr_u64_size"),
    0x5200810: (0x5200810, 0x5200B30, "btree_tc_votes_size"),
    0x5201150: (0x5201150, 0x52014EF, "btree_qc_votes_size"),
    0x542C7D0: (0x542C7D0, 0x542C880, "tc_vote_row_size"),
    0x542D2C0: (0x542D2C0, 0x542D591, "btree_addr_set_write"),
    0x542D860: (0x542D860, 0x542DB04, "btree_addr_set_size"),
    FN_BATCH_ENTRY_WRITE: (0x581D360, 0x581DC24, "batch_entry_write"),
    0x581DC30: (0x581DC30, 0x581E350, "batch_entry_size"),
    FN_FORWARD_WRITE: (0x581F160, 0x581F797, "forward_frame_write"),
    0x5821F30: (0x5821F30, 0x58220D6, "u32_vec_write"),
    0x58220E0: (0x58220E0, 0x5822157, "u32_size_write"),
    0x58221E0: (0x58221E0, 0x5822256, "fixed20_vec_write"),
    0x5822260: (0x5822260, 0x58222D8, "fixed32_vec_write"),
    0x5822370: (0x5822370, 0x582239B, "fixed32_size_write"),
    0x58223A0: (0x58223A0, 0x58223CB, "fixed20_size_write"),
    0x58223D0: (0x58223D0, 0x582245F, "sig_limbs_size"),
    0x5822910: (0x5822910, 0x5822B90, "u64_vec_write"),
    0x5822B90: (0x5822B90, 0x5822C44, "u64_size_write"),
    FN_BATCH_WRAPPER: (0x5823210, 0x582347D, "batch_encode_to_vec"),
    FN_SELECTOR_WRAPPER: (0x58235D0, 0x5823744, "selector_frame_encode_to_vec"),
    0x58263C0: (0x58263C0, 0x58265CD, "ring_tc_votes_write"),
    0x58265D0: (0x58265D0, 0x582679D, "ring_qc_votes_write"),
    0x58267A0: (0x58267A0, 0x5826989, "ring_tc_votes_size"),
    0x5826B20: (0x5826B20, 0x5826C6F, "ring_addr_u64_pair_size"),
    0x5826C70: (0x5826C70, 0x5826DBF, "ring_addr_u64_values_size"),
    0x5826DC0: (0x5826DC0, 0x5826F41, "ring_addr_u64_pair_write"),
    0x58275B0: (0x58275B0, 0x5827755, "ring_qc_votes_size"),
    0x5827E70: (0x5827E70, 0x5827FF1, "ring_addr_u64_values_write"),
    0x5829210: (0x5829210, 0x58292B7, "commit_proof_signed_header_write"),
    0x58292C0: (0x58292C0, 0x5829367, "commit_proof_signed_header_size"),
    0x5963650: (0x5963650, 0x5963739, "rawvec_grow_amortized"),
    0x5963A10: (0x5963A10, 0x5963A9E, "rawvec_reserve_handle"),
    0x59668D0: (0x59668D0, 0x5966A23, "quorum_size"),
    0x5966A30: (0x5966A30, 0x5966B83, "quorum_write"),
    0x5966B90: (0x5966B90, 0x5966CC1, "vote_body_write"),
    0x5966CD0: (0x5966CD0, 0x5966DFD, "vote_body_size"),
    0x5967060: (0x5967060, 0x596728E, "block_header_write"),
    0x5967290: (0x5967290, 0x59674AE, "block_header_size"),
    0x59676C0: (0x59676C0, 0x59677BA, "timeout_vote_body_write"),
    0x59677C0: (0x59677C0, 0x59678B3, "timeout_vote_body_size"),
    0x5967F70: (0x5967F70, 0x596809E, "block_signature_size"),
    0x59681D0: (0x59681D0, 0x5968332, "block_signature_write"),
    0x59CDF40: (0x59CDF40, 0x59CE03A, "snapshot_prefix_write"),
    0x5B56070: (0x5B56070, 0x5B561DB, "status_wire_size"),
    0x5B561E0: (0x5B561E0, 0x5B56317, "status_wire_write"),
    0x5B56E10: (0x5B56E10, 0x5B56F70, "attachments_vec_write"),
    0x5B56F70: (0x5B56F70, 0x5B5708A, "attachments_vec_size"),
    0x5B5B360: (0x5B5B360, 0x5B5B40F, "pair_tail_write"),
    0x5B5C1C0: (0x5B5C1C0, 0x5B5C2C3, "option_snapshot_size"),
}

TARGET_FDES = (
    FN_BATCH_WRAPPER,
    FN_BATCH_ENTRY_WRITE,
    FN_SELECTOR_WRAPPER,
    FN_FORWARD_WRITE,
)

# Pinned R_X86_64_RELATIVE GOT slots.
RELATIVE_SLOTS = {
    0x64DF480: 0x6355830,  # malloc
    0x64DF498: 0x141E264,  # RawVec handle_error(align_or_kind, size)
    0x64DF4A0: 0x635DE30,  # sized dealloc(ptr, size, flags)
    0x64DF520: 0x1681DA0,  # panic_const_add_overflow
    0x64DF580: 0x635A790,  # aligned realloc
    0x64DF588: 0x635A7A0,  # realloc
    0x64DF590: 0x63577F0,  # aligned alloc
    0x64DF830: 0x1680C10,  # panic_explicit (btree navigate unreachable)
}

# Pinned R_X86_64_GLOB_DAT import slot.
IMPORT_MEMCPY_SLOT = 0x64DF508
MARK_MEMCPY = x.MARK_BASE + 0x10

# Pinned .rodata variant constants & jump tables.
PINNED_RODATA = {
    0x459E6C: struct.pack("<I", 0),
    0x45A05C: struct.pack("<I", 1),
    0x459FBC: struct.pack("<I", 2),
    0x459FC4: struct.pack("<I", 3),
    0x459E70: struct.pack("<I", 4),
    0x459E5C: struct.pack("<I", 5),
    0x45A008: struct.pack("<I", 6),
    0x459E74: struct.pack("<I", 7),
    0x45A0C8: struct.pack("<I", 8),
    # Relative i32 jump tables:
    0x935ADC: struct.pack(
        "<9i",
        0x581D3A4 - 0x935ADC, 0x581D69C - 0x935ADC, 0x581D4CE - 0x935ADC,
        0x581D56C - 0x935ADC, 0x581D452 - 0x935ADC, 0x581D6EA - 0x935ADC,
        0x581D79C - 0x935ADC, 0x581D61E - 0x935ADC, 0x581D862 - 0x935ADC,
    ),
    0x935B00: struct.pack(
        "<9i",
        0x581DC72 - 0x935B00, 0x581DF4F - 0x935B00, 0x581DD9A - 0x935B00,
        0x581DE49 - 0x935B00, 0x581DD1F - 0x935B00, 0x581DF8C - 0x935B00,
        0x581E03D - 0x935B00, 0x581DEFA - 0x935B00, 0x581E12C - 0x935B00,
    ),
    0x935B40: struct.pack(
        "<7i",
        0x581F1E4 - 0x935B40, 0x581F439 - 0x935B40, 0x581F2FF - 0x935B40,
        0x581F39D - 0x935B40, 0x581F25D - 0x935B40, 0x581F4C7 - 0x935B40,
        0x581F569 - 0x935B40,
    ),
}

PINNED_LOCATIONS = {
    0x64B0EF0: ("z_forks/bincode-fork/src/enc/write.rs", 78, 9),
    0x64BCB78: ("z_forks/bincode-fork/src/enc/write.rs", 78, 9),
    0x64A2068: ("library/alloc/src/collections/btree/navigate.rs", 161, 36),
    0x64A3718: ("library/alloc/src/collections/btree/navigate.rs", 534, 47),
}

EXPECTED_CALLERS = {
    FN_BATCH_WRAPPER: [(0x4E45F03, (0x4E45E70, 0x4E46086)), (0x4E45FA5, (0x4E45E70, 0x4E46086))],
    FN_BATCH_ENTRY_WRITE: [(0x58233C9, (0x5823210, 0x582347D))],
    FN_SELECTOR_WRAPPER: [(0x4E45573, (0x4E454E0, 0x4E456F6)), (0x4E45615, (0x4E454E0, 0x4E456F6))],
    FN_FORWARD_WRITE: [(0x542CC8F, (0x542CC40, 0x542CFC0)), (0x5823803, (0x5823750, 0x5823892))],
}

# Surgical 1-byte ELF mutants across all 4 target functions & key helpers.
# Tuple: (patch_va, old_byte, new_byte, insn_va, expected_insn_hex, description)
ELF_MUTANTS = [
    # 0x58235d0 SelectorFrame
    (0x58235ED, 0x03, 0x04, 0x58235EC, "bf03000000", "0x58235d0 SelectorFrame alloc size 3 -> 4"),
    (0x582362A, 0x74, 0x75, 0x582362A, "7418", "0x58235d0 SelectorFrame selector zero je -> jne"),
    (0x582367E, 0x00, 0x01, 0x582367B, "c6043000", "0x58235d0 SelectorFrame trailing byte 0 -> 1"),
    # 0x5823210 Batch wrapper
    (0x582327A, 0x78, 0x70, 0x5823277, "4c69fb78010000", "0x5823210 Batch entry stride 0x178 -> 0x170"),
    (0x5823289, 0x74, 0x75, 0x5823289, "743e", "0x5823210 Batch empty check je -> jne"),
    (0x58232D2, 0x88, 0x89, 0x58232D1, "0f8877010000", "0x5823210 Batch isize::MAX guard js -> jns"),
    # 0x581d360 batch::Entry writer (all 9 variants + trailing extra)
    (0x581D3B9, 0x00, 0x09, 0x581D3B6, "c6043000", "0x581d360 batch::Entry::Header tag 0 -> 9"),
    (0x581D6B1, 0x01, 0x09, 0x581D6AE, "c6043001", "0x581d360 batch::Entry::Client tag 1 -> 9"),
    (0x581D4E3, 0x02, 0x09, 0x581D4E0, "c6043002", "0x581d360 batch::Entry::Vote tag 2 -> 9"),
    (0x581D581, 0x03, 0x09, 0x581D57E, "c6043003", "0x581d360 batch::Entry::TimeoutVote tag 3 -> 9"),
    (0x581D46B, 0x04, 0x09, 0x581D468, "c6040104", "0x581d360 batch::Entry::Timeout tag 4 -> 9"),
    (0x581D6FF, 0x05, 0x09, 0x581D6FC, "c6043005", "0x581d360 batch::Entry::Status tag 5 -> 9"),
    (0x581D7B1, 0x06, 0x09, 0x581D7AE, "c6043006", "0x581d360 batch::Entry::Pair tag 6 -> 9"),
    (0x581D637, 0x07, 0x09, 0x581D634, "c6043007", "0x581d360 batch::Entry::Bytes tag 7 -> 9"),
    (0x581D87B, 0x08, 0x09, 0x581D878, "c6043008", "0x581d360 batch::Entry::NumberHash tag 8 -> 9"),
    (0x581D858, 0x14, 0x10, 0x581D855, "4883c614", "0x581d360 batch::Entry trailing 20B advance 0x14 -> 0x10"),
    # 0x581f160 ForwardFrame writer (origin + all 7 variants)
    (0x581F1BA, 0x14, 0x10, 0x581F1B7, "4883c614", "0x581f160 ForwardFrame origin 20B advance 0x14 -> 0x10"),
    (0x581F1F5, 0x00, 0x07, 0x581F1F2, "c6043000", "0x581f160 ForwardFrame::Opaque tag 0 -> 7"),
    (0x581F44A, 0x01, 0x07, 0x581F447, "c6043001", "0x581f160 ForwardFrame::Timeout tag 1 -> 7"),
    (0x581F310, 0x02, 0x07, 0x581F30D, "c6043002", "0x581f160 ForwardFrame::Header tag 2 -> 7"),
    (0x581F3AE, 0x03, 0x07, 0x581F3AB, "c6043003", "0x581f160 ForwardFrame::Vote tag 3 -> 7"),
    (0x581F26E, 0x04, 0x07, 0x581F26B, "c6043004", "0x581f160 ForwardFrame::TimeoutVote tag 4 -> 7"),
    (0x581F4D8, 0x05, 0x07, 0x581F4D5, "c6043005", "0x581f160 ForwardFrame::Status tag 5 -> 7"),
    (0x581F57A, 0x06, 0x07, 0x581F577, "c6043006", "0x581f160 ForwardFrame::Pair tag 6 -> 7"),
    # Shared domain helpers
    (0x4ECAC24, 0xC5, 0xC6, 0x4ECAC22, "81c1c506f5ff", "0x4ecaba0 header_time epoch day offset -719163 -> -719162"),
    (0x5B56266, 0x49, 0x48, 0x5B56264, "480f49d1", "0x5b561e0 Status signed_80 zigzag cmovns -> cmovs"),
    (0x59CDF7F, 0x01, 0x00, 0x59CDF7C, "c6043001", "0x59cdf40 Snapshot addresses Some tag 1 -> 0"),
    (0x4E05844, 0x01, 0x00, 0x4E05841, "c6040101", "0x4e057e0 Snapshot map_and_set Some tag 1 -> 0"),
]

# Isolated Rust mutants against src/bincode-fork/src/{batch,selector,forward}.rs.
# Tuple: (name, rel_src_path, target, replacement)
RUST_MUTANTS = [
    (
        "batch_header_tag_wrong",
        "src/batch.rs",
        "            Self::Header(sig, header) => {\n                e.write_u32(0)?;",
        "            Self::Header(sig, header) => {\n                e.write_u32(1)?;",
    ),
    (
        "batch_client_tag_wrong",
        "src/batch.rs",
        "            Self::Client(client) => {\n                e.write_u32(1)?;",
        "            Self::Client(client) => {\n                e.write_u32(0)?;",
    ),
    (
        "batch_vote_tag_wrong",
        "src/batch.rs",
        "            Self::Vote(sig, sender, words, hash, extra) => {\n                e.write_u32(2)?;",
        "            Self::Vote(sig, sender, words, hash, extra) => {\n                e.write_u32(3)?;",
    ),
    (
        "batch_vote_extra_dropped",
        "src/batch.rs",
        "                e.write_bytes(hash)?;\n                e.write_bytes(extra)",
        "                e.write_bytes(hash)",
    ),
    (
        "batch_tvote_tag_wrong",
        "src/batch.rs",
        "            Self::TimeoutVote(sig, sender, words, quorum) => {\n                e.write_u32(3)?;",
        "            Self::TimeoutVote(sig, sender, words, quorum) => {\n                e.write_u32(4)?;",
    ),
    (
        "batch_timeout_tag_wrong",
        "src/batch.rs",
        "            Self::Timeout(timeout) => {\n                e.write_u32(4)?;",
        "            Self::Timeout(timeout) => {\n                e.write_u32(5)?;",
    ),
    (
        "batch_status_tag_wrong",
        "src/batch.rs",
        "            Self::Status(sig, status) => {\n                e.write_u32(5)?;",
        "            Self::Status(sig, status) => {\n                e.write_u32(6)?;",
    ),
    (
        "batch_pair_tag_wrong",
        "src/batch.rs",
        "            Self::Pair(sig, a, b, x, y, extra) => {\n                e.write_u32(6)?;",
        "            Self::Pair(sig, a, b, x, y, extra) => {\n                e.write_u32(7)?;",
    ),
    (
        "batch_pair_extra_dropped",
        "src/batch.rs",
        "                e.write_u64(*y)?;\n                e.write_bytes(extra)",
        "                e.write_u64(*y)",
    ),
    (
        "batch_bytes_tag_wrong",
        "src/batch.rs",
        "            Self::Bytes(bytes) => {\n                e.write_u32(7)?;",
        "            Self::Bytes(bytes) => {\n                e.write_u32(8)?;",
    ),
    (
        "batch_numhash_tag_wrong",
        "src/batch.rs",
        "            Self::NumberHash(number, hash) => {\n                e.write_u32(8)?;",
        "            Self::NumberHash(number, hash) => {\n                e.write_u32(9)?;",
    ),
    (
        "batch_len_prefix_off_by_one",
        "src/batch.rs",
        "            e.write_usize(self.0.len())?;",
        "            e.write_usize(self.0.len() + 1)?;",
    ),
    (
        "selector_collapse_inverted",
        "src/selector.rs",
        "        if self.selector != 0 {",
        "        if self.selector == 0 {",
    ),
    (
        "selector_trailing_byte_nonzero",
        "src/selector.rs",
        "        encoder.writer().write(&[0])?;",
        "        encoder.writer().write(&[1])?;",
    ),
    (
        "selector_raw_prefix_masked",
        "src/selector.rs",
        "        encoder.writer().write(&[self.prefix])?;",
        "        encoder.writer().write(&[self.prefix & 0x7f])?;",
    ),
    (
        "forward_origin_skipped",
        "src/forward.rs",
        "        e.write_bytes(&self.origin)?;",
        "        let _ = &self.origin;",
    ),
    (
        "forward_opaque_tag_wrong",
        "src/forward.rs",
        "            Body::Opaque(bytes) => {\n                e.write_u8(0)?;",
        "            Body::Opaque(bytes) => {\n                e.write_u8(1)?;",
    ),
    (
        "forward_timeout_tag_wrong",
        "src/forward.rs",
        "            Body::Timeout(t) => {\n                e.write_u8(1)?;",
        "            Body::Timeout(t) => {\n                e.write_u8(2)?;",
    ),
    (
        "forward_header_tag_wrong",
        "src/forward.rs",
        "            Body::Header(sig, h) => {\n                e.write_u8(2)?;",
        "            Body::Header(sig, h) => {\n                e.write_u8(3)?;",
    ),
    (
        "forward_vote_tag_wrong",
        "src/forward.rs",
        "            Body::Vote(sig, a, words, hash) => {\n                e.write_u8(3)?;",
        "            Body::Vote(sig, a, words, hash) => {\n                e.write_u8(4)?;",
    ),
    (
        "forward_tvote_tag_wrong",
        "src/forward.rs",
        "            Body::TimeoutVote(sig, a, words, q) => {\n                e.write_u8(4)?;",
        "            Body::TimeoutVote(sig, a, words, q) => {\n                e.write_u8(5)?;",
    ),
    (
        "forward_status_tag_wrong",
        "src/forward.rs",
        "            Body::Status(sig, status) => {\n                e.write_u8(5)?;",
        "            Body::Status(sig, status) => {\n                e.write_u8(6)?;",
    ),
    (
        "forward_pair_tag_wrong",
        "src/forward.rs",
        "            Body::Pair(sig, a, b, x, y) => {\n                e.write_u8(6)?;",
        "            Body::Pair(sig, a, b, x, y) => {\n                e.write_u8(7)?;",
    ),
    (
        "forward_status_signed_80_negated",
        "src/forward.rs",
        "        e.write_i64(self.signed_80)?;",
        "        e.write_i64(self.signed_80.wrapping_neg())?;",
    ),
    (
        "forward_snapshot_presence_inverted",
        "src/forward.rs",
        "        e.write_u8(u8::from(self.map_and_set.is_some()))?;",
        "        e.write_u8(u8::from(self.map_and_set.is_none()))?;",
    ),
]


def require(cond, msg):
    if not cond:
        raise SystemExit("FAIL: " + msg)


def raw_bytes(image, va, count):
    off = image.offset(va)
    return bytes(image.blob[off:off + count])


# ---------------------------------------------------------------------------
# Pure Python reference wire model (standard bincode varint little-endian)
# ---------------------------------------------------------------------------

def enc_varint_u64(v):
    assert 0 <= v <= U64_MAX
    if v < 0xFB:
        return bytes([v])
    if v <= 0xFFFF:
        return b"\xfb" + struct.pack("<H", v)
    if v <= 0xFFFFFFFF:
        return b"\xfc" + struct.pack("<I", v)
    return b"\xfd" + struct.pack("<Q", v)


def enc_varint_u32(v):
    assert 0 <= v <= 0xFFFFFFFF
    return enc_varint_u64(v)


def enc_zigzag_i64(v):
    assert -(1 << 63) <= v < (1 << 63)
    if v >= 0:
        u = v << 1
    else:
        u = ((-v) << 1) - 1
    return enc_varint_u64(u)


def packed_date_from_ymd(year, month, day):
    def is_leap(y):
        r = y % 400
        return r % 4 == 0 and (r % 100 != 0 or r == 0)

    mdays = [31, 29 if is_leap(year) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if not 1 <= month <= 12 or not 1 <= day <= mdays[month - 1]:
        raise ValueError('invalid date: %r-%r-%r' % (year, month, day))
    ordinal = day + sum(mdays[:month - 1])
    low = year % 400
    start = 365 * low + (low + 3) // 4 - (low + 99) // 100 + (low + 399) // 400
    flags = (0 if is_leap(year) else 8) | ((start + 3) % 7 + 1)
    return (((year & 0xFFFFFFFF) << 13) | (ordinal << 4) | flags) & 0xFFFFFFFF


def header_seconds(packed_date, second_of_day):
    signed = packed_date - (1 << 32) if packed_date & 0x80000000 else packed_date
    years = (signed >> 13) - 1
    ordinal = (packed_date >> 4) & 511
    days = 365 * years + (years // 4) - (years // 100) + (years // 400) + ordinal
    return (days - 719_163) * 86_400 + second_of_day


def model_sig(s):
    out = bytearray()
    for limb in s["limbs"]:
        out.extend(enc_varint_u64(limb))
    out.append(s["recovery"])
    return bytes(out)


def model_quorum(q):
    out = bytearray()
    for f in q["fields"]:
        out.extend(enc_varint_u64(f))
    out.extend(bytes.fromhex(q["hash"]))
    out.extend(enc_varint_u64(len(q["votes"])))
    for v in q["votes"]:
        out.extend(bytes.fromhex(v["signer"]))
        out.extend(model_sig(v["sig"]))
    return bytes(out)


def model_timeout(t):
    out = bytearray()
    out.extend(enc_varint_u64(t["field"]))
    out.extend(model_quorum(t["quorum"]))
    out.extend(enc_varint_u64(len(t["votes"])))
    for v in t["votes"]:
        out.extend(bytes.fromhex(v["signer"]))
        out.extend(enc_varint_u64(v["value"]))
        out.extend(model_sig(v["sig"]))
    return bytes(out)


def model_header(h):
    out = bytearray()
    out.extend(bytes.fromhex(h["address"]))
    out.extend(enc_varint_u64(len(h["hashes"])))
    for d in h["hashes"]:
        out.extend(bytes.fromhex(d))
    secs = header_seconds(h["packed_date"], h["second_of_day"])
    out.extend(enc_zigzag_i64(secs))
    out.extend(enc_varint_u32(h["nanoseconds"]))
    p = h["parent"]
    if p["variant"] == "Quorum":
        out.extend(enc_varint_u32(0))
        out.extend(model_quorum(p["quorum"]))
    else:
        out.extend(enc_varint_u32(1))
        out.extend(model_timeout(p["certificate"]))
        if p["extra"] is None:
            out.append(0)
        else:
            out.append(1)
            out.extend(model_quorum(p["extra"]))
    return bytes(out)


def model_client(c):
    out = bytearray()
    b = c["block"]
    out.extend(model_sig(b["signature"]))
    out.extend(model_header(b["header"]))
    if b["commit_proof"] is None:
        out.append(0)
    else:
        cp = b["commit_proof"]
        out.append(1)
        out.extend(model_sig(cp["signature"]))
        out.extend(model_header(cp["header"]))
        out.extend(model_quorum(cp["quorum"]))
    out.extend(enc_varint_u64(len(c["attachments"])))
    for a in c["attachments"]:
        out.extend(bytes.fromhex(a["id"]))
        raw = bytes.fromhex(a["bytes_hex"])
        out.extend(enc_varint_u64(len(raw)))
        out.extend(raw)
    return bytes(out)


def model_rows(rows):
    out = bytearray()
    out.extend(enc_varint_u64(len(rows)))
    for r in rows:
        out.extend(bytes.fromhex(r["addr"]))
        out.extend(enc_varint_u64(r["value"]))
    return bytes(out)


def model_keys(keys):
    out = bytearray()
    out.extend(enc_varint_u64(len(keys)))
    for k in keys:
        out.extend(bytes.fromhex(k))
    return bytes(out)


def model_status(st):
    out = bytearray()
    out.extend(bytes.fromhex(st["sender"]))
    out.extend(enc_varint_u64(st["word_78"]))
    out.extend(enc_varint_u32(st["word_a4"]))
    out.extend(enc_zigzag_i64(st["signed_80"]))
    out.extend(enc_varint_u64(st["word_88"]))
    snap = st["snapshot"]
    if snap is None:
        out.append(0)
    else:
        out.append(1)
        ms = snap["map_and_set"]
        if ms is None:
            out.append(0)
        else:
            out.append(1)
            out.extend(model_rows(ms["rows"]))
            out.extend(model_keys(ms["keys"]))
        addrs = snap["addresses"]
        if addrs is None:
            out.append(0)
        else:
            out.append(1)
            out.extend(model_keys(addrs["keys"]))
        out.extend(model_rows(snap["values"]["rows"]))
    return bytes(out)


def model_batch_entry(e):
    v = e["variant"]
    out = bytearray()
    if v == "Header":
        out.append(0)
        out.extend(model_sig(e["sig"]))
        out.extend(model_header(e["header"]))
    elif v == "Client":
        out.append(1)
        out.extend(model_client(e["client"]))
    elif v == "Vote":
        out.append(2)
        out.extend(model_sig(e["sig"]))
        out.extend(bytes.fromhex(e["sender"]))
        for w in e["words"]:
            out.extend(enc_varint_u64(w))
        out.extend(bytes.fromhex(e["hash"]))
        out.extend(bytes.fromhex(e["extra"]))
    elif v == "TimeoutVote":
        out.append(3)
        out.extend(model_sig(e["sig"]))
        out.extend(bytes.fromhex(e["sender"]))
        for w in e["words"]:
            out.extend(enc_varint_u64(w))
        out.extend(model_quorum(e["quorum"]))
    elif v == "Timeout":
        out.append(4)
        out.extend(model_timeout(e["timeout"]))
    elif v == "Status":
        out.append(5)
        out.extend(model_sig(e["sig"]))
        out.extend(model_status(e["status"]))
    elif v == "Pair":
        out.append(6)
        out.extend(model_sig(e["sig"]))
        out.extend(bytes.fromhex(e["a"]))
        out.extend(bytes.fromhex(e["b"]))
        out.extend(enc_varint_u32(e["x"]))
        out.extend(enc_varint_u64(e["y"]))
        out.extend(bytes.fromhex(e["extra"]))
    elif v == "Bytes":
        out.append(7)
        raw = bytes.fromhex(e["bytes_hex"])
        out.extend(enc_varint_u64(len(raw)))
        out.extend(raw)
    elif v == "NumberHash":
        out.append(8)
        out.extend(enc_varint_u64(e["number"]))
        out.extend(bytes.fromhex(e["hash"]))
    else:
        raise ValueError("unknown batch entry variant: " + v)
    return bytes(out)


def model_forward_frame(case):
    out = bytearray(bytes.fromhex(case["prefix_hex"]))
    out.extend(bytes.fromhex(case["origin"]))
    b = case["body"]
    v = b["variant"]
    if v == "Opaque":
        out.append(0)
        raw = bytes.fromhex(b["bytes_hex"])
        out.extend(enc_varint_u64(len(raw)))
        out.extend(raw)
    elif v == "Timeout":
        out.append(1)
        out.extend(model_timeout(b["timeout"]))
    elif v == "Header":
        out.append(2)
        out.extend(model_sig(b["sig"]))
        out.extend(model_header(b["header"]))
    elif v == "Vote":
        out.append(3)
        out.extend(model_sig(b["sig"]))
        out.extend(bytes.fromhex(b["sender"]))
        for w in b["words"]:
            out.extend(enc_varint_u64(w))
        out.extend(bytes.fromhex(b["hash"]))
    elif v == "TimeoutVote":
        out.append(4)
        out.extend(model_sig(b["sig"]))
        out.extend(bytes.fromhex(b["sender"]))
        for w in b["words"]:
            out.extend(enc_varint_u64(w))
        out.extend(model_quorum(b["quorum"]))
    elif v == "Status":
        out.append(5)
        out.extend(model_sig(b["sig"]))
        out.extend(model_status(b["status"]))
    elif v == "Pair":
        out.append(6)
        out.extend(model_sig(b["sig"]))
        out.extend(bytes.fromhex(b["a"]))
        out.extend(bytes.fromhex(b["b"]))
        out.extend(enc_varint_u32(b["x"]))
        out.extend(enc_varint_u64(b["y"]))
    else:
        raise ValueError("unknown forward body variant: " + v)
    return bytes(out)


def model_case(case):
    kind = case["kind"]
    if kind == "selector":
        if case.get("refuse_alloc") == 1:
            return {
                "status": "noreturn",
                "reason": "handle_error",
                "args": [1, 3],
            }
        raw = bytes([case["prefix"], 1 if case["selector"] != 0 else 0, 0])
        return {
            "status": "ok",
            "cap": 3,
            "len": 3,
            "output_hex": raw.hex(),
        }
    if kind == "batch":
        entries = case["entries"]
        # Synthetic SizeWriter overflow / isize::MAX capacity-overflow vectors
        if len(entries) == 1 and "synthetic_len" in entries[0]:
            slen = entries[0]["synthetic_len"]
            prefix_sz = len(enc_varint_u64(1)) + 1 + len(enc_varint_u64(slen))
            if prefix_sz + slen > U64_MAX:
                return {
                    "status": "noreturn",
                    "reason": "add_overflow",
                    "location": list(PINNED_LOCATIONS[0x64BCB78]),
                }
            total = prefix_sz + slen
            require(total >= NICHE, "expected synthetic total >= 2^63")
            return {
                "status": "noreturn",
                "reason": "handle_error",
                "args": [0, total],
            }
        out = bytearray(enc_varint_u64(len(entries)))
        for e in entries:
            out.extend(model_batch_entry(e))
        if case.get("refuse_alloc") == 1:
            return {
                "status": "noreturn",
                "reason": "handle_error",
                "args": [1, len(out)],
            }
        return {
            "status": "ok",
            "cap": len(out),
            "len": len(out),
            "output_hex": out.hex(),
        }
    if kind == "batch_entry_grow":
        out = bytearray(bytes.fromhex(case["prefix_hex"]))
        out.extend(model_batch_entry(case["entry"]))
        return {
            "status": "ok",
            "len": len(out),
            "output_hex": out.hex(),
        }
    if kind == "forward":
        out = model_forward_frame(case)
        return {
            "status": "ok",
            "len": len(out),
            "output_hex": out.hex(),
        }
    raise ValueError("unknown kind: " + kind)


# ---------------------------------------------------------------------------
# Native #115 memory builders & offline x86-64 emulation harness
# ---------------------------------------------------------------------------

class StopTrap(Exception):
    def __init__(self, payload):
        self.payload = payload


# BTree node layout descriptors verified from #115 disassembly:
# (node_size_leaf, node_size_internal, parent_off, parent_idx_off, len_off, edges_off, key_off, key_stride, val_off, val_stride)
BTREE_TC_LAYOUT = (0x458, 0x4B8, 0x370, 0x454, 0x456, 0x458, 0x378, 20, 0x00, 0x50)
BTREE_QC_LAYOUT = (0x400, 0x460, 0x000, 0x3FC, 0x3FE, 0x400, 0x320, 20, 0x08, 0x48)
BTREE_AU_LAYOUT = (0x140, 0x1A0, 0x000, 0x13C, 0x13E, 0x140, 0x060, 20, 0x08, 0x08)
BTREE_SET_LAYOUT = (0x0E8, 0x148, 0x000, 0x0E4, 0x0E6, 0x0E8, 0x008, 20, None, 0)


class Builder:
    def __init__(self, mem, arena_start, poison_byte):
        self.mem = mem
        self.cursor = arena_start
        self.poison = poison_byte

    def alloc(self, size, align=16):
        align = max(align, 8)
        addr = (self.cursor + align - 1) & ~(align - 1)
        end = addr + max(size, 1)
        require(end <= x.HEAP_BASE + x.HEAP_SIZE - 0x100000, "builder arena exhausted")
        self.cursor = end
        return addr

    def write_sig_inline(self, addr, s):
        for i, limb in enumerate(s["limbs"]):
            self.mem.write(addr + i * 8, 8, limb)
        self.mem.write(addr + 64, 1, s["recovery"])

    def alloc_arc_vec_u8(self, data, synthetic_len=None):
        # Arc<Vec<u8>>: +0x00 strong, +0x08 weak, +0x10 cap, +0x18 ptr, +0x20 len
        arc = self.alloc(0x28, 16)
        self.mem.write(arc + 0x00, 8, 1)
        self.mem.write(arc + 0x08, 8, 1)
        if synthetic_len is not None:
            self.mem.write(arc + 0x10, 8, synthetic_len)
            self.mem.write(arc + 0x18, 8, 1)
            self.mem.write(arc + 0x20, 8, synthetic_len)
            return arc
        if data:
            buf = self.alloc(len(data), 8)
            self.mem.put_bytes(buf, data)
            self.mem.write(arc + 0x10, 8, len(data))
            self.mem.write(arc + 0x18, 8, buf)
            self.mem.write(arc + 0x20, 8, len(data))
        else:
            self.mem.write(arc + 0x10, 8, 0)
            self.mem.write(arc + 0x18, 8, 1)
            self.mem.write(arc + 0x20, 8, 0)
        return arc

    def write_ring(self, addr, rows_bytes, row_size, cap, head):
        n = len(rows_bytes)
        if cap == 0:
            require(n == 0 and head == 0, "cap=0 ring must be empty with head=0")
            self.mem.write(addr + 0x00, 8, 0)
            self.mem.write(addr + 0x08, 8, 1)
            self.mem.write(addr + 0x10, 8, 0)
            self.mem.write(addr + 0x18, 8, 0)
            return
        require(n <= cap and 0 <= head < cap and cap < NICHE, "invalid ring geometry")
        buf = self.alloc(cap * row_size, 16)
        for i, row in enumerate(rows_bytes):
            require(len(row) == row_size, "ring row size mismatch")
            slot = (head + i) % cap
            self.mem.put_bytes(buf + slot * row_size, row)
        self.mem.write(addr + 0x00, 8, cap)
        self.mem.write(addr + 0x08, 8, buf)
        self.mem.write(addr + 0x10, 8, head)
        self.mem.write(addr + 0x18, 8, n)

    def write_btree(self, addr, kv_list, layout, height=0):
        # Writes 24-byte BTreeMap/BTreeSet header: +0x00 root, +0x08 height, +0x10 len.
        leaf_sz, int_sz, par_off, pidx_off, len_off, edges_off, key_off, key_st, val_off, val_st = layout
        n = len(kv_list)
        if n == 0:
            self.mem.write(addr + 0x00, 8, 0)
            self.mem.write(addr + 0x08, 8, 0)
            self.mem.write(addr + 0x10, 8, 0)
            return

        def fill_node(node_ptr, items, parent_ptr, parent_idx):
            self.mem.write(node_ptr + par_off, 8, parent_ptr)
            self.mem.write(node_ptr + pidx_off, 2, parent_idx)
            self.mem.write(node_ptr + len_off, 2, len(items))
            for idx, (k_bytes, v_bytes) in enumerate(items):
                require(len(k_bytes) == key_st, "btree key len mismatch")
                self.mem.put_bytes(node_ptr + key_off + idx * key_st, k_bytes)
                if val_off is not None:
                    require(len(v_bytes) == val_st, "btree val len mismatch")
                    self.mem.put_bytes(node_ptr + val_off + idx * val_st, v_bytes)

        if height == 0:
            require(n <= 11, "height-0 leaf max 11 items")
            leaf = self.alloc(leaf_sz, 16)
            fill_node(leaf, kv_list, 0, 0)
            self.mem.write(addr + 0x00, 8, leaf)
            self.mem.write(addr + 0x08, 8, 0)
            self.mem.write(addr + 0x10, 8, n)
            return

        # height == 1: 1 internal root + 2..3 leaf children exercising both descend & ascend!
        require(height == 1 and n >= 3, "height-1 btree requires >= 3 items")
        root = self.alloc(int_sz, 16)
        if n >= 5:
            # Split into 3 leaves and 2 root keys: leaf0, root[0], leaf1, root[1], leaf2
            l0_items = kv_list[0:1]
            r0 = kv_list[1]
            l1_items = kv_list[2:3]
            r1 = kv_list[3]
            l2_items = kv_list[4:]
            root_items = [r0, r1]
            leaf_groups = [l0_items, l1_items, l2_items]
        else:
            # Split into 2 leaves and 1 root key: leaf0, root[0], leaf1
            mid = n // 2
            root_items = [kv_list[mid]]
            leaf_groups = [kv_list[:mid], kv_list[mid + 1:]]
        fill_node(root, root_items, 0, 0)
        for edge_idx, grp in enumerate(leaf_groups):
            require(1 <= len(grp) <= 11, "leaf child count out of range")
            child = self.alloc(leaf_sz, 16)
            fill_node(child, grp, root, edge_idx)
            self.mem.write(root + edges_off + edge_idx * 8, 8, child)
        self.mem.write(addr + 0x00, 8, root)
        self.mem.write(addr + 0x08, 8, 1)
        self.mem.write(addr + 0x10, 8, n)

    def pack_sig_padded(self, s, total_len):
        buf = bytearray([self.poison] * total_len)
        for i, limb in enumerate(s["limbs"]):
            struct.pack_into("<Q", buf, i * 8, limb)
        buf[64] = s["recovery"]
        return bytes(buf)

    def write_qc_votes_map(self, addr, q):
        votes = q["votes"]
        if q.get("votes_repr", "ring") == "btree":
            self.mem.write(addr + 0x00, 8, NICHE)
            kvs = [(bytes.fromhex(v["signer"]), self.pack_sig_padded(v["sig"], 0x48)) for v in votes]
            self.write_btree(addr + 0x08, kvs, BTREE_QC_LAYOUT, q.get("btree_height", 0))
        else:
            rows = []
            for v in votes:
                row = bytearray([self.poison] * 0x60)
                row[0:20] = bytes.fromhex(v["signer"])
                row[0x18:0x60] = self.pack_sig_padded(v["sig"], 0x48)
                rows.append(bytes(row))
            cap = q.get("ring_cap", len(rows))
            head = q.get("ring_head", 0)
            self.write_ring(addr, rows, 0x60, cap, head)

    def write_tc_votes_map(self, addr, t):
        votes = t["votes"]
        if t.get("votes_repr", "ring") == "btree":
            self.mem.write(addr + 0x00, 8, NICHE)
            kvs = []
            for v in votes:
                val = bytearray([self.poison] * 0x50)
                struct.pack_into("<Q", val, 0, v["value"])
                val[8:0x50] = self.pack_sig_padded(v["sig"], 0x48)
                kvs.append((bytes.fromhex(v["signer"]), bytes(val)))
            self.write_btree(addr + 0x08, kvs, BTREE_TC_LAYOUT, t.get("btree_height", 0))
        else:
            rows = []
            for v in votes:
                row = bytearray([self.poison] * 0x68)
                row[0:20] = bytes.fromhex(v["signer"])
                struct.pack_into("<Q", row, 0x18, v["value"])
                row[0x20:0x68] = self.pack_sig_padded(v["sig"], 0x48)
                rows.append(bytes(row))
            cap = t.get("ring_cap", len(rows))
            head = t.get("ring_head", 0)
            self.write_ring(addr, rows, 0x68, cap, head)

    def write_addr_u64_map(self, addr, rows_spec, repr_kind, ring_cap, ring_head, btree_height):
        if repr_kind == "btree":
            self.mem.write(addr + 0x00, 8, NICHE)
            kvs = [(bytes.fromhex(r["addr"]), struct.pack("<Q", r["value"])) for r in rows_spec]
            self.write_btree(addr + 0x08, kvs, BTREE_AU_LAYOUT, btree_height)
        else:
            rows = []
            for r in rows_spec:
                row = bytearray([self.poison] * 0x20)
                row[0:20] = bytes.fromhex(r["addr"])
                struct.pack_into("<Q", row, 0x18, r["value"])
                rows.append(bytes(row))
            self.write_ring(addr, rows, 0x20, ring_cap, ring_head)

    def write_addr_set(self, addr, keys, btree_height=0):
        kvs = [(bytes.fromhex(k), None) for k in keys]
        self.write_btree(addr, kvs, BTREE_SET_LAYOUT, btree_height)

    def write_quorum(self, addr, q):
        # 0x68 bytes: +0x00..+0x20 votes map, +0x20..+0x48 fields[5], +0x48..+0x68 hash[32]
        self.write_qc_votes_map(addr + 0x00, q)
        for i, f in enumerate(q["fields"]):
            self.mem.write(addr + 0x20 + i * 8, 8, f)
        self.mem.put_bytes(addr + 0x48, bytes.fromhex(q["hash"]))

    def write_block_header(self, addr, h):
        # 0x130 bytes
        hashes = h["hashes"]
        if hashes:
            buf = self.alloc(len(hashes) * 32, 16)
            for i, d in enumerate(hashes):
                self.mem.put_bytes(buf + i * 32, bytes.fromhex(d))
            self.mem.write(addr + 0x00, 8, len(hashes))
            self.mem.write(addr + 0x08, 8, buf)
            self.mem.write(addr + 0x10, 8, len(hashes))
        else:
            self.mem.write(addr + 0x00, 8, 0)
            self.mem.write(addr + 0x08, 8, 1)
            self.mem.write(addr + 0x10, 8, 0)
        p = h["parent"]
        if p["variant"] == "Quorum":
            self.mem.write(addr + 0x18, 8, NICHE + 1)
            self.write_quorum(addr + 0x20, p["quorum"])
        else:
            cert = p["certificate"]
            self.write_quorum(addr + 0x18, cert["quorum"])
            self.write_tc_votes_map(addr + 0x80, cert)
            self.mem.write(addr + 0xA0, 8, cert["field"])
            if p["extra"] is None:
                self.mem.write(addr + 0xA8, 8, NICHE + 1)
            else:
                self.write_quorum(addr + 0xA8, p["extra"])
        self.mem.write(addr + 0x110, 4, h["packed_date"])
        self.mem.write(addr + 0x114, 4, h["second_of_day"])
        self.mem.write(addr + 0x118, 4, h["nanoseconds"])
        self.mem.put_bytes(addr + 0x11C, bytes.fromhex(h["address"]))

    def write_client(self, addr, c):
        # +0x00: Arc<Block>, +0x08: Arc<Vec<Attachment>>
        b = c["block"]
        arc_blk = self.alloc(0x380, 16)
        self.mem.write(arc_blk + 0x00, 8, 1)
        self.mem.write(arc_blk + 0x08, 8, 1)
        self.write_block_header(arc_blk + 0x10, b["header"])
        self.write_sig_inline(arc_blk + 0x140, b["signature"])
        if b["commit_proof"] is None:
            self.mem.write(arc_blk + 0x188, 8, NICHE)
        else:
            cp = b["commit_proof"]
            self.write_block_header(arc_blk + 0x188, cp["header"])
            self.write_sig_inline(arc_blk + 0x188 + 0x130, cp["signature"])
            self.write_quorum(arc_blk + 0x188 + 0x178, cp["quorum"])

        atts = c["attachments"]
        arc_att = self.alloc(0x28, 16)
        self.mem.write(arc_att + 0x00, 8, 1)
        self.mem.write(arc_att + 0x08, 8, 1)
        if atts:
            arr = self.alloc(len(atts) * 0x28, 16)
            for i, a in enumerate(atts):
                row_addr = arr + i * 0x28
                self.mem.put_bytes(row_addr + 0x00, bytes.fromhex(a["id"]))
                arc_bytes = self.alloc_arc_vec_u8(bytes.fromhex(a["bytes_hex"]))
                self.mem.write(row_addr + 0x20, 8, arc_bytes)
            self.mem.write(arc_att + 0x10, 8, len(atts))
            self.mem.write(arc_att + 0x18, 8, arr)
            self.mem.write(arc_att + 0x20, 8, len(atts))
        else:
            self.mem.write(arc_att + 0x10, 8, 0)
            self.mem.write(arc_att + 0x18, 8, 1)
            self.mem.write(arc_att + 0x20, 8, 0)

        self.mem.write(addr + 0x00, 8, arc_blk)
        self.mem.write(addr + 0x08, 8, arc_att)

    def write_status(self, addr, st):
        snap = st["snapshot"]
        if snap is None:
            self.mem.write(addr + 0x00, 4, 2)
        else:
            addrs = snap["addresses"]
            if addrs is None:
                self.mem.write(addr + 0x00, 4, 0)
            else:
                self.mem.write(addr + 0x00, 4, 1)
                self.write_addr_set(addr + 0x08, addrs["keys"], addrs.get("btree_height", 0))
            ms = snap["map_and_set"]
            if ms is None:
                self.mem.write(addr + 0x20, 8, NICHE + 1)
            else:
                self.write_addr_u64_map(
                    addr + 0x20,
                    ms["rows"],
                    ms.get("rows_repr", "ring"),
                    ms.get("rows_ring_cap", len(ms["rows"])),
                    ms.get("rows_ring_head", 0),
                    ms.get("rows_btree_height", 0),
                )
                self.write_addr_set(addr + 0x40, ms["keys"], ms.get("keys_btree_height", 0))
            vals = snap["values"]
            self.write_addr_u64_map(
                addr + 0x58,
                vals["rows"],
                vals.get("repr", "ring"),
                vals.get("ring_cap", len(vals["rows"])),
                vals.get("ring_head", 0),
                vals.get("btree_height", 0),
            )
        self.mem.write(addr + 0x78, 8, st["word_78"])
        self.mem.write(addr + 0x80, 8, st["signed_80"] & U64_MAX)
        self.mem.write(addr + 0x88, 8, st["word_88"])
        self.mem.put_bytes(addr + 0x90, bytes.fromhex(st["sender"]))
        self.mem.write(addr + 0xA4, 4, st["word_a4"])

    def write_batch_entry(self, addr, e):
        v = e["variant"]
        if v == "Header":
            # Niche: BlockHeader.hashes.cap at +0x00 has bit 63 == 0.
            self.write_block_header(addr + 0x00, e["header"])
            self.write_sig_inline(addr + 0x130, e["sig"])
        elif v == "Client":
            self.mem.write(addr + 0x00, 8, NICHE + 0)
            self.write_client(addr + 0x08, e["client"])
        elif v == "Vote":
            self.mem.write(addr + 0x00, 8, NICHE + 1)
            self.mem.put_bytes(addr + 0x08, bytes.fromhex(e["hash"]))
            for i, w in enumerate(e["words"]):
                self.mem.write(addr + 0x28 + i * 8, 8, w)
            self.mem.put_bytes(addr + 0x50, bytes.fromhex(e["sender"]))
            self.write_sig_inline(addr + 0x68, e["sig"])
            self.mem.put_bytes(addr + 0xB0, bytes.fromhex(e["extra"]))
        elif v == "TimeoutVote":
            self.mem.write(addr + 0x00, 8, NICHE + 2)
            self.write_quorum(addr + 0x08, e["quorum"])
            for i, w in enumerate(e["words"]):
                self.mem.write(addr + 0x70 + i * 8, 8, w)
            self.mem.put_bytes(addr + 0x88, bytes.fromhex(e["sender"]))
            self.write_sig_inline(addr + 0xA0, e["sig"])
        elif v == "Timeout":
            self.mem.write(addr + 0x00, 8, NICHE + 3)
            t = e["timeout"]
            self.write_quorum(addr + 0x08, t["quorum"])
            self.write_tc_votes_map(addr + 0x70, t)
            self.mem.write(addr + 0x90, 8, t["field"])
        elif v == "Status":
            self.mem.write(addr + 0x00, 8, NICHE + 4)
            self.write_status(addr + 0x08, e["status"])
            self.write_sig_inline(addr + 0xB0, e["sig"])
        elif v == "Pair":
            self.mem.write(addr + 0x00, 8, NICHE + 5)
            self.write_sig_inline(addr + 0x08, e["sig"])
            self.mem.write(addr + 0x50, 8, e["y"])
            self.mem.put_bytes(addr + 0x58, bytes.fromhex(e["a"]))
            self.mem.put_bytes(addr + 0x6C, bytes.fromhex(e["b"]))
            self.mem.write(addr + 0x80, 4, e["x"])
            self.mem.put_bytes(addr + 0x88, bytes.fromhex(e["extra"]))
        elif v == "Bytes":
            self.mem.write(addr + 0x00, 8, NICHE + 6)
            arc = self.alloc_arc_vec_u8(
                bytes.fromhex(e.get("bytes_hex", "")),
                synthetic_len=e.get("synthetic_len"),
            )
            self.mem.write(addr + 0x08, 8, arc)
        elif v == "NumberHash":
            self.mem.write(addr + 0x00, 8, NICHE + 7)
            self.mem.put_bytes(addr + 0x08, bytes.fromhex(e["hash"]))
            self.mem.write(addr + 0x28, 8, e["number"])
        else:
            raise ValueError("unknown batch variant: " + v)

    def write_forward_frame(self, addr, case):
        b = case["body"]
        v = b["variant"]
        if v == "Opaque":
            self.mem.write(addr + 0x00, 8, NICHE + 0)
            arc = self.alloc_arc_vec_u8(bytes.fromhex(b["bytes_hex"]))
            self.mem.write(addr + 0x08, 8, arc)
        elif v == "Timeout":
            self.mem.write(addr + 0x00, 8, NICHE + 1)
            t = b["timeout"]
            self.write_quorum(addr + 0x08, t["quorum"])
            self.write_tc_votes_map(addr + 0x70, t)
            self.mem.write(addr + 0x90, 8, t["field"])
        elif v == "Header":
            # Niche: BlockHeader.hashes.cap at +0x00 has bit 63 == 0 -> idx 2.
            self.write_block_header(addr + 0x00, b["header"])
            self.write_sig_inline(addr + 0x130, b["sig"])
        elif v == "Vote":
            self.mem.write(addr + 0x00, 8, NICHE + 3)
            self.mem.put_bytes(addr + 0x08, bytes.fromhex(b["hash"]))
            for i, w in enumerate(b["words"]):
                self.mem.write(addr + 0x28 + i * 8, 8, w)
            self.mem.put_bytes(addr + 0x50, bytes.fromhex(b["sender"]))
            self.write_sig_inline(addr + 0x68, b["sig"])
        elif v == "TimeoutVote":
            self.mem.write(addr + 0x00, 8, NICHE + 4)
            self.write_quorum(addr + 0x08, b["quorum"])
            for i, w in enumerate(b["words"]):
                self.mem.write(addr + 0x70 + i * 8, 8, w)
            self.mem.put_bytes(addr + 0x88, bytes.fromhex(b["sender"]))
            self.write_sig_inline(addr + 0xA0, b["sig"])
        elif v == "Status":
            self.mem.write(addr + 0x00, 8, NICHE + 5)
            self.write_status(addr + 0x08, b["status"])
            self.write_sig_inline(addr + 0xB0, b["sig"])
        elif v == "Pair":
            self.mem.write(addr + 0x00, 8, NICHE + 6)
            self.write_sig_inline(addr + 0x08, b["sig"])
            self.mem.write(addr + 0x50, 8, b["y"])
            self.mem.put_bytes(addr + 0x58, bytes.fromhex(b["a"]))
            self.mem.put_bytes(addr + 0x6C, bytes.fromhex(b["b"]))
            self.mem.write(addr + 0x80, 4, b["x"])
        else:
            raise ValueError("unknown forward variant: " + v)
        self.mem.put_bytes(addr + 0x178, bytes.fromhex(case["origin"]))


def emulate_case(image, case, patches=None, poison_byte=x.STACK_MARK):
    m = x.Machine(image, patches=patches)
    m.step_limit = 2_000_000
    m.memory.fresh = (bytes([poison_byte]) * x.STACK_SIZE, bytes([poison_byte]) * x.HEAP_SIZE)
    m.memory.reset()

    rel = image.relative()
    for slot, target in RELATIVE_SLOTS.items():
        m.memory.statics[slot] = target
    m.memory.statics[IMPORT_MEMCPY_SLOT] = MARK_MEMCPY
    m.real = frozenset(ALL_FDES.keys())

    # Separate allocator arena at top 1 MiB of heap so input builder & runtime allocs never collide.
    alloc_cursor = [x.HEAP_BASE + x.HEAP_SIZE - 0x100000]
    alloc_sizes = {}
    alloc_count = [0]
    refuse_n = case.get("refuse_alloc")

    def runtime_alloc(size):
        alloc_count[0] += 1
        if refuse_n is not None and alloc_count[0] == refuse_n:
            return 0
        addr = (alloc_cursor[0] + 15) & ~15
        end = addr + max(size, 1)
        require(end <= x.HEAP_BASE + x.HEAP_SIZE, "runtime heap exhausted")
        alloc_cursor[0] = end
        alloc_sizes[addr] = size
        return addr

    def hook_malloc(mach):
        mach.regs[x.RAX] = runtime_alloc(mach.regs[x.RDI])

    def hook_realloc(mach):
        ptr, new_sz = mach.regs[x.RDI], mach.regs[x.RSI]
        old_sz = alloc_sizes.get(ptr)
        require(old_sz is not None, "realloc of unknown pointer %#x" % ptr)
        new_ptr = runtime_alloc(new_sz)
        if new_ptr:
            mach.memory.copy(new_ptr, ptr, min(old_sz, new_sz))
            del alloc_sizes[ptr]
        mach.regs[x.RAX] = new_ptr

    def hook_dealloc(mach):
        ptr, sz = mach.regs[x.RDI], mach.regs[x.RSI]
        old_sz = alloc_sizes.pop(ptr, None)
        require(old_sz == sz, "dealloc size mismatch: %r vs %r" % (old_sz, sz))

    def hook_aligned_never(mach):
        raise x.Halt("unexpected aligned allocator call")

    def hook_handle_error(mach):
        raise StopTrap({
            "status": "noreturn",
            "reason": "handle_error",
            "args": [mach.regs[x.RDI], mach.regs[x.RSI]],
        })

    def hook_add_overflow(mach):
        loc = list(image.location(mach.regs[x.RDI], rel))
        raise StopTrap({
            "status": "noreturn",
            "reason": "add_overflow",
            "location": loc,
        })

    def hook_panic_explicit(mach):
        loc = list(image.location(mach.regs[x.RDI], rel))
        raise StopTrap({
            "status": "noreturn",
            "reason": "panic_explicit",
            "location": loc,
        })

    def hook_memcpy(mach):
        dst, src, n = mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]
        if n > 0:
            mach.memory.copy(dst, src, n)
        mach.regs[x.RAX] = dst

    m.slots = {
        RELATIVE_SLOTS[0x64DF480]: hook_malloc,
        RELATIVE_SLOTS[0x64DF498]: hook_handle_error,
        RELATIVE_SLOTS[0x64DF4A0]: hook_dealloc,
        RELATIVE_SLOTS[0x64DF520]: hook_add_overflow,
        RELATIVE_SLOTS[0x64DF580]: hook_aligned_never,
        RELATIVE_SLOTS[0x64DF588]: hook_realloc,
        RELATIVE_SLOTS[0x64DF590]: hook_aligned_never,
        RELATIVE_SLOTS[0x64DF830]: hook_panic_explicit,
        MARK_MEMCPY: hook_memcpy,
    }

    b = Builder(m.memory, x.HEAP_BASE + 0x1000, poison_byte)
    RES_ADDR = x.HEAP_BASE + 0x100
    ENC_ADDR = x.HEAP_BASE + 0x200
    IN_ADDR = x.HEAP_BASE + 0x400

    kind = case["kind"]
    try:
        if kind == "selector":
            m.memory.write(IN_ADDR + 0, 1, case["prefix"])
            m.memory.write(IN_ADDR + 1, 1, case["selector"])
            ret = m.run(FN_SELECTOR_WRAPPER, {x.RDI: RES_ADDR, x.RSI: IN_ADDR, x.RDX: 0, x.RCX: 0})
            require(ret == RES_ADDR, "selector sret mismatch")
            tag, cap, ptr, length = struct.unpack("<4Q", m.memory.bytes_at(RES_ADDR, 32))
            require(tag == OK_TAG, "selector returned error tag %#x" % tag)
            require(alloc_sizes.get(ptr) == cap, "selector alloc size mismatch")
            out_bytes = m.memory.bytes_at(ptr, length)
            result = {
                "status": "ok",
                "cap": cap,
                "len": length,
                "output_hex": out_bytes.hex(),
            }

        elif kind == "batch":
            entries = case["entries"]
            n = len(entries)
            if n > 0:
                arr = b.alloc(n * 0x178, 16)
                for i, e in enumerate(entries):
                    b.write_batch_entry(arr + i * 0x178, e)
                m.memory.write(IN_ADDR + 0x00, 8, n)
                m.memory.write(IN_ADDR + 0x08, 8, arr)
                m.memory.write(IN_ADDR + 0x10, 8, n)
            else:
                m.memory.write(IN_ADDR + 0x00, 8, 0)
                m.memory.write(IN_ADDR + 0x08, 8, 1)
                m.memory.write(IN_ADDR + 0x10, 8, 0)
            ret = m.run(FN_BATCH_WRAPPER, {x.RDI: RES_ADDR, x.RSI: IN_ADDR, x.RDX: 0, x.RCX: 0})
            require(ret == RES_ADDR, "batch sret mismatch")
            tag, cap, ptr, length = struct.unpack("<4Q", m.memory.bytes_at(RES_ADDR, 32))
            require(tag == OK_TAG, "batch returned error tag %#x" % tag)
            if cap > 0:
                require(alloc_sizes.get(ptr) == cap, "batch alloc size mismatch")
            out_bytes = m.memory.bytes_at(ptr, length) if length else b""
            result = {
                "status": "ok",
                "cap": cap,
                "len": length,
                "output_hex": out_bytes.hex(),
            }

        elif kind in ("batch_entry_grow", "forward"):
            prefix = bytes.fromhex(case["prefix_hex"])
            init_cap = max(case["initial_cap"], len(prefix))
            if init_cap > 0:
                buf_ptr = runtime_alloc(init_cap)
                if prefix:
                    m.memory.put_bytes(buf_ptr, prefix)
            else:
                buf_ptr = 1
            # EncoderImpl<VecWriter>: +0x00 cfg0, +0x08 cfg1, +0x10 cap, +0x18 ptr, +0x20 len
            m.memory.put_bytes(ENC_ADDR, struct.pack("<5Q", 0, 0, init_cap, buf_ptr, len(prefix)))
            if kind == "batch_entry_grow":
                b.write_batch_entry(IN_ADDR, case["entry"])
                entry_fn = FN_BATCH_ENTRY_WRITE
            else:
                b.write_forward_frame(IN_ADDR, case)
                entry_fn = FN_FORWARD_WRITE
            ret = m.run(entry_fn, {x.RDI: RES_ADDR, x.RSI: IN_ADDR, x.RDX: ENC_ADDR})
            require(ret == RES_ADDR, "%s sret mismatch" % kind)
            tag = m.memory.read(RES_ADDR, 8)
            require(tag == OK_TAG, "%s returned error tag %#x" % (kind, tag))
            cap, ptr, length = struct.unpack("<3Q", m.memory.bytes_at(ENC_ADDR + 0x10, 24))
            if cap > 0:
                require(alloc_sizes.get(ptr) == cap, "%s alloc size mismatch" % kind)
            out_bytes = m.memory.bytes_at(ptr, length) if length else b""
            result = {
                "status": "ok",
                "len": length,
                "output_hex": out_bytes.hex(),
            }
        else:
            raise ValueError("unknown kind: " + kind)
    except StopTrap as trap:
        result = trap.payload

    return result, m.seen, m.steps


# ---------------------------------------------------------------------------
# Vector construction covering EVERY reachable branch/variant across all 4 FDEs
# ---------------------------------------------------------------------------

def addr(seed):
    return bytes([(seed + i * 7) & 0xFF for i in range(20)]).hex()


def digest(seed):
    return bytes([(seed + i * 11) & 0xFF for i in range(32)]).hex()


def sig(seed):
    widths = [0, 1, 250, 251, 0xFFFF, 0x10000, 0xFFFFFFFF, 1 << 32, U64_MAX]
    return {
        "limbs": [widths[(seed + k) % len(widths)] ^ (seed if k == 0 else 0) for k in range(8)],
        "recovery": (0x1B + seed) & 0xFF,
    }


def make_quorum(seed, n_votes, repr_kind="ring", ring_cap=None, ring_head=0, btree_height=0):
    votes = [{"signer": addr(seed + 10 + i), "sig": sig(seed + i)} for i in range(n_votes)]
    return {
        "fields": [seed, 250, 251, 65536, U64_MAX if seed % 2 else 0x123456789ABCDEF0],
        "hash": digest(seed + 1),
        "votes": votes,
        "votes_repr": repr_kind,
        "ring_cap": n_votes if ring_cap is None else ring_cap,
        "ring_head": ring_head,
        "btree_height": btree_height,
    }


def make_timeout(seed, q_votes, t_votes, q_repr="ring", t_repr="ring",
                 q_cap=None, q_head=0, q_h=0, t_cap=None, t_head=0, t_h=0):
    votes = [
        {"signer": addr(seed + 40 + i), "value": [0, 250, 251, 65536, 1 << 32, U64_MAX][i % 6], "sig": sig(seed + 20 + i)}
        for i in range(t_votes)
    ]
    return {
        "field": 0x10000 + seed if seed % 2 else seed,
        "quorum": make_quorum(seed + 3, q_votes, q_repr, q_cap, q_head, q_h),
        "votes": votes,
        "votes_repr": t_repr,
        "ring_cap": t_votes if t_cap is None else t_cap,
        "ring_head": t_head,
        "btree_height": t_h,
    }


def make_header(seed, n_hashes, year, month, day, sec, nano, parent):
    return {
        "address": addr(seed),
        "hashes": [digest(seed + 50 + i) for i in range(n_hashes)],
        "packed_date": packed_date_from_ymd(year, month, day),
        "second_of_day": sec,
        "nanoseconds": nano,
        "parent": parent,
    }


def make_snapshot(mode):
    if mode == "none":
        return None
    if mode == "all_none_ring_empty":
        return {
            "map_and_set": None,
            "addresses": None,
            "values": {"rows": [], "repr": "ring", "ring_cap": 0, "ring_head": 0, "btree_height": 0},
        }
    if mode == "ring_wrapped_and_btree_h0":
        return {
            "map_and_set": {
                "rows": [
                    {"addr": addr(1), "value": 0},
                    {"addr": addr(2), "value": 251},
                    {"addr": addr(3), "value": 65536},
                ],
                "rows_repr": "ring",
                "rows_ring_cap": 4,
                "rows_ring_head": 3,  # wrapped!
                "rows_btree_height": 0,
                "keys": [addr(10), addr(11)],
                "keys_btree_height": 0,
            },
            "addresses": {"keys": [addr(20), addr(21), addr(22)], "btree_height": 0},
            "values": {
                "rows": [
                    {"addr": addr(30), "value": 250},
                    {"addr": addr(31), "value": U64_MAX},
                ],
                "repr": "ring",
                "ring_cap": 3,
                "ring_head": 2,  # wrapped!
                "btree_height": 0,
            },
        }
    if mode == "all_btree_h1":
        return {
            "map_and_set": {
                "rows": [{"addr": addr(40 + i), "value": 1000 * i} for i in range(5)],
                "rows_repr": "btree",
                "rows_ring_cap": 0,
                "rows_ring_head": 0,
                "rows_btree_height": 1,
                "keys": [addr(50 + i) for i in range(5)],
                "keys_btree_height": 1,
            },
            "addresses": {"keys": [addr(60 + i) for i in range(5)], "btree_height": 1},
            "values": {
                "rows": [{"addr": addr(70 + i), "value": (1 << 32) + i} for i in range(5)],
                "repr": "btree",
                "ring_cap": 0,
                "ring_head": 0,
                "btree_height": 1,
            },
        }
    if mode == "btree_empty":
        return {
            "map_and_set": {
                "rows": [],
                "rows_repr": "btree",
                "rows_ring_cap": 0,
                "rows_ring_head": 0,
                "rows_btree_height": 0,
                "keys": [],
                "keys_btree_height": 0,
            },
            "addresses": {"keys": [], "btree_height": 0},
            "values": {
                "rows": [],
                "repr": "btree",
                "ring_cap": 0,
                "ring_head": 0,
                "btree_height": 0,
            },
        }
    raise ValueError(mode)


def make_status(seed, signed_80, snap_mode):
    return {
        "sender": addr(seed),
        "word_78": [0, 250, 251, 65536, U64_MAX][seed % 5],
        "word_a4": [0, 250, 251, 65536, 0xFFFFFFFF][seed % 5],
        "signed_80": signed_80,
        "word_88": (1 << 32) + seed,
        "snapshot": make_snapshot(snap_mode),
    }


def build_cases():
    cases = []

    # --- 1. 0x58235d0: SelectorFrame (9 vectors) ---
    for prefix, sel in [
        (0x00, 0x00),
        (0x00, 0x01),
        (0xFA, 0x00),
        (0xFA, 0x02),
        (0xFB, 0x7F),
        (0xFC, 0x80),
        (0xFE, 0x00),
        (0xFF, 0xFF),
    ]:
        cases.append({
            "id": f"selector_p{prefix:02x}_s{sel:02x}",
            "kind": "selector",
            "prefix": prefix,
            "selector": sel,
            "refuse_alloc": None,
        })
    cases.append({
        "id": "selector_alloc_refusal",
        "kind": "selector",
        "prefix": 0xAA,
        "selector": 0x01,
        "refuse_alloc": 1,
    })

    # Shared rich payloads reused across batch & forward.
    hdr_quorum_ring = make_header(
        1, 2, 2024, 2, 29, 86399, 999_999_999,
        {"variant": "Quorum", "quorum": make_quorum(2, 3, "ring", ring_cap=4, ring_head=2)},
    )
    hdr_timeout_extra_some_btree = make_header(
        5, 0, 1969, 12, 31, 0, 0,
        {
            "variant": "Timeout",
            "certificate": make_timeout(6, 5, 5, "btree", "btree", q_h=1, t_h=1),
            "extra": make_quorum(9, 1, "btree", btree_height=0),
        },
    )
    hdr_timeout_extra_none_neg_year = make_header(
        11, 1, -1, 6, 15, 43200, 251,
        {
            "variant": "Timeout",
            "certificate": make_timeout(12, 0, 3, "ring", "ring", t_cap=4, t_head=3),
            "extra": None,
        },
    )
    hdr_epoch_zero = make_header(
        15, 0, 1970, 1, 1, 0, 0,
        {"variant": "Quorum", "quorum": make_quorum(16, 0, "btree")},
    )
    hdr_year_0 = make_header(
        18, 0, 0, 1, 1, 123, 65536,
        {"variant": "Quorum", "quorum": make_quorum(19, 2, "ring", ring_cap=2, ring_head=0)},
    )

    client_full = {
        "block": {
            "signature": sig(20),
            "header": hdr_timeout_extra_some_btree,
            "commit_proof": {
                "signature": sig(21),
                "header": hdr_quorum_ring,
                "quorum": make_quorum(22, 2, "ring", ring_cap=3, ring_head=2),
            },
        },
        "attachments": [
            {"id": digest(23), "bytes_hex": ""},
            {"id": digest(24), "bytes_hex": "deadbeef" * 8},
        ],
    }
    client_minimal = {
        "block": {
            "signature": sig(25),
            "header": hdr_epoch_zero,
            "commit_proof": None,
        },
        "attachments": [],
    }

    e_header_q = {"variant": "Header", "sig": sig(1), "header": hdr_quorum_ring}
    e_header_t = {"variant": "Header", "sig": sig(2), "header": hdr_timeout_extra_none_neg_year}
    e_client_full = {"variant": "Client", "client": client_full}
    e_client_min = {"variant": "Client", "client": client_minimal}
    e_vote = {
        "variant": "Vote",
        "sig": sig(3),
        "sender": addr(30),
        "words": [0, 250, 251, 65536, U64_MAX],
        "hash": digest(31),
        "extra": addr(32),
    }
    e_tvote_ring = {
        "variant": "TimeoutVote",
        "sig": sig(4),
        "sender": addr(33),
        "words": [250, 251, 1 << 32],
        "quorum": make_quorum(34, 3, "ring", ring_cap=4, ring_head=3),
    }
    e_tvote_btree = {
        "variant": "TimeoutVote",
        "sig": sig(5),
        "sender": addr(35),
        "words": [0, 0xFFFF, U64_MAX],
        "quorum": make_quorum(36, 5, "btree", btree_height=1),
    }
    e_timeout_ring = {
        "variant": "Timeout",
        "timeout": make_timeout(37, 2, 3, "ring", "ring", q_cap=3, q_head=2, t_cap=4, t_head=3),
    }
    e_timeout_btree = {
        "variant": "Timeout",
        "timeout": make_timeout(38, 5, 5, "btree", "btree", q_h=1, t_h=1),
    }
    e_status_none = {"variant": "Status", "sig": sig(6), "status": make_status(40, 0, "none")}
    e_status_ring = {"variant": "Status", "sig": sig(7), "status": make_status(41, -1, "ring_wrapped_and_btree_h0")}
    e_status_btree = {"variant": "Status", "sig": sig(8), "status": make_status(42, -(1 << 63), "all_btree_h1")}
    e_status_empty = {"variant": "Status", "sig": sig(9), "status": make_status(43, (1 << 63) - 1, "all_none_ring_empty")}
    e_status_bt_empty = {"variant": "Status", "sig": sig(10), "status": make_status(44, -126, "btree_empty")}
    e_pair = {
        "variant": "Pair",
        "sig": sig(11),
        "a": addr(50),
        "b": addr(51),
        "x": 0x10000,
        "y": U64_MAX,
        "extra": addr(52),
    }
    e_bytes_empty = {"variant": "Bytes", "bytes_hex": ""}
    e_bytes_251 = {"variant": "Bytes", "bytes_hex": ("ab" * 251)}
    e_numhash_0 = {"variant": "NumberHash", "number": 0, "hash": digest(60)}
    e_numhash_max = {"variant": "NumberHash", "number": U64_MAX, "hash": digest(61)}

    # --- 2. 0x5823210: Two-pass batch encode_to_vec (12 vectors) ---
    cases.extend([
        {"id": "batch_empty", "kind": "batch", "entries": [], "refuse_alloc": None},
        {"id": "batch_all_9_variants_ring", "kind": "batch", "entries": [
            e_header_q, e_client_min, e_vote, e_tvote_ring, e_timeout_ring,
            e_status_ring, e_pair, e_bytes_251, e_numhash_max,
        ], "refuse_alloc": None},
        {"id": "batch_all_btree_and_commit_proof", "kind": "batch", "entries": [
            e_header_t, e_client_full, e_tvote_btree, e_timeout_btree, e_status_btree,
        ], "refuse_alloc": None},
        {"id": "batch_status_all_snapshot_shapes", "kind": "batch", "entries": [
            e_status_none, e_status_empty, e_status_bt_empty,
            {"variant": "Header", "sig": sig(12), "header": hdr_year_0},
        ], "refuse_alloc": None},
        {"id": "batch_bytes_empty_and_numhash_0", "kind": "batch", "entries": [
            e_bytes_empty, e_numhash_0,
        ], "refuse_alloc": None},
        # 251 empty Bytes entries -> batch length crosses 0xfb varint boundary!
        {"id": "batch_len_251_varint_boundary", "kind": "batch", "entries": [
            e_bytes_empty for _ in range(251)
        ], "refuse_alloc": None},
        # Ring vs wrapped Ring vs BTree equivalence pair on identical logical Timeout:
        {"id": "batch_equiv_ring_unwrapped", "kind": "batch", "entries": [
            {"variant": "Timeout", "timeout": make_timeout(70, 3, 3, "ring", "ring", q_cap=3, q_head=0, t_cap=3, t_head=0)},
        ], "refuse_alloc": None},
        {"id": "batch_equiv_ring_wrapped", "kind": "batch", "entries": [
            {"variant": "Timeout", "timeout": make_timeout(70, 3, 3, "ring", "ring", q_cap=5, q_head=4, t_cap=5, t_head=3)},
        ], "refuse_alloc": None},
        {"id": "batch_equiv_btree_h1", "kind": "batch", "entries": [
            {"variant": "Timeout", "timeout": make_timeout(70, 3, 3, "btree", "btree", q_h=1, t_h=1)},
        ], "refuse_alloc": None},
        # Allocation refusal & overflow boundaries in 0x5823210 / 0x581dc30:
        {"id": "batch_alloc_refusal", "kind": "batch", "entries": [e_numhash_max], "refuse_alloc": 1},
        {"id": "batch_capacity_overflow_isize_max", "kind": "batch", "entries": [
            {"variant": "Bytes", "synthetic_len": NICHE},
        ], "refuse_alloc": None},
        {"id": "batch_size_writer_add_overflow", "kind": "batch", "entries": [
            {"variant": "Bytes", "synthetic_len": U64_MAX},
        ], "refuse_alloc": None},
    ])

    # --- 3. 0x581d360: Standalone batch::Entry writer with Vec growth (13 vectors) ---
    # initial_cap=0 triggers tag-byte growth cold paths for ALL 9 variants;
    # tight initial_cap triggers payload-copy growth cold paths (0x581dbb9 Bytes, 0x581dbe1 NumberHash, 0x581dc02 extra 20B)!
    for cid, entry, init_cap, pfx in [
        ("entry_grow_v0_header", e_header_q, 0, ""),
        ("entry_grow_v1_client", e_client_full, 0, ""),
        ("entry_grow_v2_vote_cap0", e_vote, 0, ""),
        ("entry_grow_v3_tvote", e_tvote_ring, 0, ""),
        ("entry_grow_v4_timeout_ring", e_timeout_ring, 0, ""),
        ("entry_grow_v4_timeout_btree", e_timeout_btree, 0, ""),
        ("entry_grow_v5_status", e_status_ring, 0, ""),
        ("entry_grow_v6_pair", e_pair, 0, ""),
        ("entry_grow_v7_bytes_nonempty", {"variant": "Bytes", "bytes_hex": "00112233445566778899aabbccddeeff"}, 0, ""),
        ("entry_grow_v7_bytes_empty", e_bytes_empty, 0, "fe"),
        ("entry_grow_v8_numhash", e_numhash_0, 0, ""),
    ]:
        cases.append({
            "id": cid,
            "kind": "batch_entry_grow",
            "entry": entry,
            "prefix_hex": pfx,
            "initial_cap": init_cap,
        })
    # Exact tight-cap vectors to hit EVERY payload growth cold block in 0x581d360:
    # - 0x581dc02 (trailing 20B extra in Vote/Pair): total - 1 bytes cap -> 19 < 20 remaining triggers grow!
    vote_total = len(model_batch_entry(e_vote))
    cases.append({
        "id": "entry_grow_v2_vote_tight_extra",
        "kind": "batch_entry_grow",
        "entry": e_vote,
        "prefix_hex": "",
        "initial_cap": vote_total - 1,
    })
    # - 0x581dbe1 (32B hash in NumberHash): total - 1 bytes cap -> 31 < 32 triggers grow!
    nh_total = len(model_batch_entry(e_numhash_max))
    cases.append({
        "id": "entry_grow_v8_numhash_tight_hash",
        "kind": "batch_entry_grow",
        "entry": e_numhash_max,
        "prefix_hex": "",
        "initial_cap": nh_total - 1,
    })

    # --- 4. 0x581f160: ForwardFrame 7-variant writer (14 vectors) ---
    # Exact cap=20 after origin -> forces tag-byte growth cold-path on EVERY variant!
    # Also cap=0 -> forces origin 20B growth cold-path (0x581f667)!
    # Also tight cap on Opaque -> forces payload growth cold-path (0x581f76f)!
    fwd_specs = [
        ("fwd_v0_opaque_cap0", addr(80), {"variant": "Opaque", "bytes_hex": "0102030405"}, 0, ""),
        ("fwd_v0_opaque_cap20_tag_grow", addr(81), {"variant": "Opaque", "bytes_hex": "aa" * 251}, 20, ""),
        ("fwd_v0_opaque_empty_prefix", addr(82), {"variant": "Opaque", "bytes_hex": ""}, 22, "7f"),
        ("fwd_v1_timeout_ring_cap20", addr(83), {"variant": "Timeout", "timeout": e_timeout_ring["timeout"]}, 20, ""),
        ("fwd_v1_timeout_btree_cap256", addr(84), {"variant": "Timeout", "timeout": e_timeout_btree["timeout"]}, 256, ""),
        ("fwd_v2_header_quorum_cap20", addr(85), {"variant": "Header", "sig": sig(1), "header": hdr_quorum_ring}, 20, ""),
        ("fwd_v2_header_timeout_btree", addr(86), {"variant": "Header", "sig": sig(2), "header": hdr_timeout_extra_some_btree}, 0, ""),
        ("fwd_v3_vote_cap20", addr(87), {
            "variant": "Vote", "sig": sig(3), "sender": addr(88),
            "words": [0, 250, 251, 65536, U64_MAX], "hash": digest(89),
        }, 20, ""),
        ("fwd_v4_tvote_ring_cap20", addr(90), {
            "variant": "TimeoutVote", "sig": sig(4), "sender": addr(91),
            "words": [1, 251, 1 << 32], "quorum": make_quorum(92, 3, "ring", ring_cap=4, ring_head=3),
        }, 20, ""),
        ("fwd_v4_tvote_btree", addr(93), {
            "variant": "TimeoutVote", "sig": sig(5), "sender": addr(94),
            "words": [0, 0xFFFF, U64_MAX], "quorum": make_quorum(95, 5, "btree", btree_height=1),
        }, 0, ""),
        ("fwd_v5_status_ring_cap20", addr(96), {"variant": "Status", "sig": sig(6), "status": make_status(97, -126, "ring_wrapped_and_btree_h0")}, 20, ""),
        ("fwd_v5_status_btree_min_i64", addr(98), {"variant": "Status", "sig": sig(7), "status": make_status(99, -(1 << 63), "all_btree_h1")}, 0, ""),
        ("fwd_v5_status_none", addr(100), {"variant": "Status", "sig": sig(8), "status": make_status(101, (1 << 63) - 1, "none")}, 128, "cc"),
        ("fwd_v6_pair_cap20", addr(102), {
            "variant": "Pair", "sig": sig(9), "a": addr(103), "b": addr(104), "x": 65536, "y": U64_MAX,
        }, 20, ""),
    ]
    for cid, origin, body, init_cap, pfx in fwd_specs:
        cases.append({
            "id": cid,
            "kind": "forward",
            "origin": origin,
            "body": body,
            "prefix_hex": pfx,
            "initial_cap": init_cap,
        })
    return cases


# ---------------------------------------------------------------------------
# Static ELF verification & isolated Rust mutation harness
# ---------------------------------------------------------------------------

def verify_static(image):
    # 1. Exact .eh_frame FDE bounds + linear decode across all 64 FDEs.
    insn_counts = {}
    for entry, (start, end, name) in ALL_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        rows = x.decode_range(image, start, end)
        insn_counts[entry] = len(rows)

    # 2. Cross-check all 64 FDEs against GNU readelf --debug-dump=frames.
    readelf_checked = 0
    if shutil.which("readelf") is not None:
        out = subprocess.check_output(
            ["readelf", "--debug-dump=frames", str(x.BINARY)],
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

    # 3. Pinned RELATIVE + GLOB_DAT relocation slots.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))
    imp_found = [(slot, kind) for slot, kind, _, _ in image.relocations() if slot == IMPORT_MEMCPY_SLOT]
    require(imp_found == [(IMPORT_MEMCPY_SLOT, 6)], "memcpy GLOB_DAT relocation mismatch: %r" % (imp_found,))

    # 4. Pinned .rodata constants & relative jump tables.
    for va, expected in PINNED_RODATA.items():
        got = raw_bytes(image, va, len(expected))
        require(got == expected, "rodata %#x mismatch" % va)

    # 5. Pinned panic Location records.
    for loc_va, expected_loc in PINNED_LOCATIONS.items():
        got_loc = image.location(loc_va, rel)
        require(got_loc == expected_loc, "Location %#x: expected %r, got %r" % (loc_va, expected_loc, got_loc))

    # 6. Direct E8 caller scan across entire .text for all 4 target functions.
    text_va, text = image.text_bytes()
    callers = {fn: [] for fn in TARGET_FDES}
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
    for fn, expected_c in EXPECTED_CALLERS.items():
        require(callers[fn] == expected_c, "direct callers of %#x changed: %r" % (fn, callers[fn]))

    # 7. Verify every surgical ELF mutant against ELF bytes AND GNU objdump.
    objdump_checked = 0
    for patch_va, old_b, new_b, insn_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, insn_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "ELF mutant insn bytes mismatch at %#x (%s): got %s" % (insn_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b,
                "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        if shutil.which("objdump") is not None:
            out = subprocess.check_output(
                [
                    "objdump", "-d", "-Mintel", "--insn-width=16",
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
    with tempfile.TemporaryDirectory(prefix="re005-bincode-enc-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in (ROOT / "src").iterdir():
            if entry.name == "bincode-fork":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_crate = tmp_src / "bincode-fork"
        shutil.copytree(
            ROOT / "src" / "bincode-fork",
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
                    "--test", "wire_encoders_emulation_115",
                    "--target-dir", str(target_dir),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            return proc.returncode, proc.stdout

        base_rc, base_out = run_cargo()
        require(base_rc == 0 and "test result: ok." in base_out,
                "unmutated isolated Rust baseline failed (rc=%d):\n%s" % (base_rc, base_out))

        killed = []
        for name, rel_path, target, replacement in RUST_MUTANTS:
            src_file = dst_crate / rel_path
            original = src_file.read_text(encoding="utf-8")
            count = original.count(target)
            require(count == 1, "Rust mutant %s target matched %d times (expected 1)" % (name, count))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            src_file.write_text(original.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo()
            finally:
                src_file.write_text(original, encoding="utf-8")
            require(rc == 101 and "test result: FAILED." in out,
                    "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out))
            killed.append(name)
        return killed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify vectors, model, ELF and Rust mutants (default)")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts, readelf_checked, objdump_checked = verify_static(image)

    cases = build_cases()
    results = []
    seen_all = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_case(image, case)
        expected = model_case(case)
        require(
            actual == expected,
            "model mismatch on %s:\n  actual:   %r\n  expected: %r" % (case["id"], actual, expected),
        )
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    # Verify wrapped-ring == unwrapped-ring == BTree height-1 wire equivalence on identical logical Timeout.
    by_id = {r["case"]["id"]: r["expected"] for r in results}
    require(
        by_id["batch_equiv_ring_unwrapped"] == by_id["batch_equiv_ring_wrapped"] == by_id["batch_equiv_btree_h1"],
        "ring vs wrapped-ring vs btree equivalence failed",
    )

    # Assert 100% reachable-instruction coverage across all 4 target FDEs:
    # every unvisited instruction belongs strictly to provably dead infallible-writer
    # Err propagation, zero-byte allocation, impossible cap==len, or _Unwind_Resume blocks.
    dead_sets = {
        FN_BATCH_WRAPPER: (
            {
                0x58232F5, 0x58232FA, 0x58232FF, 0x5823304, 0x5823309,
                0x582330B, 0x5823310, 0x5823315, 0x582331A, 0x582331F,
                0x5823324, 0x5823327, 0x582332C, 0x5823331, 0x5823336,
            }  # Pass-1 SizeWriter Err propagation
            | {0x582334F}  # total_size == 0 (unreachable: len varint >= 1 B)
            | {
                0x5823406, 0x582340B, 0x5823410, 0x5823415, 0x5823419,
                0x582341C, 0x5823421, 0x5823425, 0x5823429, 0x582342E,
                0x5823433, 0x5823436, 0x582343C, 0x5823441, 0x5823443, 0x5823449,
            }  # Pass-2 VecWriter Err propagation + dealloc
            | {
                0x5823459, 0x582345B, 0x582345E, 0x5823463, 0x5823466,
                0x5823468, 0x582346D, 0x582346F, 0x5823475, 0x5823478,
            }  # _Unwind_Resume landing pad
        ),
        FN_BATCH_ENTRY_WRITE: {
            0x581D43B, 0x581D440, 0x581D448, 0x581D44D,  # Header Err
            0x581D607, 0x581D60C, 0x581D614, 0x581D619,  # TimeoutVote Err
            0x581D6D5, 0x581D6D9, 0x581D6DE, 0x581D6E2, 0x581D6E5,  # Client Err
            0x581D785, 0x581D78A, 0x581D792, 0x581D797,  # Status Err
            0x581D8D8, 0x581D8DD, 0x581D8E1, 0x581D8E6, 0x581D8EA, 0x581D8ED,
            0x581D8F2, 0x581D8F7, 0x581D8FF, 0x581D904, 0x581D909, 0x581D90E,
            0x581D916, 0x581D91B, 0x581D923, 0x581D926, 0x581D92E, 0x581D932,
            0x581D93A, 0x581D93F, 0x581D944, 0x581D94C, 0x581D951, 0x581D956,
            0x581D959, 0x581D95E, 0x581D962, 0x581D96A, 0x581D96F, 0x581D974,
            0x581D97C, 0x581D981, 0x581D989, 0x581D98C, 0x581D994, 0x581D998,
            0x581D9A0, 0x581D9A5, 0x581D9AA, 0x581D9B2, 0x581D9B7, 0x581D9B9,
            0x581D9BE, 0x581D9C6, 0x581D9CB, 0x581D9D3, 0x581D9D6, 0x581D9DE,
            0x581D9E2, 0x581D9EA, 0x581D9EC, 0x581D9F1, 0x581D9F9, 0x581D9FE,
            0x581DA06, 0x581DA09, 0x581DA11, 0x581DA15, 0x581DA1D,  # Variant Err merges
            0x581DA44, 0x581DA49, 0x581DA4E, 0x581DA53, 0x581DA58,
            0x581DA5B, 0x581DA60, 0x581DA64, 0x581DA69,  # Timeout Err merge
        },
        FN_SELECTOR_WRAPPER: (
            {
                0x58236A0, 0x58236A5, 0x58236AA, 0x58236AF, 0x58236B4,
                0x58236B9, 0x58236BD, 0x58236C2, 0x58236C6, 0x58236C9,
                0x58236CE, 0x58236D1, 0x58236D3, 0x58236D8, 0x58236DA,
            }  # 0x5821f30 Err propagation + dealloc
            | {
                0x58236F0, 0x58236F5, 0x58236FA, 0x5823700, 0x5823703,
                0x5823708, 0x582370D,
            }  # impossible cap==len grow before final 0x00 (cap=3, len=2)
            | {
                0x5823722, 0x5823725, 0x582372A, 0x582372D, 0x582372F,
                0x5823734, 0x5823736, 0x582373C, 0x582373F,
            }  # _Unwind_Resume landing pad
        ),
        FN_FORWARD_WRITE: {
            0x581F2FA, 0x581F398, 0x581F434, 0x581F4C2, 0x581F564,  # Variant Err jumps
            0x581F5F8, 0x581F600, 0x581F605, 0x581F60A,  # Signature Err merge
            0x581F62B, 0x581F630, 0x581F635, 0x581F63A, 0x581F63E,
            0x581F641, 0x581F645, 0x581F649, 0x581F64E,  # Shared Err copy-out
        },
    }
    for fn, expected_dead in dead_sets.items():
        s_va, e_va, fn_name = ALL_FDES[fn]
        rows = x.decode_range(image, s_va, e_va)
        unvisited = {r.va for r in rows if r.va not in seen_all}
        require(
            unvisited == expected_dead,
            "unexpected unvisited instructions in %#x (%s): %s"
            % (fn, fn_name, [hex(v) for v in sorted(unvisited)]),
        )
    helper_fdes_hit = sum(
        1 for fn, (s_va, e_va, _) in ALL_FDES.items()
        if fn not in TARGET_FDES and any(s_va <= va < e_va for va in seen_all)
    )
    require(
        helper_fdes_hit == len(ALL_FDES) - len(TARGET_FDES),
        "only %d/%d helper FDEs reached" % (helper_fdes_hit, len(ALL_FDES) - len(TARGET_FDES)),
    )

    # Poison-independence check across ALL vectors (0x00 and 0xCC vs default 0xA5).
    for poison in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, row["case"], poison_byte=poison)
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

    # Surgical ELF mutants: every mutant must alter at least one vector outcome.
    elf_killed = []
    for patch_va, old_b, new_b, _insn_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            try:
                got, _, _ = emulate_case(image, case, patches=patch)
            except (x.Halt, x.EvidenceError, AssertionError, ValueError, SystemExit) as exc:
                got = {"status": "fault", "error": type(exc).__name__}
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
    print("direct_callers: 0x5823210=[0x4e45f03,0x4e45fa5@0x4e45e70], 0x581d360=[0x58233c9@0x5823210], "
          "0x58235d0=[0x4e45573,0x4e45615@0x4e454e0], 0x581f160=[0x542cc8f@0x542cc40,0x5823803@0x5823750]")
    print("relative_slots: %d/%d verified; imports: 1/1 verified; rodata: %d/%d verified; locations: %d/%d verified"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS),
             len(PINNED_RODATA), len(PINNED_RODATA),
             len(PINNED_LOCATIONS), len(PINNED_LOCATIONS)))
    print("vectors: %d (%d selector, %d batch, %d batch_entry_grow, %d forward), total_steps=%d, sha256=%s"
          % (len(results),
             sum(1 for r in results if r["case"]["kind"] == "selector"),
             sum(1 for r in results if r["case"]["kind"] == "batch"),
             sum(1 for r in results if r["case"]["kind"] == "batch_entry_grow"),
             sum(1 for r in results if r["case"]["kind"] == "forward"),
             total_steps,
             vectors_sha))
    print("poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for fn in TARGET_FDES:
        s_va, e_va, fn_name = ALL_FDES[fn]
        hit = sum(1 for va in seen_all if s_va <= va < e_va)
        print("target_coverage: %#x %s %d/%d insns (%d B)" % (fn, fn_name, hit, insn_counts[fn], e_va - s_va))
    print("helper_fdes_executed: %d/%d native helper FDEs reached" % (helper_fdes_hit, len(ALL_FDES) - len(TARGET_FDES)))
    print("elf_mutants: %d/%d KILLED (objdump_verified=%d/%d)"
          % (len(elf_killed), len(ELF_MUTANTS), objdump_checked, len(ELF_MUTANTS)))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
