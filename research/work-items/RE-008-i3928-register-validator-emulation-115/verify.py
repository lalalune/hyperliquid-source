#!/usr/bin/env python3
"""RE-008 #3928: offline #115 emulation of register_validator (0x36c8a10) & retire_signer (0x3c36ba0).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets, through
tools/x86_115.py, the exact x86-64 machine code of:
  - 0x36c8a10..0x36c93b5 (2,469 B, GOT slot 0x64e7868): Staking::register_validator
  - 0x3c36ba0..0x3c374dd (2,365 B): CStaking::retire_signer
together with their real #115 callees (Curve25519/Ed25519 decompression, negation, scalar SHA-512,
cofactored verification, format!("VALIDATOR_JOIN{nonce}"), ethabi::encode, Keccak-256, EIP-712
Agent::encode_eip712, Signature::recover, L1Map compact/B-tree entry/insert/demote/promote, and
BTreeSet/BTreeMap insertion/splits). The binary is never executed.

Usage:
    python3 -Bu research/work-items/RE-008-i3928-register-validator-emulation-115/verify.py --check
    python3 -Bu research/work-items/RE-008-i3928-register-validator-emulation-115/verify.py --write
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
    sys.exit("FAIL: verify.py must not run with -O (assertions disabled)")

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE,
    R8,
    RAX,
    RCX,
    RDI,
    RDX,
    RSI,
    SHA256,
    Halt,
    Machine,
    decode_range,
    load_image,
)

VECTORS_PATH = HERE / "vectors.jsonl"
CRATE_DIR = ROOT / "src" / "node115-staking"
MIN_TAG = 1 << 63

FDES = {
    "register_validator": (0x36C8A10, 0x36C93B5),
    "retire_signer": (0x3C36BA0, 0x3C374DD),
    # Core callees of 0x36c8a10 executed on real #115 target bytes
    "ed25519_decompress": (0x1690C60, 0x1690F28),
    "fe51_negate": (0x168D120, 0x168D224),
    "ed25519_verify": (0x169BD50, 0x169BF23),
    "ed25519_verify_raw": (0x169BB20, 0x169BD46),
    "ed25519_mul_by_cofactor": (0x1690A00, 0x1690C5D),
    "sha512_finalize": (0x5C5F540, 0x5C5F66A),
    "sha512_scalar_compress": (0x5C5F7B0, 0x5C63236),
    "alloc_fmt_format": (0x141E3A0, 0x141E538),
    "nonce_fmt": (0x44E61C0, 0x44E61F3),
    "validator_join_abi": (0x44E67B0, 0x44E6975),
    "ethabi_encode": (0x169E350, 0x169E59B),
    "keccak_update": (0x5CDA910, 0x5CDAD3A),
    "keccak_finalize": (0x5CDAD40, 0x5CDB03D),
    "keccak_f1600": (0x5CDA380, 0x5CDA902),
    "agent_encode_eip712": (0x46E1CB0, 0x46E2214),
    "eip712_domain_separator": (0x169E950, 0x169F713),
    "agent_struct_hash": (0x14CEB60, 0x14CEF8C),
    "agent_type_hash": (0x14CEF90, 0x14CF1C1),
    "signature_recover": (0x1536A90, 0x1536F6F),
    "l1map_val_entry": (0x3CC8AF0, 0x3CC8EA9),
    "l1map_val_ring_search": (0x4559A60, 0x4559C27),
    "l1map_val_demote": (0x3DC99A0, 0x3DC9C2D),
    "l1map_val_promote": (0x387A450, 0x387A62B),
    "l1map_val_vacant_insert": (0x3F1A200, 0x3F1A2D5),
    "l1map_val_occupied_mut": (0x3F1A830, 0x3F1A896),
    "btree_stake_insert": (0x39013B0, 0x3901517),
    "l1map_stake_from_btree": (0x3BCBDE0, 0x3BCBF63),
    # Core callees of 0x3c36ba0 executed on real #115 target bytes
    "btreeset_jailed_insert": (0x370BED0, 0x370BFE5),
    "btreeset_jailed_split": (0x3506430, 0x3506DCA),
    "l1map_ret_demote": (0x3DB04C0, 0x3DB0781),
    "l1map_ret_drain": (0x3904F30, 0x39052DA),
    "l1map_ret_ring_search": (0x455A9E0, 0x455ABA7),
    "l1map_ret_promote": (0x3883600, 0x38837A0),
    "l1map_ret_ring_insert": (0x4548F00, 0x4549009),
    "l1map_ret_btree_insert": (0x370D5E0, 0x370D72A),
    "l1map_ret_btree_split": (0x35120E0, 0x3512DF6),
}

RELATIVE_SLOTS = (
    (0x64E7868, 0x36C8A10),  # register_validator dispatch slot
    (0x64E2068, 0x1690C60),  # CompressedEdwardsY::decompress
    (0x64E1FE8, 0x168D120),  # FieldElement51::negate
    (0x64E2140, 0x169BD50),  # VerifyingKey::verify
    (0x64DF6E8, 0x141E3A0),  # alloc::fmt::format
    (0x64E8FB0, 0x44E61C0),  # Nonce Display::fmt
    (0x64E0148, 0x5CDA910),  # Keccak::update
    (0x64E0150, 0x5CDAD40),  # Keccak::finalize
    (0x64E0AD8, 0x1536A90),  # Signature::recover
    (0x64DF9D8, 0x632B660),  # secp256k1_ecdsa_recoverable_signature_parse_compact
    (0x64DF9E0, 0x632B7B0),  # secp256k1_ecdsa_recover
    (0x64DF9E8, 0x632B480),  # secp256k1_ec_pubkey_serialize
    (0x64DF9F0, 0x5C87D50),  # std::sync::Once::call_once
)

ERROR_DISPLAY_TABLE = 0x7D8C1C
ERROR_DISPLAY_TEXTS = (
    (0x07E, 0x46F1DD1, 0x7DC890, b"Unable to recover signer."),
    (0x097, 0x46F0971, 0x7DCACA, b"Validator already registered"),
    (0x098, 0x46F0102, 0x7DCAE6, b"Invalid validator"),
    (0x09A, 0x46F0037, 0x7DCB23, b"Invalid signature when registering validator"),
    (0x12E, 0x46F1AAE, 0x7DD81D, b"Signer does not match expected user"),
)

# Surgical 1-byte ELF mutation controls: (name, va, orig_byte, patched_byte, witness_case_names)
ELF_MUTANTS = (
    ("reg_allowlist_match_inverted", 0x36C8B94, 0x74, 0x75, ("reg_mainnet_ok", "reg_allowlist_miss")),
    ("reg_pubkey_decompress_inverted", 0x36C8BFA, 0x84, 0x85, ("reg_mainnet_ok",)),
    ("reg_ed25519_ok_tag_4_to_2", 0x36C8E46, 0x04, 0x02, ("reg_mainnet_ok", "reg_bad_ed25519_sig_corrupt_r")),
    ("reg_mainnet_chain_3_to_2", 0x36C902B, 0x03, 0x02, ("reg_mainnet_ok", "reg_testnet_ok")),
    ("reg_ecrecover_err_inverted", 0x36C9153, 0x75, 0x74, ("reg_mainnet_ok", "reg_ecdsa_v_2_rejected")),
    ("reg_cold_user_eq_inverted", 0x36C91F6, 0x74, 0x75, ("reg_mainnet_ok", "reg_cold_user_mismatch")),
    ("reg_duplicate_occ_inverted", 0x36C9248, 0x85, 0x84, ("reg_mainnet_ok", "reg_duplicate_ring")),
    ("reg_initial_stake_1_to_2", 0x36C9289, 0x01, 0x02, ("reg_mainnet_ok",)),
    ("reg_l1map_demote_32_to_31", 0x3CC8B21, 0x20, 0x1F, ("reg_tree_len31_demotes_ring_ok",)),
    ("reg_l1map_promote_63_to_64", 0x3CC8BF6, 0x3F, 0x40, ("reg_ring_len64_miss_promotes_tree",)),
    ("ret_l1map_demote_32_to_31", 0x3C36DF4, 0x20, 0x1F, ("ret_tree_len31_demotes_ring_insert",)),
    ("ret_l1map_promote_64_to_65", 0x3C3706A, 0x40, 0x41, ("ret_ring_len64_miss_promotes_tree",)),
    ("ret_empty_history_round_0_to_1", 0x3C36E76, 0x00, 0x01, ("ret_hist_ring_empty", "ret_hist_btree_null_root")),
    ("ret_jailed_hit_skip_inverted", 0x3C36F1F, 0x75, 0x74, ("ret_jailed_already_present",)),
)

# Isolated Rust mutation controls on a temporary copy of src/node115-staking
RUST_MUTANTS = (
    (
        "rust_skip_allowlist_check",
        "src/register_validator.rs",
        "        if !self.allowlist.contains(&action.validator_key) {\n"
        "            return Err(RegisterValidatorError::NotAllowlisted);\n"
        "        }",
        "        if false && !self.allowlist.contains(&action.validator_key) {\n"
        "            return Err(RegisterValidatorError::NotAllowlisted);\n"
        "        }",
    ),
    (
        "rust_skip_ed25519_verify",
        "src/register_validator.rs",
        "        if !ed25519_verify_cofactored(\n"
        "            &action.validator_key,\n"
        "            &action.validator_signature,\n"
        "            msg.as_bytes(),\n"
        "        ) {\n"
        "            return Err(RegisterValidatorError::InvalidRegistrationSignature);\n"
        "        }",
        "        let _ = &msg;",
    ),
    (
        "rust_mainnet_source_b",
        "src/register_validator.rs",
        '        StakingChain::Mainnet => "a",',
        '        StakingChain::Mainnet => "b",',
    ),
    (
        "rust_recovery_id_no_low_byte_truncation",
        "src/register_validator.rs",
        "    let b = v as u8;",
        "    let b = if v > 255 { return None; } else { v as u8 };",
    ),
    (
        "rust_initial_stake_2",
        "src/register_validator.rs",
        "pub const INITIAL_VALIDATOR_STAKE: u64 = 1;",
        "pub const INITIAL_VALIDATOR_STAKE: u64 = 2;",
    ),
    (
        "rust_stake_assigned_to_cold_user",
        "src/register_validator.rs",
        "        stakes.insert(hot_user, INITIAL_VALIDATOR_STAKE);",
        "        stakes.insert(action.cold_user, INITIAL_VALIDATOR_STAKE);",
    ),
    (
        "rust_l1map_demote_threshold_31",
        "src/register_validator.rs",
        "pub const L1_MAP_DEMOTE_THRESHOLD: usize = 32;",
        "pub const L1_MAP_DEMOTE_THRESHOLD: usize = 31;",
    ),
    (
        "rust_l1map_promote_on_hit",
        "src/register_validator.rs",
        "        if *self == Self::Ring && !key_present && len >= L1_MAP_PROMOTE_THRESHOLD {",
        "        if *self == Self::Ring && len >= L1_MAP_PROMOTE_THRESHOLD {",
    ),
    (
        "rust_ed25519_skip_cofactor",
        "src/register_validator.rs",
        "    diff.mul_by_cofactor().is_identity()",
        "    diff.is_identity()",
    ),
    (
        "rust_empty_history_round_1",
        "src/validator_lifecycle.rs",
        "                .insert(signer, history.latest_round().unwrap_or(0));",
        "                .insert(signer, history.latest_round().unwrap_or(1));",
    ),
)


def require(condition, message):
    if type(condition) is not bool:
        raise ValueError("requirement condition must be exact bool")
    if type(message) is not str:
        raise ValueError("requirement message must be exact str")
    if not condition:
        raise ValueError(message)


# ============================================================================
# Deterministic pure-Python Ed25519, secp256k1 & Keccak-256 fixture helpers
# ============================================================================

ED_P = (1 << 255) - 19
ED_L = (1 << 252) + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_I = pow(2, (ED_P - 1) // 4, ED_P)


def ed_xrecover(y):
    xx = (y * y - 1) * pow(ED_D * y * y + 1, ED_P - 2, ED_P) % ED_P
    x = pow(xx, (ED_P + 3) // 8, ED_P)
    if (x * x - xx) % ED_P != 0:
        x = (x * ED_I) % ED_P
    if x % 2 != 0:
        x = ED_P - x
    return x


ED_BY = (4 * pow(5, ED_P - 2, ED_P)) % ED_P
ED_BX = ed_xrecover(ED_BY)
if ED_BX % 2 != 0:
    ED_BX = ED_P - ED_BX
ED_B = (ED_BX, ED_BY, 1, (ED_BX * ED_BY) % ED_P)


def ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % ED_P
    b = ((y1 + x1) * (y2 + x2)) % ED_P
    c = (2 * ED_D * t1 * t2) % ED_P
    d = (2 * z1 * z2) % ED_P
    e = (b - a) % ED_P
    f = (d - c) % ED_P
    g = (d + c) % ED_P
    h = (b + a) % ED_P
    return ((e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P)


def ed_scalarmult(pt, e):
    q = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            q = ed_add(q, pt)
        pt = ed_add(pt, pt)
        e >>= 1
    return q


def ed_encodepoint(pt):
    x, y, z, _ = pt
    zi = pow(z, ED_P - 2, ED_P)
    ax = (x * zi) % ED_P
    ay = (y * zi) % ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def ed_keygen(seed32):
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return ed_encodepoint(ed_scalarmult(ED_B, a)), a, h[32:]


def ed_sign(seed32, msg):
    pk, a, prefix = ed_keygen(seed32)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % ED_L
    r_bytes = ed_encodepoint(ed_scalarmult(ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pk + msg).digest(), "little") % ED_L
    s = (r + k * a) % ED_L
    return pk, r_bytes + s.to_bytes(32, "little")


SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def secp_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def secp_mul(pt, k):
    k %= SECP_N
    acc = None
    while k:
        if k & 1:
            acc = secp_add(acc, pt)
        pt = secp_add(pt, pt)
        k >>= 1
    return acc


def secp_recover(r, s, recid, msg32):
    if not (1 <= r < SECP_N and 1 <= s < SECP_N and recid in (0, 1, 2, 3)):
        return None
    x = r + (recid >> 1) * SECP_N
    if x >= SECP_P:
        return None
    y2 = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y2, (SECP_P + 1) // 4, SECP_P)
    if (y * y) % SECP_P != y2:
        return None
    if (y & 1) != (recid & 1):
        y = SECP_P - y
    z = int.from_bytes(msg32, "big") % SECP_N
    rinv = pow(r, SECP_N - 2, SECP_N)
    u1 = (-z * rinv) % SECP_N
    u2 = (s * rinv) % SECP_N
    return secp_add(secp_mul(SECP_G, u1), secp_mul((x, y), u2))


KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
KECCAK_RHO = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def rotl64(x, n):
    return ((x << n) | (x >> (64 - n))) & 0xFFFFFFFFFFFFFFFF


def keccak256(data: bytes) -> bytes:
    rate = 136
    st = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0)
    padded[-1] |= 0x80
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            st[i] ^= struct.unpack_from("<Q", padded, off + i * 8)[0]
        for rc in KECCAK_RC:
            c = [st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rotl64(c[(x + 1) % 5], 1) for x in range(5)]
            st = [st[i] ^ d[i % 5] for i in range(25)]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(st[x + 5 * y], KECCAK_RHO[x][y])
            for x in range(5):
                for y in range(5):
                    st[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y])
            st[0] ^= rc
    return b"".join(struct.pack("<Q", st[i]) for i in range(4))


def eth_addr(priv):
    x, y = secp_mul(SECP_G, priv)
    return keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[12:]


def eth_sign_with_recid(priv, msg32, want_recid=None, k_start=0x123456789ABCDEF):
    k = k_start
    while True:
        pt = secp_mul(SECP_G, k)
        r = pt[0] % SECP_N
        recid = pt[1] & 1
        z = int.from_bytes(msg32, "big") % SECP_N
        s = (pow(k, SECP_N - 2, SECP_N) * (z + r * priv)) % SECP_N
        if s > SECP_N // 2:
            s = SECP_N - s
            recid ^= 1
        if r != 0 and s != 0 and (want_recid is None or recid == want_recid):
            return r, s, recid
        k += 1


def eip712_digest(val_key32: bytes, nonce: int, chain: int) -> bytes:
    head0 = val_key32
    head1 = (0x60).to_bytes(32, "big")
    head2 = nonce.to_bytes(32, "big")
    prefix = b"VALIDATOR_JOIN"
    tail = len(prefix).to_bytes(32, "big") + prefix + bytes(32 - len(prefix))
    conn_id = keccak256(head0 + head1 + head2 + tail)
    dom_th = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    dom_sep = keccak256(
        dom_th
        + keccak256(b"Exchange")
        + keccak256(b"1")
        + (1337).to_bytes(32, "big")
        + bytes(32)
    )
    ag_th = keccak256(b"Agent(string source,bytes32 connectionId)")
    src = b"a" if chain == 3 else b"b"
    st_hash = keccak256(ag_th + keccak256(src) + conn_id)
    return keccak256(b"\x19\x01" + dom_sep + st_hash)


def addr20(tag: int) -> bytes:
    return bytes([tag & 0xFF]) * 20


def key32(tag: int) -> bytes:
    return bytes([tag & 0xFF]) * 32


# ============================================================================
# x86_115 Machine harness & native BTree/Ring fixture builders / readers
# ============================================================================

FAKE_MEMCPY = 0x77000010
FAKE_MEMMOVE = 0x77000020
FAKE_MEMSET = 0x77000030
FAKE_MEMCMP = 0x77000040


class Bump:
    def __init__(self, base):
        self.at = base

    def __call__(self, n, align=16):
        n = max(int(n), 1)
        self.at = (self.at + align - 1) & ~(align - 1)
        ptr = self.at
        self.at += n
        return ptr


class Harness:
    def __init__(self, image, patches=None, seen=None, oncelock_val=0):
        m = Machine(image, patches=patches)
        if seen is not None:
            m.seen = seen
        m.step_limit = 20_000_000
        rel = image.relative()
        m.memory.statics.update(rel)
        m.memory.statics[0x64FE3F8] = 0          # SHA-512 pure scalar path (0x5c5f7b0)
        m.memory.statics[0x64F00A8] = 0          # secp256k1 OnceLock initialized
        m.memory.statics[0x64F00A0] = 0x600000100
        m.memory.statics[0x64FFAA0] = 0x600000100
        m.memory.statics[0x64F01D8] = oncelock_val
        self.oncelock_calls = 0
        self.alloc = Bump(HEAP_BASE + 0x2000)
        self.sizes = {}

        def my_malloc(mach):
            n = mach.regs[RDI]
            p = self.alloc(n)
            self.sizes[p] = n
            mach.memory.put_bytes(p, bytes(n))
            mach.regs[RAX] = p

        def my_realloc(mach):
            old, n = mach.regs[RDI], mach.regs[RSI]
            p = self.alloc(n)
            mach.memory.put_bytes(p, bytes(n))
            if old and n:
                mach.memory.copy(p, old, min(self.sizes.get(old, n), n))
            self.sizes[p] = n
            mach.regs[RAX] = p

        def my_calloc(mach):
            n = mach.regs[RDI] * mach.regs[RSI]
            p = self.alloc(n)
            self.sizes[p] = n
            mach.memory.put_bytes(p, bytes(n))
            mach.regs[RAX] = p

        def my_memcpy(mach):
            dst, src, n = mach.regs[RDI], mach.regs[RSI], mach.regs[RDX]
            if n:
                mach.memory.copy(dst, src, n)
            mach.regs[RAX] = dst

        def my_memset(mach):
            dst, val, n = mach.regs[RDI], mach.regs[RSI] & 0xFF, mach.regs[RDX]
            if n:
                mach.memory.put_bytes(dst, bytes([val]) * n)
            mach.regs[RAX] = dst

        def my_memcmp(mach):
            a = mach.memory.bytes_at(mach.regs[RDI], mach.regs[RDX])
            b = mach.memory.bytes_at(mach.regs[RSI], mach.regs[RDX])
            mach.regs[RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)

        def secp_parse(mach):
            out_sig = mach.regs[RSI]
            inp64 = mach.memory.bytes_at(mach.regs[RDX], 64)
            recid = mach.regs[RCX] & 0xFFFFFFFF
            r = int.from_bytes(inp64[:32], "big")
            s = int.from_bytes(inp64[32:], "big")
            if r >= SECP_N or s >= SECP_N or recid > 3:
                mach.regs[RAX] = 0
                return
            mach.memory.put_bytes(out_sig, inp64 + bytes([recid]))
            mach.regs[RAX] = 1

        def secp_rec(mach):
            out_pk = mach.regs[RSI]
            sig65 = mach.memory.bytes_at(mach.regs[RDX], 65)
            msg32 = mach.memory.bytes_at(mach.regs[RCX], 32)
            r = int.from_bytes(sig65[:32], "big")
            s = int.from_bytes(sig65[32:64], "big")
            recid = sig65[64]
            pt = secp_recover(r, s, recid, msg32)
            if pt is None:
                mach.regs[RAX] = 0
                return
            mach.memory.put_bytes(out_pk, pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big"))
            mach.regs[RAX] = 1

        def secp_ser(mach):
            out65 = mach.regs[RSI]
            outlen_ptr = mach.regs[RDX]
            pk64 = mach.memory.bytes_at(mach.regs[RCX], 64)
            mach.memory.put_bytes(out65, b"\x04" + pk64)
            mach.memory.write(outlen_ptr, 8, 65)
            mach.regs[RAX] = 1

        def backtrace_cap(mach):
            mach.memory.put_bytes(mach.regs[RDI], bytes(48))
            mach.regs[RAX] = mach.regs[RDI]

        def call_once_stub(mach):
            self.oncelock_calls += 1
            mach.memory.statics[mach.regs[RDI]] = 0

        m.memory.statics[0x64DF508] = FAKE_MEMCPY
        m.memory.statics[0x64DF568] = FAKE_MEMMOVE
        m.memory.statics[0x64DF750] = FAKE_MEMSET
        m.memory.statics[0x64DFB50] = FAKE_MEMCMP
        m.slots[FAKE_MEMCPY] = my_memcpy
        m.slots[FAKE_MEMMOVE] = my_memcpy
        m.slots[FAKE_MEMSET] = my_memset
        m.slots[FAKE_MEMCMP] = my_memcmp
        m.slots[0x6355830] = my_malloc
        m.slots[0x635A7A0] = my_realloc
        m.slots[0x63577F0] = my_calloc
        m.slots[0x635DE30] = lambda mach: None
        m.slots[0x632B660] = secp_parse
        m.slots[0x632B7B0] = secp_rec
        m.slots[0x632B480] = secp_ser
        m.slots[0x5C8AFB0] = backtrace_cap
        m.slots[0x5C87D50] = call_once_stub

        class AllExceptStubs:
            def __contains__(self, addr):
                return addr not in m.slots

        m.real = AllExceptStubs()
        self.m = m

    def ring_header(self, rows, stride, spare=4, head=0):
        cap = max(len(rows) + spare, 1) if (rows or spare) else 0
        if cap == 0:
            return struct.pack("<QQQQ", 0, 8, 0, 0)
        buf = self.alloc(cap * stride)
        self.m.memory.put_bytes(buf, bytes(cap * stride))
        head %= cap
        for i, row in enumerate(rows):
            require(len(row) == stride, "ring row stride mismatch")
            slot = (head + i) % cap
            self.m.memory.put_bytes(buf + slot * stride, row)
        return struct.pack("<QQQQ", cap, buf, head, len(rows))

    def read_ring(self, header_addr, stride):
        cap, buf, head, length = struct.unpack("<QQQQ", self.m.memory.bytes_at(header_addr, 32))
        require(cap != MIN_TAG, "expected compact ring header, found BTree tag")
        out = []
        for i in range(length):
            slot = (head + i) % cap
            out.append(self.m.memory.bytes_at(buf + slot * stride, stride))
        return out

    # Generic sorted B-tree builder for Rust's B=6 (max 11 keys/node) layout.
    def build_btree(self, items, layout):
        """Build a valid multi-level Rust BTree from sorted (key_bytes, val_bytes) pairs."""
        if not items:
            return (0, 0, 0)

        def alloc_leaf(chunk, parent, pidx):
            node = self.alloc(layout["leaf_size"])
            self.m.memory.put_bytes(node, bytes(layout["leaf_size"]))
            for i, (kb, vb) in enumerate(chunk):
                self.m.memory.put_bytes(node + layout["key_off"] + i * layout["key_size"], kb)
                if layout["val_size"] > 0:
                    self.m.memory.put_bytes(node + layout["val_off"] + i * layout["val_size"], vb)
            self.m.memory.write(node + layout["parent_off"], 8, parent)
            self.m.memory.write(node + layout["pidx_off"], 2, pidx)
            self.m.memory.write(node + layout["len_off"], 2, len(chunk))
            return node

        if len(items) <= 11:
            return (alloc_leaf(items, 0, 0), 0, len(items))

        # Split into 2-level tree (height 1) with up to 12 leaves (up to 131 keys).
        chunks = []
        seps = []
        idx = 0
        # Target leaf size <= 9 so splits and 31/32/64-item fixtures stay height 1 cleanly.
        target = 8 if len(items) <= 95 else 10
        while idx < len(items):
            rem = len(items) - idx
            if rem <= 11:
                chunks.append(items[idx:])
                break
            take = min(target, rem - 2)
            chunks.append(items[idx:idx + take])
            seps.append(items[idx + take])
            idx += take + 1
        require(len(seps) <= 11 and len(chunks) == len(seps) + 1, "height-1 tree capacity exceeded")
        root = self.alloc(layout["int_size"])
        self.m.memory.put_bytes(root, bytes(layout["int_size"]))
        for i, (kb, vb) in enumerate(seps):
            self.m.memory.put_bytes(root + layout["key_off"] + i * layout["key_size"], kb)
            if layout["val_size"] > 0:
                self.m.memory.put_bytes(root + layout["val_off"] + i * layout["val_size"], vb)
        for i, chunk in enumerate(chunks):
            child = alloc_leaf(chunk, root, i)
            self.m.memory.write(root + layout["edge_off"] + i * 8, 8, child)
        self.m.memory.write(root + layout["parent_off"], 8, 0)
        self.m.memory.write(root + layout["pidx_off"], 2, 0)
        self.m.memory.write(root + layout["len_off"], 2, len(seps))
        return (root, 1, len(items))

    def read_btree(self, root, height, layout):
        """In-order traversal of any Rust BTree node hierarchy."""
        if root == 0:
            return []
        out = []

        def walk(node, h):
            n = self.m.memory.read(node + layout["len_off"], 2)
            for i in range(n):
                if h > 0:
                    child = self.m.memory.read(node + layout["edge_off"] + i * 8, 8)
                    walk(child, h - 1)
                kb = self.m.memory.bytes_at(node + layout["key_off"] + i * layout["key_size"], layout["key_size"])
                vb = (
                    self.m.memory.bytes_at(node + layout["val_off"] + i * layout["val_size"], layout["val_size"])
                    if layout["val_size"] > 0
                    else b""
                )
                out.append((kb, vb))
            if h > 0:
                child = self.m.memory.read(node + layout["edge_off"] + n * 8, 8)
                walk(child, h - 1)

        walk(root, height)
        return out


# Exact node layouts verified from #115 disassembly (0x36c8a10, 0x3cc8af0, 0x3909890, 0x3c36ba0, 0x3904f30)
LAYOUT_ALLOWLIST = dict(
    leaf_size=0x170, int_size=0x1D0, key_off=0x0, key_size=0x20, val_off=0, val_size=0,
    parent_off=0x160, pidx_off=0x168, len_off=0x16A, edge_off=0x170,
)
LAYOUT_VAL_MAP = dict(
    leaf_size=0x488, int_size=0x4E8, key_off=0x0, key_size=0x20, val_off=0x168, val_size=0x48,
    parent_off=0x160, pidx_off=0x480, len_off=0x482, edge_off=0x488,
)
LAYOUT_HIST = dict(
    leaf_size=0x380, int_size=0x3E0, key_off=0x8, key_size=0x8, val_off=0x60, val_size=0,
    parent_off=0x0, pidx_off=0x378, len_off=0x37A, edge_off=0x380,
)
LAYOUT_JAILED = dict(
    leaf_size=0xE8, int_size=0x148, key_off=0x8, key_size=0x14, val_off=0, val_size=0,
    parent_off=0x0, pidx_off=0xE4, len_off=0xE6, edge_off=0xE8,
)
LAYOUT_RETIRED = dict(
    leaf_size=0x248, int_size=0x2A8, key_off=0x168, key_size=0x14, val_off=0x0, val_size=0x20,
    parent_off=0x160, pidx_off=0x244, len_off=0x246, edge_off=0x248,
)


def encode_val_state_bytes(h: Harness, stakes_list, hot_user: bytes, cold_user: bytes) -> bytes:
    """Encode 0x48-byte ValidatorState value: L1Map<Address, u64> (0x20 B) + hot (0x14) + cold (0x14)."""
    rows = [a + bytes(4) + struct.pack("<Q", amt) for a, amt in sorted(stakes_list)]
    hdr = h.ring_header(rows, 0x20, spare=2, head=0)
    return hdr + hot_user + cold_user


def decode_val_state_bytes(h: Harness, val_bytes: bytes):
    """Decode 0x48-byte ValidatorState value back into (stakes_dict, hot_hex, cold_hex)."""
    hdr_tag, buf_or_root, head_or_h, length = struct.unpack("<QQQQ", val_bytes[:32])
    require(hdr_tag != MIN_TAG, "inner stakes map unexpectedly promoted to BTree")
    stakes = {}
    for i in range(length):
        slot = (head_or_h + i) % hdr_tag
        row = h.m.memory.bytes_at(buf_or_root + slot * 0x20, 0x20)
        stakes[row[:20].hex()] = struct.unpack_from("<Q", row, 24)[0]
    hot_hex = val_bytes[32:52].hex()
    cold_hex = val_bytes[52:72].hex()
    return {"stakes": stakes, "hot_user": hot_hex, "cold_user": cold_hex}


# ============================================================================
# Emulation runners for 0x36c8a10 and 0x3c36ba0
# ============================================================================

def run_register_validator_case(image, spec, patches=None, seen=None):
    h = Harness(image, patches=patches, seen=seen)
    mem = h.m.memory
    st = h.alloc(0x100)
    mem.put_bytes(st, bytes(0x100))

    # Build Staking + 0x20 (validator_to_state L1Map)
    existing = sorted(
        (
            bytes.fromhex(k),
            [(bytes.fromhex(a), amt) for a, amt in v["stakes"].items()],
            bytes.fromhex(v["hot_user"]),
            bytes.fromhex(v["cold_user"]),
        )
        for k, v in spec["existing"].items()
    )
    if spec["map_form"] == "ring":
        rows = [kb + encode_val_state_bytes(h, stks, hu, cu) for kb, stks, hu, cu in existing]
        hdr = h.ring_header(rows, 0x68, spare=spec.get("ring_spare", 4), head=spec.get("ring_head", 0))
        mem.put_bytes(st + 0x20, hdr)
    else:
        require(spec["map_form"] == "tree", "invalid map_form")
        items = [(kb, encode_val_state_bytes(h, stks, hu, cu)) for kb, stks, hu, cu in existing]
        root, height, length = h.build_btree(items, LAYOUT_VAL_MAP)
        mem.put_bytes(st + 0x20, struct.pack("<QQQQ", MIN_TAG, root, height, length))

    # Build Staking + 0x68 (allowlist BTreeSet<[u8; 32]>)
    allow_keys = sorted(bytes.fromhex(k) for k in spec["allowlist"])
    if not allow_keys:
        mem.put_bytes(st + 0x68, struct.pack("<QQQ", 0, 0, 0))
    else:
        root, height, length = h.build_btree([(k, b"") for k in allow_keys], LAYOUT_ALLOWLIST)
        mem.put_bytes(st + 0x68, struct.pack("<QQQ", root, height, length))

    # Action inputs
    hot_user = bytes.fromhex(spec["hot_user"])
    cold_user = bytes.fromhex(spec["cold_user"])
    val_key = bytes.fromhex(spec["validator_key"])
    ed_sig = bytes.fromhex(spec["validator_signature"])
    r_be = bytes.fromhex(spec["eth_r"])
    s_be = bytes.fromhex(spec["eth_s"])
    r_le = bytes(reversed(r_be))
    s_le = bytes(reversed(s_be))
    v_word = int(spec["eth_v"])
    nonce = int(spec["nonce"])
    chain = int(spec["chain"])

    hot_ptr = h.alloc(32)
    mem.put_bytes(hot_ptr, hot_user)
    act_ptr = h.alloc(0xD0)
    act_bytes = ed_sig + val_key + r_le + s_le + struct.pack("<QQ", v_word, nonce) + cold_user
    require(len(act_bytes) == 0xC4, "RegisterValidatorAction must be 0xc4 bytes")
    mem.put_bytes(act_ptr, act_bytes)
    out_ptr = h.alloc(0x40)
    mem.put_bytes(out_ptr, bytes(0x40))

    ret = h.m.run(0x36C8A10, {RDI: out_ptr, RSI: st, RDX: hot_ptr, RCX: act_ptr, R8: chain})
    require(ret == out_ptr, "0x36c8a10 return value must equal sret out pointer")
    status = mem.read(out_ptr, 2)

    # Read back Staking + 0x20
    w0, w1, w2, w3 = struct.unpack("<QQQQ", mem.bytes_at(st + 0x20, 32))
    post_form = "tree" if w0 == MIN_TAG else "ring"
    post_vals = {}
    if post_form == "ring":
        for row in h.read_ring(st + 0x20, 0x68):
            post_vals[row[:32].hex()] = decode_val_state_bytes(h, row[32:])
    else:
        for kb, vb in h.read_btree(w1, w2, LAYOUT_VAL_MAP):
            post_vals[kb.hex()] = decode_val_state_bytes(h, vb)
        require(len(post_vals) == w3, "BTree validator_to_state length mismatch")

    total_stake = sum(sum(v["stakes"].values()) for v in post_vals.values())
    # Record compact post summary (for large 31/32/64-key maps, keep target key + count + total_stake)
    target_hex = val_key.hex()
    return {
        "status": f"{status:#x}",
        "post_map_form": post_form,
        "post_validator_count": len(post_vals),
        "post_total_stake": total_stake,
        "post_target_entry": post_vals.get(target_hex),
        "post_existing_preserved": all(
            post_vals.get(k) == v for k, v in spec["existing"].items()
        ),
    }


def build_deep_history_btree(h: Harness, height: int, max_round: int):
    """Build a valid rightmost-spine BTree of exact height `height` whose rightmost leaf ends at `max_round`."""
    leaf = h.alloc(LAYOUT_HIST["leaf_size"])
    h.m.memory.put_bytes(leaf, bytes(LAYOUT_HIST["leaf_size"]))
    h.m.memory.write(leaf + 0x8, 8, max(0, max_round - 1))
    h.m.memory.write(leaf + 0x10, 8, max_round)
    h.m.memory.write(leaf + LAYOUT_HIST["len_off"], 2, 2)
    cur = leaf
    for lvl in range(height):
        node = h.alloc(LAYOUT_HIST["int_size"])
        h.m.memory.put_bytes(node, bytes(LAYOUT_HIST["int_size"]))
        h.m.memory.write(node + 0x8, 8, lvl + 1)
        h.m.memory.write(node + LAYOUT_HIST["len_off"], 2, 1)
        # Edge 1 (rightmost for len=1) points to cur
        h.m.memory.write(node + LAYOUT_HIST["edge_off"] + 8, 8, cur)
        h.m.memory.write(cur + LAYOUT_HIST["parent_off"], 8, node)
        h.m.memory.write(cur + LAYOUT_HIST["pidx_off"], 2, 1)
        cur = node
    return (cur, height, 2 + height)


def run_retire_signer_case(image, spec, patches=None, seen=None):
    h = Harness(image, patches=patches, seen=seen, oncelock_val=spec.get("oncelock_init", 0))
    mem = h.m.memory
    st = h.alloc(0x280)
    mem.put_bytes(st, bytes(0x280))

    # Build CStaking + 0x48 (StakeHistory L1Map<u64, StakeRow>)
    h_form = spec["history_form"]
    rounds = list(spec["history_rounds"])
    if h_form == "ring":
        rows = [struct.pack("<Q", r) + bytes(0x48) for r in rounds]
        hdr = h.ring_header(rows, 0x50, spare=spec.get("history_spare", 2), head=spec.get("history_head", 0))
        mem.put_bytes(st + 0x48, hdr)
    elif h_form == "tree_null":
        mem.put_bytes(st + 0x48, struct.pack("<QQQQ", MIN_TAG, 0, 0, 0))
    elif h_form == "tree_empty_leaf":
        leaf = h.alloc(LAYOUT_HIST["leaf_size"])
        mem.put_bytes(leaf, bytes(LAYOUT_HIST["leaf_size"]))
        mem.put_bytes(st + 0x48, struct.pack("<QQQQ", MIN_TAG, leaf, 0, 0))
    elif h_form == "tree_deep":
        root, height, length = build_deep_history_btree(h, spec["history_height"], rounds[-1])
        mem.put_bytes(st + 0x48, struct.pack("<QQQQ", MIN_TAG, root, height, length))
    else:
        require(h_form == "tree", "invalid history_form")
        items = [(struct.pack("<Q", r), b"") for r in sorted(rounds)]
        root, height, length = h.build_btree(items, LAYOUT_HIST)
        mem.put_bytes(st + 0x48, struct.pack("<QQQQ", MIN_TAG, root, height, length))

    # Build CStaking + 0x180 (jailed_signers BTreeSet<Address>)
    jailed_in = sorted(bytes.fromhex(a) for a in spec["jailed"])
    if not jailed_in:
        mem.put_bytes(st + 0x180, struct.pack("<QQQ", 0, 0, 0))
    else:
        root, height, length = h.build_btree([(a, b"") for a in jailed_in], LAYOUT_JAILED)
        mem.put_bytes(st + 0x180, struct.pack("<QQQ", root, height, length))

    # Build CStaking + 0x1e8 (retired_signers L1Map<Address, (u64, Address)>)
    retired_in = sorted(
        (bytes.fromhex(s), int(v["round"]), bytes.fromhex(v["owner"]))
        for s, v in spec["retired"].items()
    )
    if spec["retired_form"] == "ring":
        rows = [s + bytes(4) + struct.pack("<Q", r) + o + bytes(4) for s, r, o in retired_in]
        hdr = h.ring_header(rows, 0x38, spare=spec.get("retired_spare", 4), head=spec.get("retired_head", 0))
        mem.put_bytes(st + 0x1E8, hdr)
    else:
        require(spec["retired_form"] == "tree", "invalid retired_form")
        items = [(s, struct.pack("<Q", r) + o + bytes(4)) for s, r, o in retired_in]
        root, height, length = h.build_btree(items, LAYOUT_RETIRED)
        mem.put_bytes(st + 0x1E8, struct.pack("<QQQQ", MIN_TAG, root, height, length))

    owner_ptr = h.alloc(32)
    signer_ptr = h.alloc(32)
    owner = bytes.fromhex(spec["owner"])
    signer = bytes.fromhex(spec["signer"])
    mem.put_bytes(owner_ptr, owner)
    mem.put_bytes(signer_ptr, signer)

    h.m.run(0x3C36BA0, {RDI: st, RSI: owner_ptr, RDX: signer_ptr})

    # Read back jailed_signers (+0x180)
    j_root, j_h, j_len = struct.unpack("<QQQ", mem.bytes_at(st + 0x180, 24))
    post_jailed = [kb.hex() for kb, _ in h.read_btree(j_root, j_h, LAYOUT_JAILED)]
    require(len(post_jailed) == j_len, "jailed BTreeSet length mismatch")

    # Read back retired_signers (+0x1e8)
    r0, r1, r2, r3 = struct.unpack("<QQQQ", mem.bytes_at(st + 0x1E8, 32))
    post_form = "tree" if r0 == MIN_TAG else "ring"
    post_retired = {}
    if post_form == "ring":
        for row in h.read_ring(st + 0x1E8, 0x38):
            post_retired[row[:20].hex()] = {
                "round": struct.unpack_from("<Q", row, 24)[0],
                "owner": row[32:52].hex(),
            }
    else:
        for kb, vb in h.read_btree(r1, r2, LAYOUT_RETIRED):
            post_retired[kb.hex()] = {
                "round": struct.unpack_from("<Q", vb, 0)[0],
                "owner": vb[8:28].hex(),
            }
        require(len(post_retired) == r3, "retired BTree length mismatch")

    target_s = signer.hex()
    return {
        "post_jailed_count": len(post_jailed),
        "post_jailed_height": j_h,
        "post_jailed_contains_signer": target_s in post_jailed,
        "post_jailed_unique": len(set(post_jailed)) == len(post_jailed),
        "post_retired_form": post_form,
        "post_retired_count": len(post_retired),
        "post_target_retired": post_retired.get(target_s),
        "oncelock_calls": h.oncelock_calls,
    }


# ============================================================================
# Vector corpus construction
# ============================================================================

def build_vector_specs():
    specs = []

    priv1 = 0xCAFEBABE1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF12345678
    priv2 = 0x112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF01
    cold1 = eth_addr(priv1)
    cold2 = eth_addr(priv2)
    hot1 = addr20(0xAA)

    seed1 = bytes(range(1, 33))
    pk1, _a1, _p1 = ed_keygen(seed1)

    def make_reg(
        name,
        *,
        chain=3,
        nonce=42,
        seed=seed1,
        val_key=None,
        ed_sig=None,
        sign_nonce=None,
        sign_chain=None,
        priv=priv1,
        cold_user=cold1,
        hot_user=hot1,
        want_recid=None,
        eth_v_override=None,
        eth_r_override=None,
        eth_s_override=None,
        high_s=False,
        allowlist=None,
        existing=None,
        map_form="ring",
        ring_head=0,
        ring_spare=4,
    ):
        sn = nonce if sign_nonce is None else sign_nonce
        sc = chain if sign_chain is None else sign_chain
        if val_key is None or ed_sig is None:
            gen_pk, gen_sig = ed_sign(seed, f"VALIDATOR_JOIN{sn}".encode())
            if val_key is None:
                val_key = gen_pk
            if ed_sig is None:
                ed_sig = gen_sig
        dig = eip712_digest(val_key, nonce, sc)
        r_int, s_int, recid = eth_sign_with_recid(priv, dig, want_recid=want_recid)
        if high_s:
            s_int = SECP_N - s_int
            recid ^= 1
        v_word = (recid + 27) if eth_v_override is None else eth_v_override
        if eth_r_override is not None:
            r_int = eth_r_override
        if eth_s_override is not None:
            s_int = eth_s_override
        al = [val_key.hex()] if allowlist is None else [k.hex() if isinstance(k, bytes) else k for k in allowlist]
        ex = {} if existing is None else existing
        specs.append({
            "target": "register_validator",
            "name": name,
            "chain": chain,
            "nonce": nonce,
            "hot_user": hot_user.hex(),
            "cold_user": cold_user.hex(),
            "validator_key": val_key.hex(),
            "validator_signature": ed_sig.hex(),
            "eth_r": r_int.to_bytes(32, "big").hex(),
            "eth_s": s_int.to_bytes(32, "big").hex(),
            "eth_v": v_word,
            "allowlist": sorted(set(al)),
            "existing": ex,
            "map_form": map_form,
            "ring_head": ring_head,
            "ring_spare": ring_spare,
        })

    def filler_validators(count, skip_key=None):
        out = {}
        i = 1
        while len(out) < count:
            k = struct.pack(">I", i) + bytes(28)
            i += 1
            if skip_key is not None and k == skip_key:
                continue
            hu = bytes([0x50]) + struct.pack(">I", i) + bytes(15)
            cu = bytes([0x60]) + struct.pack(">I", i) + bytes(15)
            out[k.hex()] = {
                "stakes": {hu.hex(): 1},
                "hot_user": hu.hex(),
                "cold_user": cu.hex(),
            }
        return out

    # --- Group A: 0x36c8a10 (register_validator) ---
    make_reg("reg_mainnet_ok", chain=3, nonce=42)
    make_reg("reg_testnet_ok", chain=2, nonce=0)
    make_reg("reg_sandbox_ok", chain=1, nonce=1)
    make_reg("reg_local_max_nonce_ok", chain=0, nonce=(1 << 64) - 1)
    make_reg("reg_same_hot_cold_ok", chain=3, nonce=7, hot_user=cold1, cold_user=cold1)
    make_reg("reg_wrong_chain_source_mismatch", chain=3, sign_chain=2, nonce=42)

    # Allowlist checks (0x98)
    make_reg("reg_allowlist_empty", allowlist=[])
    make_reg("reg_allowlist_miss", allowlist=[key32(0x11), key32(0xFF)])
    multi_al = [struct.pack(">I", i) + bytes(28) for i in range(1, 15)] + [pk1]
    make_reg("reg_allowlist_multilevel_hit", allowlist=multi_al)
    make_reg("reg_allowlist_multilevel_miss", allowlist=[struct.pack(">I", i) + bytes(28) for i in range(1, 16)])

    # Ed25519 pubkey decompression edge cases
    # Find smallest y with no square root on Curve25519
    bad_pk = None
    for cand in range(2, 64):
        y = cand
        xx = (y * y - 1) * pow(ED_D * y * y + 1, ED_P - 2, ED_P) % ED_P
        x = pow(xx, (ED_P + 3) // 8, ED_P)
        if (x * x - xx) % ED_P != 0 and ((x * ED_I) ** 2 - xx) % ED_P != 0:
            bad_pk = cand.to_bytes(32, "little")
            break
    require(bad_pk is not None, "failed to find invalid Curve25519 y coordinate")
    make_reg("reg_invalid_ed25519_pubkey_in_allowlist", val_key=bad_pk, ed_sig=bytes(64))

    # Cofactored Ed25519 verification: identity point (0, 1) encoded with non-canonical y = ED_P + 1 (< 2^255)
    # and sign bit 1 ((-0, 1)) plus R = identity, s = 0 -> 8 * (R - (0*B - k*A)) == O!
    # Tests BOTH y >= p reduction in 0x1690c60 AND cofactored acceptance in 0x169bb20!
    noncanon_id_pk = ((ED_P + 1) | (1 << 255)).to_bytes(32, "little")
    id_r = (1).to_bytes(32, "little")
    make_reg("reg_ed25519_noncanonical_y_and_cofactor_ok", val_key=noncanon_id_pk, ed_sig=id_r + bytes(32))

    # True torsion-offset signature: A = Identity (0, 1), R = order-2 point (0, p - 1), s = 0.
    # For every k, diff = R - (0*B - k*O) = (0, p - 1) != O (strict verify fails!),
    # while 8 * diff = O (cofactored #115 verify 0x1690a00 passes!).
    order2_pt = (ED_P - 1).to_bytes(32, "little")
    make_reg("reg_ed25519_order2_cofactor_accepted", val_key=id_r, ed_sig=order2_pt + bytes(32))

    # Ed25519 signature failures (0x9a)
    _, good_sig = ed_sign(seed1, b"VALIDATOR_JOIN42")
    corrupt_r = bytes([good_sig[0] ^ 0xFF]) + good_sig[1:]
    make_reg("reg_bad_ed25519_sig_corrupt_r", ed_sig=corrupt_r)
    make_reg("reg_bad_ed25519_sig_wrong_nonce", nonce=43, sign_nonce=42)
    s_noncanon = (int.from_bytes(good_sig[32:], "little") + ED_L).to_bytes(32, "little")
    make_reg("reg_bad_ed25519_sig_noncanonical_s", ed_sig=good_sig[:32] + s_noncanon)
    s_highbit = good_sig[32:63] + bytes([good_sig[63] | 0x80])
    make_reg("reg_bad_ed25519_sig_s_high_bit", ed_sig=good_sig[:32] + s_highbit)

    # ECDSA recovery & v-normalization paths (0x1a2, 0x7e, 0x12e)
    make_reg("reg_ecdsa_v_0_ok", want_recid=0, eth_v_override=0)
    make_reg("reg_ecdsa_v_1_ok", want_recid=1, eth_v_override=1)
    make_reg("reg_ecdsa_v_28_ok", want_recid=1, eth_v_override=28)
    make_reg("reg_ecdsa_v_35_eip155_ok", want_recid=0, eth_v_override=35)
    make_reg("reg_ecdsa_v_36_eip155_ok", want_recid=1, eth_v_override=36)
    make_reg("reg_ecdsa_v_low_byte_truncated_ok", want_recid=0, eth_v_override=0x11B)
    make_reg("reg_ecdsa_high_s_ok", high_s=True)
    make_reg("reg_ecdsa_v_2_rejected", want_recid=0, eth_v_override=2)
    make_reg("reg_ecdsa_v_34_rejected", want_recid=0, eth_v_override=34)
    make_reg("reg_ecdsa_v_0x102_rejected", want_recid=0, eth_v_override=0x102)
    make_reg("reg_ecdsa_r_zero_rejected", eth_r_override=0)
    make_reg("reg_ecdsa_s_ge_n_rejected", eth_s_override=SECP_N)
    make_reg("reg_cold_user_mismatch", priv=priv1, cold_user=cold2)

    # Duplicate checks & L1Map (+0x20) Ring/BTree boundary transitions
    dup_existing = {
        pk1.hex(): {
            "stakes": {addr20(0x77).hex(): 9},
            "hot_user": addr20(0x77).hex(),
            "cold_user": addr20(0x88).hex(),
        }
    }
    make_reg("reg_duplicate_ring", existing=dup_existing, map_form="ring")
    make_reg("reg_wrapped_ring_insert", existing=filler_validators(5, skip_key=pk1), map_form="ring", ring_head=3)
    make_reg("reg_ring_len63_stays_ring", existing=filler_validators(63, skip_key=pk1), map_form="ring")
    ex64_hit = filler_validators(63, skip_key=pk1)
    ex64_hit.update(dup_existing)
    make_reg("reg_ring_len64_hit_no_promote", existing=ex64_hit, map_form="ring")
    make_reg("reg_ring_len64_miss_promotes_tree", existing=filler_validators(64, skip_key=pk1), map_form="ring")
    make_reg("reg_tree_len32_stays_tree_ok", existing=filler_validators(32, skip_key=pk1), map_form="tree")
    ex32_hit = filler_validators(31, skip_key=pk1)
    ex32_hit.update(dup_existing)
    make_reg("reg_tree_len32_duplicate", existing=ex32_hit, map_form="tree")
    make_reg("reg_tree_len31_demotes_ring_ok", existing=filler_validators(31, skip_key=pk1), map_form="tree")
    ex31_hit = filler_validators(30, skip_key=pk1)
    ex31_hit.update(dup_existing)
    make_reg("reg_tree_len31_duplicate_still_demotes", existing=ex31_hit, map_form="tree")

    # --- Group B: 0x3c36ba0 (retire_signer) ---
    def make_ret(
        name,
        *,
        owner=addr20(0x31),
        signer=addr20(0x91),
        history_form="ring",
        history_rounds=(5, 9),
        history_head=0,
        history_spare=2,
        history_height=0,
        jailed=(),
        retired=None,
        retired_form="ring",
        retired_head=0,
        retired_spare=4,
        oncelock_init=0,
    ):
        specs.append({
            "target": "retire_signer",
            "name": name,
            "owner": owner.hex(),
            "signer": signer.hex(),
            "history_form": history_form,
            "history_rounds": list(history_rounds),
            "history_head": history_head,
            "history_spare": history_spare,
            "history_height": history_height,
            "jailed": sorted(a.hex() if isinstance(a, bytes) else a for a in jailed),
            "retired": {} if retired is None else retired,
            "retired_form": retired_form,
            "retired_head": retired_head,
            "retired_spare": retired_spare,
            "oncelock_init": oncelock_init,
        })

    def filler_retired(count, skip_signer=None):
        out = {}
        i = 1
        while len(out) < count:
            s = bytes([0x20]) + struct.pack(">I", i) + bytes(15)
            i += 1
            if skip_signer is not None and s == skip_signer:
                continue
            out[s.hex()] = {"round": i, "owner": (bytes([0x40]) + struct.pack(">I", i) + bytes(15)).hex()}
        return out

    s_main = addr20(0x91)
    o_main = addr20(0x31)
    o_alt = addr20(0x71)

    make_ret("ret_hist_ring_empty", history_form="ring", history_rounds=())
    make_ret("ret_hist_ring_single", history_form="ring", history_rounds=(77,))
    make_ret("ret_hist_ring_wrapped", history_form="ring", history_rounds=(10, 20, 30, 40), history_head=3, history_spare=1)
    make_ret("ret_hist_btree_null_root", history_form="tree_null", history_rounds=())
    make_ret("ret_hist_btree_empty_leaf", history_form="tree_empty_leaf", history_rounds=())
    make_ret("ret_hist_btree_height0", history_form="tree", history_rounds=(5, 19, 9001))
    make_ret("ret_hist_btree_height1", history_form="tree", history_rounds=tuple(range(100, 125)) + (123456,))
    make_ret("ret_hist_btree_height8_unrolled", history_form="tree_deep", history_rounds=(888888,), history_height=8)
    make_ret("ret_hist_btree_height9_rem_and_unrolled", history_form="tree_deep", history_rounds=(999999,), history_height=9)

    make_ret("ret_jailed_already_present", jailed=(s_main, addr20(0xA1)))
    make_ret(
        "ret_jailed_multilevel_insert",
        jailed=tuple(bytes([0x10]) + struct.pack(">I", i) + bytes(15) for i in range(1, 15)),
    )
    make_ret(
        "ret_jailed_leaf_split",
        jailed=tuple(bytes([0x10]) + struct.pack(">I", i) + bytes(15) for i in range(1, 12)),
    )

    make_ret(
        "ret_ring_wrapped_insert",
        retired=filler_retired(4, skip_signer=s_main),
        retired_form="ring",
        retired_head=2,
    )
    make_ret(
        "ret_ring_overwrite_existing",
        retired={s_main.hex(): {"round": 3, "owner": o_alt.hex()}},
        retired_form="ring",
    )
    ret_wrap_hit = filler_retired(4, skip_signer=s_main)
    ret_wrap_hit[s_main.hex()] = {"round": 2, "owner": o_alt.hex()}
    make_ret("ret_ring_wrapped_overwrite", retired=ret_wrap_hit, retired_form="ring", retired_head=3)

    make_ret("ret_ring_len63_stays_ring", retired=filler_retired(63, skip_signer=s_main), retired_form="ring")
    ret64_hit = filler_retired(63, skip_signer=s_main)
    ret64_hit[s_main.hex()] = {"round": 1, "owner": o_alt.hex()}
    make_ret("ret_ring_len64_hit_no_promote", retired=ret64_hit, retired_form="ring")
    make_ret("ret_ring_len64_miss_promotes_tree", retired=filler_retired(64, skip_signer=s_main), retired_form="ring")

    make_ret("ret_tree_len32_stays_tree_insert", retired=filler_retired(32, skip_signer=s_main), retired_form="tree")
    ret32_hit = filler_retired(31, skip_signer=s_main)
    ret32_hit[s_main.hex()] = {"round": 4, "owner": o_alt.hex()}
    make_ret("ret_tree_len32_stays_tree_overwrite", retired=ret32_hit, retired_form="tree")

    make_ret("ret_tree_len31_demotes_ring_insert", retired=filler_retired(31, skip_signer=s_main), retired_form="tree")
    ret31_hit = filler_retired(30, skip_signer=s_main)
    ret31_hit[s_main.hex()] = {"round": 6, "owner": o_alt.hex()}
    make_ret("ret_tree_len31_demotes_ring_overwrite", retired=ret31_hit, retired_form="tree")
    make_ret("ret_tree_empty_demotes_ring", retired={}, retired_form="tree")
    make_ret("ret_oncelock_cold_path", oncelock_init=1, owner=o_main, signer=s_main)

    return specs


def run_spec(image, spec, patches=None, seen=None):
    if spec["target"] == "register_validator":
        return run_register_validator_case(image, spec, patches=patches, seen=seen)
    require(spec["target"] == "retire_signer", "unknown vector target")
    return run_retire_signer_case(image, spec, patches=patches, seen=seen)


def derive_vectors(image, specs, seen=None):
    out = []
    for spec in specs:
        rec = dict(spec)
        rec["observed"] = run_spec(image, spec, patches=None, seen=seen)
        out.append(rec)
    return out


def format_jsonl(records):
    return "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in records)


# ============================================================================
# Static ELF checks, ELF mutation controls, and isolated Rust mutation controls
# ============================================================================

def check_static(image):
    for name, bounds in FDES.items():
        require(image.exact_fde(bounds[0]) == bounds, f"FDE mismatch for {name}: {bounds[0]:#x}..{bounds[1]:#x}")

    rel = image.relative()
    for slot, target in RELATIVE_SLOTS:
        require(rel.get(slot) == target, f"RELATIVE slot {slot:#x} != {target:#x}")

    # Pin "VALIDATOR_JOIN" literal and its fat-pointer record at 0x6468c70
    require(rel.get(0x6468C70) == 0x79DB22, "0x6468c70 does not relocate to 0x79db22")
    join_len = struct.unpack_from("<Q", image.blob, image.offset(0x6468C70) + 8)[0]
    require(join_len == 14, "0x6468c78 length != 14")
    join_lit = bytes(image.blob[image.offset(0x79DB22):image.offset(0x79DB22) + 14])
    require(join_lit == b"VALIDATOR_JOIN", "0x79db22 literal != b'VALIDATOR_JOIN'")

    # Pin 0x46ef710 error display arms and static texts for all 5 error tags
    for tag, expected_arm, text_va, expected_text in ERROR_DISPLAY_TEXTS:
        disp = struct.unpack_from("<i", image.blob, image.offset(ERROR_DISPLAY_TABLE + 4 * tag))[0]
        arm = ERROR_DISPLAY_TABLE + disp
        require(arm == expected_arm, f"error table tag {tag:#x} arm != {expected_arm:#x}")
        actual = bytes(image.blob[image.offset(text_va):image.offset(text_va) + len(expected_text)])
        require(actual == expected_text, f"error display text for tag {tag:#x} mismatch")

    # Decode both primary functions linearly and verify exact original bytes at every ELF mutant site
    decoded = {}
    for key in ("register_validator", "retire_signer", "l1map_val_entry"):
        rows = decode_range(image, *FDES[key])
        decoded[key] = rows

    for mname, va, orig_b, new_b, _ in ELF_MUTANTS:
        actual_b = image.blob[image.offset(va)]
        require(actual_b == orig_b, f"ELF mutant {mname} original byte at {va:#x} != {orig_b:#x}")
        require(orig_b != new_b, f"ELF mutant {mname} is a no-op")

    return len(decoded["register_validator"]), len(decoded["retire_signer"])


def run_elf_mutants(image, baseline_by_name):
    results = []
    for mname, va, orig_b, new_b, witnesses in ELF_MUTANTS:
        changed = 0
        for wname in witnesses:
            base_rec = baseline_by_name[wname]
            try:
                got = run_spec(image, base_rec, patches={va: new_b}, seen=None)
            except (Halt, ValueError):
                got = {"halted": True}
            if got != base_rec["observed"]:
                changed += 1
        require(changed > 0, f"ELF mutant {mname} at {va:#x} left all witnesses unchanged")
        results.append((mname, va, orig_b, new_b, changed, len(witnesses)))
    return results


def run_rust_mutants():
    results = []
    with tempfile.TemporaryDirectory(prefix="re008_regval_mut_") as td:
        tmp = pathlib.Path(td)
        crate_copy = tmp / "node115-staking"
        target_dir = tmp / "target"
        shutil.copytree(
            CRATE_DIR,
            crate_copy,
            ignore=shutil.ignore_patterns("target"),
        )
        # Rewrite relative path deps `../node115-*` to absolute paths inside ROOT/src
        cargo_toml = crate_copy / "Cargo.toml"
        text = cargo_toml.read_text(encoding="utf-8")
        text = text.replace('path = "../', f'path = "{(ROOT / "src").as_posix()}/')
        cargo_toml.write_text(text, encoding="utf-8")

        # Rewrite include_str! path in register_validator_emulation_115.rs to absolute vectors.jsonl
        test_file = crate_copy / "tests" / "register_validator_emulation_115.rs"
        t_text = test_file.read_text(encoding="utf-8")
        old_inc = '"../../../research/work-items/RE-008-i3928-register-validator-emulation-115/vectors.jsonl"'
        require(old_inc in t_text, "expected vectors.jsonl path in register_validator_emulation_115.rs")
        t_text = t_text.replace(old_inc, f'"{VECTORS_PATH.as_posix()}"')
        test_file.write_text(t_text, encoding="utf-8")

        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(target_dir)
        cmd = [
            "cargo", "test", "--offline", "--locked",
            "--manifest-path", str(cargo_toml),
            "--test", "register_validator_emulation_115",
        ]
        # Baseline clean run in isolated copy must pass
        base_proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
        require(
            base_proc.returncode == 0 and "test result: ok." in base_proc.stdout,
            "isolated baseline Rust test failed:\n" + base_proc.stdout + base_proc.stderr,
        )

        for mname, rel_path, old_src, new_src in RUST_MUTANTS:
            target_file = crate_copy / rel_path
            orig = target_file.read_text(encoding="utf-8")
            require(orig.count(old_src) == 1, f"Rust mutant {mname}: target snippet must appear exactly once")
            target_file.write_text(orig.replace(old_src, new_src, 1), encoding="utf-8")
            try:
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
                combined = proc.stdout + proc.stderr
                require(
                    proc.returncode == 101 and "test result: FAILED." in combined,
                    f"Rust mutant {mname} was not killed (rc={proc.returncode})",
                )
                results.append((mname, rel_path, proc.returncode))
            finally:
                target_file.write_text(orig, encoding="utf-8")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Verify ELF facts, vectors.jsonl, ELF mutants, and Rust mutants")
    mode.add_argument("--write", action="store_true", help="Regenerate vectors.jsonl from #115 ELF emulation")
    args = parser.parse_args()

    image = load_image()
    reg_insns, ret_insns = check_static(image)
    specs = build_vector_specs()
    seen = set()
    records = derive_vectors(image, specs, seen=seen)
    jsonl = format_jsonl(records)

    if args.write:
        VECTORS_PATH.write_text(jsonl, encoding="utf-8")
        print(f"wrote {len(records)} vectors to {VECTORS_PATH.name}")
        return 0

    require(VECTORS_PATH.is_file(), "vectors.jsonl is missing")
    require(VECTORS_PATH.read_text(encoding="utf-8") == jsonl, "vectors.jsonl differs from #115 emulation output")

    reg_recs = [r for r in records if r["target"] == "register_validator"]
    ret_recs = [r for r in records if r["target"] == "retire_signer"]
    reg_statuses = {}
    for r in reg_recs:
        s = r["observed"]["status"]
        reg_statuses[s] = reg_statuses.get(s, 0) + 1

    seen_reg = sum(1 for va in seen if FDES["register_validator"][0] <= va < FDES["register_validator"][1])
    seen_ret = sum(1 for va in seen if FDES["retire_signer"][0] <= va < FDES["retire_signer"][1])
    entered = [name for name, (s, e) in sorted(FDES.items()) if any(s <= va < e for va in seen)]

    print(f"target {SHA256}")
    print(f"fdes verified {len(FDES)}/{len(FDES)}; relative slots {len(RELATIVE_SLOTS)}/{len(RELATIVE_SLOTS)}; error texts {len(ERROR_DISPLAY_TEXTS)}/{len(ERROR_DISPLAY_TEXTS)}")
    print(f"vectors {len(records)} (register_validator {len(reg_recs)}, retire_signer {len(ret_recs)})")
    print("register_validator statuses " + ", ".join(f"{k} x{v}" for k, v in sorted(reg_statuses.items())))
    print(f"0x36c8a10 instructions executed {seen_reg}/{reg_insns}; 0x3c36ba0 instructions executed {seen_ret}/{ret_insns}")
    print(f"real #115 FDEs entered {len(entered)}/{len(FDES)}")

    by_name = {r["name"]: r for r in records}
    elf_res = run_elf_mutants(image, by_name)
    for mname, va, ob, nb, ch, tot in elf_res:
        print(f"elf_mutant  {mname:<34s} {va:#x} {ob:#04x}->{nb:#04x}: {ch}/{tot} witnesses flipped")
    print(f"elf_mutants detected {len(elf_res)}/{len(ELF_MUTANTS)}")

    rust_res = run_rust_mutants()
    for mname, rel_path, rc in rust_res:
        print(f"rust_mutant {mname:<38s} {rel_path}: rc={rc} FAILED")
    print(f"rust_mutants killed {len(rust_res)}/{len(RUST_MUTANTS)}")
    print("vectors.jsonl matches")
    return 0


if __name__ == "__main__":
    sys.exit(main())
