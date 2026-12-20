//! Root slot 31 `hyper_evm` at Exchange +0x1108: descriptor 0x64a8520
//! (`0x26d8` bytes, drop 0x5635bb0), constructor 0x566fe80
//! (`[0x566fe80, 0x566ff1c)`, 15 children), visitor 0x566ff20
//! (`[0x566ff20, 0x5670341)`), packet RE-009-i11359-compact-hyper-evm.
//!
//! Covers all 15 children under `#115` including both cached and lazy
//! `OnceLock` slow-hash paths:
//! - `[0]` (+0x0000, `0x1b40` B, 0x5209100): `[0.0]` 0x4d3e890 (`Some` tag 1
//!   wrapping three inline `0x810`-byte LtHash accumulators at +0xf8, +0xa00,
//!   +0x1308 -> 0x39168d0 -> 0x3714d60 -> 0x3716040), `[0.1]` +0x1b20
//!   ring-or-tree map `B256 -> B256` (0x4da08e0, iterator 0x513ee80).
//! - `[1]` (+0x1b40, `0x378` B, 0x4305850): `SealedHeader` hash. When the
//!   `once_cell` state word at `+0x300` equals `2` (`COMPLETE`), appends the 32
//!   cached bytes at `+0x309..+0x329`. When it equals `0` (`INCOMPLETE`),
//!   computes `#115` `Header::hash_slow` (`0x43ccd70 -> 0x5baafe0 -> 0x43ccdc0
//!   -> 0x1426dc0 -> 0x1427910` + Keccak-256 `0x633a380`/`0x633a460`) across
//!   all 15 required and 8 optional header fields. Any other state (`1`, `3`,
//!   `>= 4`) returns `None`.
//! - `[2]` (+0x1ec8) & `[3]` (+0x2278) (`0x3b0` B each, 0x43ca260, 3 lanes):
//!   `[0]` +0x378 (0x4305710: `Address -> Vec<0x160B>` map 0x3c53740/0x37c3960
//!   with `(Time, 5-arm Tx 0x43087c0/0x3ef3bd0)` rows — cached when `OnceLock`
//!   state `== 0`, lazy `Tx::hash_slow` across Legacy/EIP-2930/EIP-1559/
//!   EIP-4844/EIP-7702 when `state == 3`, `None` otherwise — plus qword +0x20),
//!   `[1]` +0x3a0 (0x46f4560: qword +0x08 then qword +0x00), `[2]` +0x000
//!   (0x45141f0: niche `Option<SealedHeader>`, dword tag 2 is `None`, `0`/`1`
//!   is `Some` via 0x4305850).
//! - `[4, 7, 10, 14]` (+0x26d0..+0x26d3, 0x1419d40): four bool bytes.
//! - `[5]` (+0x2628, 0x5aba2a0): `Vec<(B256, Address)>` (stride `0x38`, 0x37c2a20).
//! - `[6]` (+0x2640, 0x5aba4c0) & `[12]` (+0x2658, 0x57b9c00): `Vec` and
//!   `VecDeque` of `0xc0`-byte records (0x37bed40, 6 lanes including
//!   `Option<0x58B>` 0x4514b70 -> 0x44fe2f0 and raw `Bytes` 0x141bed0).
//! - `[8]` (+0x2698, 0x53306b0): `BTreeSet<(u8, u64)>` (0x586a0b0).
//! - `[9]` (+0x2678, 0x4da2e60): `Address -> qword-and-unit` map (iterator
//!   0x5133940, same layout as root slot 49).
//! - `[11]` (+0x26b0, 0x141b7c0): 32-byte raw leaf.
//! - `[13]` (+0x1eb8, 0x4d3ebe0): `Option<u64>` (same visitor as root slot 13).
use super::locus_ftr::{Allocs, Map, Sink, at, branch, map, word};
use evm::keccak256;
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use node115_rmp_ring_slices::ring_slices;
use std::collections::BTreeSet;

/// Root slot index and compact Exchange offset (`abci_hash_slots_115` slot 31).
const SLOT: u64 = 31;
const HYPER_EVM: usize = 0x1108;
const HYPER_EVM_LEN: usize = 0x26d8;

/// Top-level 15 child offsets inside `hyper_evm` (visitor 0x566ff20).
const STATE: usize = 0x0;
const STATE_LEN: usize = 0x1b40;
const LATEST_BLOCK: usize = 0x1b40;
const QUEUES: [(u64, usize); 2] = [(2, 0x1ec8), (3, 0x2278)];
const BOOLS: [(u64, usize); 4] = [(4, 0x26d0), (7, 0x26d1), (10, 0x26d2), (14, 0x26d3)];
const PAIR_VEC: usize = 0x2628;
const EVENT_VEC: usize = 0x2640;
const PAIR_SET: usize = 0x2698;
const WEI_MAP_OFF: usize = 0x2678;
const HASH32: usize = 0x26b0;
const EVENT_DEQUE: usize = 0x2658;
const OPT_WORD: usize = 0x1eb8;

/// `[0]` state (0x5209100): three `0x810`-byte LtHash records + `B256 -> B256` map.
const LTHASH_OFFSETS: [usize; 3] = [0xf8, 0xa00, 0x1308];
const LTHASH_LEN: usize = 0x810;
const LTHASH_ARRAY_LEN: usize = 0x800;
const STATE_MAP_OFF: usize = 0x1b20;
const STATE_HASH_MAP: Map = Map {
    stride: 0x40,
    key: 32,
    offset: 0x20,
    slots: (0x2c0, 0x0, 0x160, 0x20, 0x2ca, 0x2d0),
};

/// `[1]` / `[2.2]` / `[3.2]` `SealedHeader` (0x4305850 / 0x45141f0 / 0x1426dc0 / 0x1427910).
const SEALED_HEADER_LEN: usize = 0x378;
const HEADER_LEN: usize = 0x300;
const SEALED_STATE_OFF: usize = 0x300;
const SEALED_STATE_UNINIT: u64 = 0;
const SEALED_STATE_READY: u64 = 2;
const SEALED_HASH_OFF: usize = 0x309;
const SEALED_OPT_NONE_TAG: u32 = 2;

/// `Header` (`0x300` B) field offsets verified in `#115` `0x14268e0` and `0x1427910`.
const HDR_BASE_FEE: usize = 0x000;
const HDR_BLOB_GAS_USED: usize = 0x010;
const HDR_EXCESS_BLOB_GAS: usize = 0x020;
const HDR_SLOT_NUMBER: usize = 0x030;
const HDR_EXTRA_DATA_PTR: usize = 0x048;
const HDR_EXTRA_DATA_LEN: usize = 0x050;
const HDR_PARENT_HASH: usize = 0x060;
const HDR_OMMERS_HASH: usize = 0x080;
const HDR_STATE_ROOT: usize = 0x0a0;
const HDR_TRANSACTIONS_ROOT: usize = 0x0c0;
const HDR_RECEIPTS_ROOT: usize = 0x0e0;
const HDR_LOGS_BLOOM: usize = 0x100;
const HDR_DIFFICULTY: usize = 0x200;
const HDR_NUMBER: usize = 0x220;
const HDR_GAS_LIMIT: usize = 0x228;
const HDR_GAS_USED: usize = 0x230;
const HDR_TIMESTAMP: usize = 0x238;
const HDR_MIX_HASH: usize = 0x240;
const HDR_NONCE: usize = 0x260;
const HDR_BENEFICIARY: usize = 0x268;
const HDR_WITHDRAWALS_ROOT: usize = 0x27c;
const HDR_PARENT_BEACON_ROOT: usize = 0x29d;
const HDR_REQUESTS_HASH: usize = 0x2be;
const HDR_BAL_HASH: usize = 0x2df;

/// `[2]` / `[3]` block queues (0x43ca260, `0x3b0` B).
const QUEUE_LEN: usize = 0x3b0;
const QUEUE_TX_GROUP: usize = 0x378;
const QUEUE_PAIR: usize = 0x3a0;
const TX_MAP: Map = Map {
    stride: 0x30,
    key: 20,
    offset: 0x18,
    slots: (0x0, 0x110, 0x8, 0x18, 0x1ee, 0x1f0),
};
const TX_ROW_STRIDE: usize = 0x160;
const TX_ENUM_OFF: usize = 0x10;
const TX_ENUM_LEN: usize = 0x150;
const TX_PAYLOAD_OFF: usize = 0x10;
/// `0x3ef3bd0` jump table `0x7bec2c` (tags `0..=4`): 32B hash at `+off`,
/// `std::sync::OnceLock` futex u32 state at `+off + 0x20` (`0` = `COMPLETE`,
/// `3` = `INCOMPLETE`; `1` `RUNNING`, `2` `POISONED`, `>= 4` rejected).
const TX_CACHE_OFFSETS: [usize; 5] = [0xe8, 0xf8, 0x108, 0x128, 0x118];
const TX_STATE_READY: u32 = 0;
const TX_STATE_UNINIT: u32 = 3;
/// Signature (`r: U256`, `s: U256`, `y_parity: bool`) offsets inside tx payload (`+0x10`).
const TX_SIG_OFFSETS: [usize; 5] = [0x90, 0xa0, 0xb0, 0xd0, 0xc0];
/// EIP-2718 typed-envelope prefix bytes (tags `0..=4`).
const TX_TYPE_PREFIXES: [Option<u8>; 5] = [None, Some(1), Some(2), Some(3), Some(4)];

/// `AccessListItem` (`0x30` B) and EIP-7702 `SignedAuthorization` (`0x88` B) layouts.
const ACCESS_LIST_ITEM_STRIDE: usize = 0x30;
const ACCESS_LIST_KEYS_PTR: usize = 0x08;
const ACCESS_LIST_KEYS_LEN: usize = 0x10;
const ACCESS_LIST_ADDR_OFF: usize = 0x18;
const AUTH_ITEM_STRIDE: usize = 0x88;
const AUTH_CHAIN_ID_OFF: usize = 0x00;
const AUTH_NONCE_OFF: usize = 0x20;
const AUTH_ADDR_OFF: usize = 0x28;
const AUTH_R_OFF: usize = 0x40;
const AUTH_S_OFF: usize = 0x60;
const AUTH_Y_PARITY_OFF: usize = 0x80;
const AUTH_Y_PARITY_LIMIT: u64 = 0x100;

/// `[5]` `Vec<(B256, Address)>` (0x5aba2a0 / 0x37c2a20).
const PAIR_VEC_STRIDE: usize = 0x38;

/// `[6]` `Vec<0xc0B>` (0x5aba4c0) & `[12]` `VecDeque<0xc0B>` (0x57b9c00).
const EVENT_STRIDE: usize = 0xc0;
const EVENT_OPT_OFF: usize = 0x28;
const EVENT_OPT_LEN: usize = 0x58;

/// `[8]` `BTreeSet<(u8, u64)>` (0x53306b0 / 0x586a0b0).
const PAIR_SET_KEY_STRIDE: usize = 0x10;
const PAIR_SET_PARENT: usize = 0xb0;
const PAIR_SET_PARENT_IDX: usize = 0xb8;
const PAIR_SET_LEN: usize = 0xba;
const PAIR_SET_EDGES: usize = 0xc0;

/// `[9]` `Address -> qword-and-unit` map (0x4da2e60, iterator 0x5133940).
const WEI_MAP: Map = Map {
    stride: 0x20,
    key: 20,
    offset: 0x18,
    slots: (0x0, 0x60, 0x8, 0x8, 0x13e, 0x140),
};

const VEC_PTR: usize = 0x8;
const VEC_LEN: usize = 0x10;

fn flag(sink: &mut Sink, path: &[u64], byte: u8) -> Option<()> {
    if byte > 1 {
        return None;
    }
    sink.put(path, &[byte]);
    Some(())
}

fn u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn u128_le(bytes: &[u8], off: usize) -> u128 {
    u128::from_le_bytes(bytes[off..off + 16].try_into().unwrap())
}

/// Read a borrowed heap slice (`ptr` + `len` elements of `stride` bytes).
/// Empty slices return `&[]` without dereferencing `ptr`.
fn alloc_slice<'a>(
    ptr: u64,
    len: u64,
    stride: usize,
    allocations: Allocs<'a>,
) -> Option<&'a [u8]> {
    let count = usize::try_from(len).ok()?;
    if count == 0 {
        return Some(&[]);
    }
    if ptr == 0 {
        return None;
    }
    let byte_len = count.checked_mul(stride)?;
    allocations.get(&ptr)?.get(..byte_len)
}

fn rlp_put_len(out: &mut Vec<u8>, short_base: u8, long_base: u8, len: usize) {
    if len < 56 {
        out.push(short_base + len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let start = be.iter().position(|&b| b != 0).unwrap_or(7);
        let len_bytes = &be[start..];
        out.push(long_base + len_bytes.len() as u8);
        out.extend_from_slice(len_bytes);
    }
}

fn rlp_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        out.push(bytes[0]);
    } else {
        rlp_put_len(out, 0x80, 0xb7, bytes.len());
        out.extend_from_slice(bytes);
    }
}

fn rlp_be_uint(out: &mut Vec<u8>, be: &[u8]) {
    let Some(start) = be.iter().position(|&b| b != 0) else {
        out.push(0x80);
        return;
    };
    let trimmed = &be[start..];
    if trimmed.len() == 1 && trimmed[0] < 0x80 {
        out.push(trimmed[0]);
    } else {
        out.push(0x80 + trimmed.len() as u8);
        out.extend_from_slice(trimmed);
    }
}

fn rlp_u64(out: &mut Vec<u8>, value: u64) {
    rlp_be_uint(out, &value.to_be_bytes());
}

fn rlp_u128(out: &mut Vec<u8>, value: u128) {
    rlp_be_uint(out, &value.to_be_bytes());
}

/// Encode a 256-bit unsigned integer stored as 4 little-endian `u64` limbs
/// (`0x14275e0` / `0x144f4e0` / `0x143c430`).
fn rlp_u256_le(out: &mut Vec<u8>, limbs_le: &[u8]) {
    let mut be = [0u8; 32];
    for (i, dst) in be.iter_mut().enumerate() {
        *dst = limbs_le[31 - i];
    }
    rlp_be_uint(out, &be);
}

fn rlp_list_wrap(prefix: Option<u8>, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    if let Some(byte) = prefix {
        out.push(byte);
    }
    rlp_put_len(&mut out, 0xc0, 0xf7, payload.len());
    out.extend_from_slice(payload);
    out
}

fn rlp_tx_kind(out: &mut Vec<u8>, payload: &[u8], off: usize) -> Option<()> {
    match payload[off] {
        0 => {
            out.push(0x80);
            Some(())
        }
        1 => {
            rlp_bytes(out, &payload[off + 1..off + 21]);
            Some(())
        }
        _ => None,
    }
}

/// Encode `Vec<AccessListItem>` (`0x30`-byte stride: `+0x08` keys ptr, `+0x10`
/// keys len, `+0x18` 20B address) matching `#115` `0x142faa0`/`0x142d420`/
/// `0x142aee0`/`0x1428460`.
fn rlp_access_list(
    out: &mut Vec<u8>,
    ptr: u64,
    len: u64,
    allocations: Allocs<'_>,
) -> Option<()> {
    let raw_items = alloc_slice(ptr, len, ACCESS_LIST_ITEM_STRIDE, allocations)?;
    let mut list_body = Vec::new();
    for item in raw_items.chunks_exact(ACCESS_LIST_ITEM_STRIDE) {
        let raw_keys = alloc_slice(
            word(item, ACCESS_LIST_KEYS_PTR),
            word(item, ACCESS_LIST_KEYS_LEN),
            32,
            allocations,
        )?;
        let mut keys_body = Vec::with_capacity(raw_keys.len() + raw_keys.len() / 32);
        for key in raw_keys.chunks_exact(32) {
            rlp_bytes(&mut keys_body, key);
        }
        let mut item_body = Vec::with_capacity(21 + keys_body.len() + 9);
        rlp_bytes(&mut item_body, &item[ACCESS_LIST_ADDR_OFF..ACCESS_LIST_ADDR_OFF + 20]);
        rlp_put_len(&mut item_body, 0xc0, 0xf7, keys_body.len());
        item_body.extend_from_slice(&keys_body);

        rlp_put_len(&mut list_body, 0xc0, 0xf7, item_body.len());
        list_body.extend_from_slice(&item_body);
    }
    rlp_put_len(out, 0xc0, 0xf7, list_body.len());
    out.extend_from_slice(&list_body);
    Some(())
}

/// Encode EIP-7702 `Vec<SignedAuthorization>` (`0x88`-byte stride, `#115`
/// `0x143b2e0` / `0x143cf80`).
fn rlp_authorization_list(
    out: &mut Vec<u8>,
    ptr: u64,
    len: u64,
    allocations: Allocs<'_>,
) -> Option<()> {
    let raw_auths = alloc_slice(ptr, len, AUTH_ITEM_STRIDE, allocations)?;
    let mut list_body = Vec::new();
    for auth in raw_auths.chunks_exact(AUTH_ITEM_STRIDE) {
        let y_parity = word(auth, AUTH_Y_PARITY_OFF);
        if y_parity >= AUTH_Y_PARITY_LIMIT {
            return None;
        }
        let mut item_body = Vec::with_capacity(140);
        rlp_u256_le(&mut item_body, &auth[AUTH_CHAIN_ID_OFF..AUTH_CHAIN_ID_OFF + 32]);
        rlp_bytes(&mut item_body, &auth[AUTH_ADDR_OFF..AUTH_ADDR_OFF + 20]);
        rlp_u64(&mut item_body, word(auth, AUTH_NONCE_OFF));
        rlp_u64(&mut item_body, y_parity);
        rlp_u256_le(&mut item_body, &auth[AUTH_R_OFF..AUTH_R_OFF + 32]);
        rlp_u256_le(&mut item_body, &auth[AUTH_S_OFF..AUTH_S_OFF + 32]);

        rlp_put_len(&mut list_body, 0xc0, 0xf7, item_body.len());
        list_body.extend_from_slice(&item_body);
    }
    rlp_put_len(out, 0xc0, 0xf7, list_body.len());
    out.extend_from_slice(&list_body);
    Some(())
}

/// `#115` `Header::hash_slow` (`0x1426dc0 -> 0x1427910` + Keccak-256
/// `0x633a380`/`0x633a460`): encodes all 15 required fields and up to 8
/// optional fields (`base_fee_per_gas`, `withdrawals_root`, `blob_gas_used`,
/// `excess_blob_gas`, `parent_beacon_block_root`, `requests_hash`,
/// `block_access_list_hash`, `slot_number`) in exact binary order.
fn header_hash_slow(h: &[u8], allocations: Allocs<'_>) -> Option<[u8; 32]> {
    let extra = alloc_slice(
        word(h, HDR_EXTRA_DATA_PTR),
        word(h, HDR_EXTRA_DATA_LEN),
        1,
        allocations,
    )?;

    let mut payload = Vec::with_capacity(640 + extra.len());
    rlp_bytes(&mut payload, &h[HDR_PARENT_HASH..HDR_PARENT_HASH + 32]);
    rlp_bytes(&mut payload, &h[HDR_OMMERS_HASH..HDR_OMMERS_HASH + 32]);
    rlp_bytes(&mut payload, &h[HDR_BENEFICIARY..HDR_BENEFICIARY + 20]);
    rlp_bytes(&mut payload, &h[HDR_STATE_ROOT..HDR_STATE_ROOT + 32]);
    rlp_bytes(&mut payload, &h[HDR_TRANSACTIONS_ROOT..HDR_TRANSACTIONS_ROOT + 32]);
    rlp_bytes(&mut payload, &h[HDR_RECEIPTS_ROOT..HDR_RECEIPTS_ROOT + 32]);
    rlp_bytes(&mut payload, &h[HDR_LOGS_BLOOM..HDR_LOGS_BLOOM + 256]);
    rlp_u256_le(&mut payload, &h[HDR_DIFFICULTY..HDR_DIFFICULTY + 32]);
    rlp_u64(&mut payload, word(h, HDR_NUMBER));
    rlp_u64(&mut payload, word(h, HDR_GAS_LIMIT));
    rlp_u64(&mut payload, word(h, HDR_GAS_USED));
    rlp_u64(&mut payload, word(h, HDR_TIMESTAMP));
    rlp_bytes(&mut payload, extra);
    rlp_bytes(&mut payload, &h[HDR_MIX_HASH..HDR_MIX_HASH + 32]);
    rlp_bytes(&mut payload, &h[HDR_NONCE..HDR_NONCE + 8]);

    let opt_u64 = |out: &mut Vec<u8>, off: usize| -> Option<()> {
        match u32_le(h, off) {
            0 => Some(()),
            1 => {
                rlp_u64(out, word(h, off + 8));
                Some(())
            }
            _ => None,
        }
    };
    let opt_b256 = |out: &mut Vec<u8>, off: usize| -> Option<()> {
        match h[off] {
            0 => Some(()),
            1 => {
                rlp_bytes(out, &h[off + 1..off + 33]);
                Some(())
            }
            _ => None,
        }
    };

    opt_u64(&mut payload, HDR_BASE_FEE)?;
    opt_b256(&mut payload, HDR_WITHDRAWALS_ROOT)?;
    opt_u64(&mut payload, HDR_BLOB_GAS_USED)?;
    opt_u64(&mut payload, HDR_EXCESS_BLOB_GAS)?;
    opt_b256(&mut payload, HDR_PARENT_BEACON_ROOT)?;
    opt_b256(&mut payload, HDR_REQUESTS_HASH)?;
    opt_b256(&mut payload, HDR_BAL_HASH)?;
    opt_u64(&mut payload, HDR_SLOT_NUMBER)?;

    let encoded = rlp_list_wrap(None, &payload);
    Some(keccak256(&encoded))
}

/// `#115` 5-arm `Tx::hash_slow` (`0x14326a0`, `0x432a100`, `0x4329d90`,
/// `0x43296b0`, `0x4329a20`): encodes EIP-2718 prefix (typed arms `1..=4`),
/// variant fields, and signature `(v/y_parity, r, s)`, then hashes with
/// Keccak-256.
fn tx_hash_slow(tag: usize, p: &[u8], allocations: Allocs<'_>) -> Option<[u8; 32]> {
    let sig_off = *TX_SIG_OFFSETS.get(tag)?;
    let prefix = *TX_TYPE_PREFIXES.get(tag)?;
    let y_parity = p[sig_off + 0x40];
    if y_parity > 1 {
        return None;
    }
    let sig_r = &p[sig_off..sig_off + 0x20];
    let sig_s = &p[sig_off + 0x20..sig_off + 0x40];

    let mut payload = Vec::with_capacity(256);
    match tag {
        // Legacy (`0x14326a0` -> `0x14323d0` -> `0x1432060`).
        0 => {
            let input = alloc_slice(word(p, 0x18), word(p, 0x20), 1, allocations)?;
            rlp_u64(&mut payload, word(p, 0x60)); // nonce
            rlp_u128(&mut payload, u128_le(p, 0x30)); // gas_price
            rlp_u64(&mut payload, word(p, 0x68)); // gas_limit
            rlp_tx_kind(&mut payload, p, 0x70)?; // to
            rlp_u256_le(&mut payload, &p[0x40..0x60]); // value
            rlp_bytes(&mut payload, input); // input
            match u32_le(p, 0x00) {
                0 => rlp_u64(&mut payload, 27 + u64::from(y_parity)),
                1 => {
                    let v = u128::from(word(p, 0x08)) * 2 + 35 + u128::from(y_parity);
                    rlp_u128(&mut payload, v);
                }
                _ => return None,
            }
            rlp_u256_le(&mut payload, sig_r);
            rlp_u256_le(&mut payload, sig_s);
        }
        // EIP-2930 (`0x432a100` -> `0x43290b0` -> `0x142faa0`).
        1 => {
            let input = alloc_slice(word(p, 0x28), word(p, 0x30), 1, allocations)?;
            rlp_u64(&mut payload, word(p, 0x50)); // chain_id
            rlp_u64(&mut payload, word(p, 0x58)); // nonce
            rlp_u128(&mut payload, u128_le(p, 0x40)); // gas_price
            rlp_u64(&mut payload, word(p, 0x60)); // gas_limit
            rlp_tx_kind(&mut payload, p, 0x80)?; // to
            rlp_u256_le(&mut payload, &p[0x00..0x20]); // value
            rlp_bytes(&mut payload, input); // input
            rlp_access_list(&mut payload, word(p, 0x70), word(p, 0x78), allocations)?;
            rlp_u64(&mut payload, u64::from(y_parity));
            rlp_u256_le(&mut payload, sig_r);
            rlp_u256_le(&mut payload, sig_s);
        }
        // EIP-1559 (`0x4329d90` -> `0x43294b0` -> `0x142d420`).
        2 => {
            let input = alloc_slice(word(p, 0x28), word(p, 0x30), 1, allocations)?;
            rlp_u64(&mut payload, word(p, 0x60)); // chain_id
            rlp_u64(&mut payload, word(p, 0x68)); // nonce
            rlp_u128(&mut payload, u128_le(p, 0x50)); // max_priority_fee_per_gas
            rlp_u128(&mut payload, u128_le(p, 0x40)); // max_fee_per_gas
            rlp_u64(&mut payload, word(p, 0x70)); // gas_limit
            rlp_tx_kind(&mut payload, p, 0x90)?; // to
            rlp_u256_le(&mut payload, &p[0x00..0x20]); // value
            rlp_bytes(&mut payload, input); // input
            rlp_access_list(&mut payload, word(p, 0x80), word(p, 0x88), allocations)?;
            rlp_u64(&mut payload, u64::from(y_parity));
            rlp_u256_le(&mut payload, sig_r);
            rlp_u256_le(&mut payload, sig_s);
        }
        // EIP-4844 (`0x43296b0` -> `0x432a470` -> `0x142aee0`).
        3 => {
            let input = alloc_slice(word(p, 0x28), word(p, 0x30), 1, allocations)?;
            let blobs = alloc_slice(word(p, 0xa8), word(p, 0xb0), 32, allocations)?;
            rlp_u64(&mut payload, word(p, 0x70)); // chain_id
            rlp_u64(&mut payload, word(p, 0x78)); // nonce
            rlp_u128(&mut payload, u128_le(p, 0x50)); // max_priority_fee_per_gas
            rlp_u128(&mut payload, u128_le(p, 0x40)); // max_fee_per_gas
            rlp_u64(&mut payload, word(p, 0x80)); // gas_limit
            rlp_bytes(&mut payload, &p[0xb8..0xcc]); // to (Address)
            rlp_u256_le(&mut payload, &p[0x00..0x20]); // value
            rlp_bytes(&mut payload, input); // input
            rlp_access_list(&mut payload, word(p, 0x90), word(p, 0x98), allocations)?;
            rlp_u128(&mut payload, u128_le(p, 0x60)); // max_fee_per_blob_gas
            let mut blobs_body = Vec::with_capacity(blobs.len() + blobs.len() / 32);
            for b in blobs.chunks_exact(32) {
                rlp_bytes(&mut blobs_body, b);
            }
            rlp_put_len(&mut payload, 0xc0, 0xf7, blobs_body.len());
            payload.extend_from_slice(&blobs_body);
            rlp_u64(&mut payload, u64::from(y_parity));
            rlp_u256_le(&mut payload, sig_r);
            rlp_u256_le(&mut payload, sig_s);
        }
        // EIP-7702 (`0x4329a20` -> `0x43292b0` -> `0x1428460` -> `0x143cf80`).
        4 => {
            let input = alloc_slice(word(p, 0x28), word(p, 0x30), 1, allocations)?;
            rlp_u64(&mut payload, word(p, 0x60)); // chain_id
            rlp_u64(&mut payload, word(p, 0x68)); // nonce
            rlp_u128(&mut payload, u128_le(p, 0x50)); // max_priority_fee_per_gas
            rlp_u128(&mut payload, u128_le(p, 0x40)); // max_fee_per_gas
            rlp_u64(&mut payload, word(p, 0x70)); // gas_limit
            rlp_bytes(&mut payload, &p[0xa8..0xbc]); // to (Address)
            rlp_u256_le(&mut payload, &p[0x00..0x20]); // value
            rlp_bytes(&mut payload, input); // input
            rlp_access_list(&mut payload, word(p, 0x80), word(p, 0x88), allocations)?;
            rlp_authorization_list(&mut payload, word(p, 0x98), word(p, 0xa0), allocations)?;
            rlp_u64(&mut payload, u64::from(y_parity));
            rlp_u256_le(&mut payload, sig_r);
            rlp_u256_le(&mut payload, sig_s);
        }
        _ => return None,
    }

    let encoded = rlp_list_wrap(prefix, &payload);
    Some(keccak256(&encoded))
}

/// `0x4305850` / `0x43ccd70`: 32-byte `SealedHeader` hash. Uses the cached
/// hash at `+0x309..+0x329` when `once_cell` state word at `+0x300 == 2`
/// (`COMPLETE`), computes `Header::hash_slow` when `+0x300 == 0`
/// (`INCOMPLETE`), and rejects any non-quiescent/corrupt state (`1`, `3`, `>= 4`).
fn sealed_header(
    sink: &mut Sink,
    path: &[u64],
    header: &[u8],
    allocations: Allocs<'_>,
) -> Option<()> {
    match word(header, SEALED_STATE_OFF) {
        SEALED_STATE_READY => {
            sink.put(path, &header[SEALED_HASH_OFF..SEALED_HASH_OFF + 32]);
            Some(())
        }
        SEALED_STATE_UNINIT => {
            let hash = header_hash_slow(&header[..HEADER_LEN], allocations)?;
            sink.put(path, &hash);
            Some(())
        }
        _ => None,
    }
}

/// `0x43087c0` -> `0x3ef3bd0` (table `0x7bec2c`): 5-arm transaction hash.
/// Uses the cached 32-byte hash when `OnceLock` state dword `== 0` (`COMPLETE`),
/// computes `Tx::hash_slow` when state `== 3` (`INCOMPLETE`), and rejects any
/// other state (`1` `RUNNING`, `2` `POISONED`, `>= 4` `QUEUED`/corrupt).
fn tx_hash(sink: &mut Sink, path: &[u64], tx: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let tag = usize::try_from(word(tx, 0)).ok()?;
    let cache = *TX_CACHE_OFFSETS.get(tag)?;
    match u32_le(tx, cache + 0x20) {
        TX_STATE_READY => {
            sink.put(path, &tx[cache..cache + 0x20]);
            Some(())
        }
        TX_STATE_UNINIT => {
            let hash = tx_hash_slow(tag, &tx[TX_PAYLOAD_OFF..], allocations)?;
            sink.put(path, &hash);
            Some(())
        }
        _ => None,
    }
}

/// `0x5209100`: child 0 wraps three `0x810`-byte LtHash accumulators under
/// `Some` (0x4d3e890 -> 0x39168d0 -> 0x3714d60 -> 0x3716040); child 1 is the
/// `B256 -> B256` ring-or-tree map at +0x1b20 (0x4da08e0).
fn state(sink: &mut Sink, path: &[u64], s: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let triple_opt = at(path, 0);
    let triple = at(&triple_opt, 0);
    for (i, &off) in LTHASH_OFFSETS.iter().enumerate() {
        let rec = &s[off..off + LTHASH_LEN];
        let rp = at(&triple, i as u64);
        sink.qword(&at(&rp, 0), rec, 0x800);
        sink.qword(&at(&rp, 1), rec, 0x808);
        let arr = at(&rp, 2);
        sink.put(&at(&arr, 0), &rec[..LTHASH_ARRAY_LEN]);
        sink.put(&at(&arr, 1), &(LTHASH_ARRAY_LEN as u64).to_le_bytes());
    }
    sink.put(&at(&triple_opt, 1), &1u64.to_le_bytes());

    let mp = at(path, 1);
    map(
        sink,
        &mp,
        &s[STATE_MAP_OFF..STATE_MAP_OFF + 32],
        &STATE_HASH_MAP,
        allocations,
        |s, k, v| {
            s.put(&at(&mp, 0), k);
            s.put(&at(&mp, 1), v);
            Some(())
        },
    )
}

/// Fallible vector visitor (`cap +0`, `ptr +8`, `len +0x10`): elements stream
/// into child 0, length LE64 into child 1.
fn vec_visit<'a>(
    sink: &mut Sink,
    path: &[u64],
    field: &[u8],
    stride: usize,
    allocations: Allocs<'a>,
    mut elem: impl FnMut(&mut Sink, &[u64], &'a [u8]) -> Option<()>,
) -> Option<()> {
    let len = usize::try_from(word(field, VEC_LEN)).ok()?;
    if len != 0 {
        let id = word(field, VEC_PTR);
        if id == 0 {
            return None;
        }
        let rows = allocations.get(&id)?.get(..len.checked_mul(stride)?)?;
        let elem_path = at(path, 0);
        for row in rows.chunks_exact(stride) {
            elem(sink, &elem_path, row)?;
        }
    }
    sink.put(&at(path, 1), &field[VEC_LEN..VEC_LEN + 8]);
    Some(())
}

/// `0x43ca260`: 3-lane block queue (`0x3b0` bytes).
fn block_queue(sink: &mut Sink, path: &[u64], q: &[u8], allocations: Allocs<'_>) -> Option<()> {
    // [0] +0x378 (0x4305710): map Address -> Vec<0x160B> at +0, qword at +0x20.
    let p0 = at(path, 0);
    let tx_map_path = at(&p0, 0);
    map(
        sink,
        &tx_map_path,
        &q[QUEUE_TX_GROUP..QUEUE_TX_GROUP + 32],
        &TX_MAP,
        allocations,
        |s, k, v| {
            s.put(&at(&tx_map_path, 0), k);
            vec_visit(s, &at(&tx_map_path, 1), v, TX_ROW_STRIDE, allocations, |s, r, row| {
                // 0x3d3bcc0: clock at +0, 5-arm Tx enum at +0x10.
                s.clock(&at(r, 0), row, 0);
                tx_hash(
                    s,
                    &at(r, 1),
                    &row[TX_ENUM_OFF..TX_ENUM_OFF + TX_ENUM_LEN],
                    allocations,
                )
            })
        },
    )?;
    sink.qword(&at(&p0, 1), q, QUEUE_TX_GROUP + 0x20);

    // [1] +0x3a0 (0x46f4560): qword +0x08 (0x14199b0), then qword +0x00 (0x141b3c0).
    let p1 = at(path, 1);
    sink.qword(&at(&p1, 0), q, QUEUE_PAIR + 0x8);
    sink.qword(&at(&p1, 1), q, QUEUE_PAIR);

    // [2] +0x000 (0x45141f0): niche Option<SealedHeader>, dword tag 2 is None,
    // 0/1 is Some (Header.base_fee_per_gas Option<u64> discriminant).
    let p2 = at(path, 2);
    let tag = u32_le(q, 0);
    if tag == SEALED_OPT_NONE_TAG {
        sink.put(&at(&p2, 1), &0u64.to_le_bytes());
    } else if tag <= 1 {
        sealed_header(sink, &at(&p2, 0), &q[..SEALED_HEADER_LEN], allocations)?;
        sink.put(&at(&p2, 1), &1u64.to_le_bytes());
    } else {
        return None;
    }
    Some(())
}

/// `0x141bed0` -> `0x141a8c0`: `Bytes` (`ptr` +8, `len` +0x10), writes LE64
/// length followed by the raw bytes (no UTF-8 restriction).
fn raw_bytes(sink: &mut Sink, path: &[u64], b: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let len = usize::try_from(word(b, 0x10)).ok()?;
    let data: &[u8] = if len == 0 {
        &[]
    } else {
        let id = word(b, 0x8);
        if id == 0 {
            return None;
        }
        allocations.get(&id)?.get(..len)?
    };
    sink.put(path, &b[0x10..0x18]);
    sink.put(path, data);
    Some(())
}

/// `0x37bed40`: 6-lane `0xc0`-byte event record shared by `[6]` and `[12]`.
fn event_record(sink: &mut Sink, path: &[u64], row: &[u8], allocations: Allocs<'_>) -> Option<()> {
    sink.qword(&at(path, 0), row, 0x20);
    sink.put(&at(path, 1), &row[0x80..0x80 + 20]);
    sink.put(&at(path, 2), &row[0x94..0x94 + 20]);
    sink.put(&at(path, 3), &row[..32]);
    sink.put(&at(path, 4), &row[0xa8..0xa8 + 20]);

    // [5] +0x28 (0x4514b70): Option<0x58B>, qword [rdi] == 0 is None.
    let p5 = at(path, 5);
    let opt = &row[EVENT_OPT_OFF..EVENT_OPT_OFF + EVENT_OPT_LEN];
    if word(opt, 0) == 0 {
        sink.put(&at(&p5, 1), &0u64.to_le_bytes());
    } else {
        // 0x44fe2f0: 5 lanes (+0x20 32B, +0x50 4B, +0x40 8B, +0x48 8B, +0x00 Bytes).
        let payload = at(&p5, 0);
        sink.put(&at(&payload, 0), &opt[0x20..0x40]);
        sink.put(&at(&payload, 1), &opt[0x50..0x54]);
        sink.qword(&at(&payload, 2), opt, 0x40);
        sink.qword(&at(&payload, 3), opt, 0x48);
        raw_bytes(sink, &at(&payload, 4), opt, allocations)?;
        sink.put(&at(&p5, 1), &1u64.to_le_bytes());
    }
    Some(())
}

/// `0x57b9c00`: `VecDeque<0xc0B>` (`cap +0`, `ptr +8`, `head +0x10`, `len +0x18`).
fn event_deque(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let (cap, id, head, len) = (
        word(field, 0),
        word(field, 8),
        word(field, 0x10),
        word(field, 0x18),
    );
    if len != 0 {
        if id == 0 || len > cap || head >= cap.checked_mul(2)? {
            return None;
        }
        let bytes = usize::try_from(cap).ok()?.checked_mul(EVENT_STRIDE)?;
        let buffer = allocations.get(&id)?.get(..bytes)?;
        let s = ring_slices(0, cap, head, len, EVENT_STRIDE as u64);
        let first = buffer.get(s.first_start as usize..s.first_end as usize)?;
        let second = buffer.get(s.second_start as usize..s.second_end as usize)?;
        let elem_path = at(path, 0);
        for row in first
            .chunks_exact(EVENT_STRIDE)
            .chain(second.chunks_exact(EVENT_STRIDE))
        {
            event_record(sink, &elem_path, row, allocations)?;
        }
    }
    sink.put(&at(path, 1), &field[0x18..0x20]);
    Some(())
}

/// `0x53306b0`: `BTreeSet<(u8, u64)>` (`root +0`, `height +8`, `len +0x10`).
struct PairSetWalk<'a, 's> {
    nodes: Allocs<'a>,
    visited_nodes: BTreeSet<u64>,
    seen_keys: BTreeSet<(u8, u64)>,
    count: usize,
    elem_path: Vec<u64>,
    sink: &'s mut Sink,
}

impl PairSetWalk<'_, '_> {
    fn visit(&mut self, id: u64, height: u64, parent: u64, edge: usize) -> Option<()> {
        if id == 0 || !self.visited_nodes.insert(id) {
            return None;
        }
        let bytes = *self.nodes.get(&id)?;
        bytes.get(..PAIR_SET_EDGES)?;
        let half = |off| u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap()) as usize;
        let len = half(PAIR_SET_LEN);
        if !(1..=11).contains(&len)
            || word(bytes, PAIR_SET_PARENT) != parent
            || (parent != 0 && half(PAIR_SET_PARENT_IDX) != edge)
        {
            return None;
        }
        if height > 0 {
            bytes.get(..PAIR_SET_EDGES + (len + 1) * 8)?;
        }
        for i in 0..=len {
            if height > 0 {
                let next = word(bytes, PAIR_SET_EDGES + i * 8);
                self.visit(next, height - 1, id, i)?;
            }
            if i < len {
                let off = i * PAIR_SET_KEY_STRIDE;
                let key = (bytes[off], word(bytes, off + 8));
                if self.seen_keys.len() == self.count || !self.seen_keys.insert(key) {
                    return None;
                }
                // 0x586a0b0: [0] byte at +0, [1] qword at +8 (bytes +1..+8 unread).
                self.sink.put(&at(&self.elem_path, 0), &bytes[off..off + 1]);
                self.sink.qword(&at(&self.elem_path, 1), bytes, off + 8);
            }
        }
        Some(())
    }
}

fn pair_set(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let count = usize::try_from(word(field, 0x10)).ok()?;
    if count != 0 {
        let height = word(field, 8);
        if height > u64::from(count.ilog2()) || count > allocations.len().saturating_mul(11) {
            return None;
        }
        let mut walk = PairSetWalk {
            nodes: allocations,
            visited_nodes: BTreeSet::new(),
            seen_keys: BTreeSet::new(),
            count,
            elem_path: at(path, 0),
            sink,
        };
        walk.visit(word(field, 0), height, 0, 0)?;
        if walk.seen_keys.len() != count {
            return None;
        }
    }
    sink.put(&at(path, 1), &field[0x10..0x18]);
    Some(())
}

pub(super) fn subtree(field: &[u8], allocations: Allocs<'_>) -> Option<ReductionNode> {
    assert_eq!(field.len(), HYPER_EVM_LEN);
    let mut sink = Sink::default();

    state(&mut sink, &[0], &field[STATE..STATE + STATE_LEN], allocations)?;
    sealed_header(
        &mut sink,
        &[1],
        &field[LATEST_BLOCK..LATEST_BLOCK + SEALED_HEADER_LEN],
        allocations,
    )?;
    for (idx, off) in QUEUES {
        block_queue(&mut sink, &[idx], &field[off..off + QUEUE_LEN], allocations)?;
    }
    for (idx, off) in BOOLS {
        flag(&mut sink, &[idx], field[off])?;
    }
    vec_visit(
        &mut sink,
        &[5],
        &field[PAIR_VEC..PAIR_VEC + 24],
        PAIR_VEC_STRIDE,
        allocations,
        |s, p, row| {
            // 0x37c2a20: [0] 32B at +0, [1] 20B Address at +0x20.
            s.put(&at(p, 0), &row[..32]);
            s.put(&at(p, 1), &row[0x20..0x20 + 20]);
            Some(())
        },
    )?;
    vec_visit(
        &mut sink,
        &[6],
        &field[EVENT_VEC..EVENT_VEC + 24],
        EVENT_STRIDE,
        allocations,
        |s, p, row| event_record(s, p, row, allocations),
    )?;
    pair_set(&mut sink, &[8], &field[PAIR_SET..PAIR_SET + 24], allocations)?;
    map(
        &mut sink,
        &[9],
        &field[WEI_MAP_OFF..WEI_MAP_OFF + 32],
        &WEI_MAP,
        allocations,
        |s, k, v| {
            s.put(&[9, 0], k);
            s.unit(&[9, 1], v, 0);
            Some(())
        },
    )?;
    sink.put(&[11], &field[HASH32..HASH32 + 32]);
    event_deque(&mut sink, &[12], &field[EVENT_DEQUE..EVENT_DEQUE + 32], allocations)?;

    // [13] +0x1eb8 (0x4d3ebe0): Option<u64>, low dword tag 0 or 1.
    let opt = &field[OPT_WORD..OPT_WORD + 16];
    let tag = u32::from_le_bytes(opt[..4].try_into().unwrap());
    if tag > 1 {
        return None;
    }
    sink.tagged(&[13], tag == 1, |s, p| s.qword(p, opt, 8));

    Some(ReductionNode::Nested(branch(&sink.finish(), 0)))
}

pub(super) fn rows(image: &[u8], allocations: Allocs<'_>) -> Option<ReductionRow> {
    let value = subtree(&image[HYPER_EVM..HYPER_EVM + HYPER_EVM_LEN], allocations)?;
    Some(ReductionRow { index: SLOT, value })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Keccak-256 of the RLP encoding of an all-zero Ethereum Header (verified
    /// against `#115` `0x1426dc0 -> 0x1427910` execution).
    const ZERO_HEADER_HASH: [u8; 32] = [
        0xc3, 0xbd, 0x2d, 0x00, 0x74, 0x5c, 0x03, 0x04, 0x8a, 0x56, 0x16, 0x14, 0x6a, 0x96, 0xf5,
        0xff, 0x78, 0xe5, 0x4e, 0xfb, 0x9e, 0x5b, 0x04, 0xaf, 0x20, 0x8c, 0xda, 0xff, 0x6f, 0x38,
        0x30, 0xee,
    ];

    #[test]
    fn raw_zero_field_computes_unsealed_header_hash_slow() {
        let field = vec![0u8; HYPER_EVM_LEN];
        let ReductionNode::Nested(rows) = subtree(&field, &BTreeMap::new()).unwrap() else {
            panic!("hyper_evm is a branch");
        };
        assert_eq!(rows.len(), 15);
        assert!(rows.iter().enumerate().all(|(i, r)| r.index == i as u64));
        assert_eq!(
            rows[1].value,
            ReductionNode::Leaf(node115_abci::abci_hash::blake3_hash(&ZERO_HEADER_HASH))
        );
    }

    #[test]
    fn sealed_empty_field_produces_fifteen_children() {
        let mut field = vec![0u8; HYPER_EVM_LEN];
        field[LATEST_BLOCK + SEALED_STATE_OFF..LATEST_BLOCK + SEALED_STATE_OFF + 8]
            .copy_from_slice(&SEALED_STATE_READY.to_le_bytes());
        for (_, off) in QUEUES {
            field[off..off + 4].copy_from_slice(&SEALED_OPT_NONE_TAG.to_le_bytes());
        }
        let ReductionNode::Nested(rows) = subtree(&field, &BTreeMap::new()).unwrap() else {
            panic!("hyper_evm is a branch");
        };
        assert_eq!(rows.len(), 15);
        assert!(rows.iter().enumerate().all(|(i, r)| r.index == i as u64));
    }

    #[test]
    fn sealed_header_rejects_non_quiescent_oncelock_states() {
        let mut field = vec![0u8; HYPER_EVM_LEN];
        for bad_state in [1u64, 3, 4, 5, u64::MAX] {
            field[LATEST_BLOCK + SEALED_STATE_OFF..LATEST_BLOCK + SEALED_STATE_OFF + 8]
                .copy_from_slice(&bad_state.to_le_bytes());
            assert_eq!(subtree(&field, &BTreeMap::new()), None, "state {bad_state}");
        }
    }

    #[test]
    fn tx_hash_admits_ready_and_uninit_and_rejects_bad_tag_or_corrupt_state() {
        let empty = BTreeMap::new();
        let mut tx = vec![0u8; TX_ENUM_LEN];
        for (tag, &off) in TX_CACHE_OFFSETS.iter().enumerate() {
            tx.fill(0);
            tx[..8].copy_from_slice(&(tag as u64).to_le_bytes());
            tx[off..off + 32].fill(0x10 + tag as u8);
            // State 0 (COMPLETE) -> cached.
            assert!(tx_hash(&mut Sink::default(), &[0], &tx, &empty).is_some());
            // State 3 (INCOMPLETE) -> computes Tx::hash_slow.
            tx[off + 0x20..off + 0x24].copy_from_slice(&TX_STATE_UNINIT.to_le_bytes());
            assert!(tx_hash(&mut Sink::default(), &[0], &tx, &empty).is_some());
            // Non-quiescent / corrupt states (1 RUNNING, 2 POISONED, 4 QUEUED, 7) -> None.
            for bad in [1u32, 2, 4, 7, u32::MAX] {
                tx[off + 0x20..off + 0x24].copy_from_slice(&bad.to_le_bytes());
                assert!(
                    tx_hash(&mut Sink::default(), &[0], &tx, &empty).is_none(),
                    "tag {tag} bad state {bad}"
                );
            }
        }
        tx.fill(0);
        tx[..8].copy_from_slice(&5u64.to_le_bytes());
        assert!(tx_hash(&mut Sink::default(), &[0], &tx, &empty).is_none());
    }
}
