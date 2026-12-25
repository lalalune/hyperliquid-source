//! Pure-Rust `#![forbid(unsafe_code)]` EIP-2537 BLS12-381 precompiles (`0x0b` G1Add,
//! `0x0c` G1MSM, `0x0d` G2Add, `0x0e` G2MSM, `0x0f` Pairing Check, `0x10` MapFpToG1,
//! `0x11` MapFp2ToG2) and EIP-4844 `0x0a` KZG Point Evaluation, grounded in node #115
//! (`revm-precompile` + `blst`).
//!
//! Node #115 anchors (`artifacts/node/115/hl-node`):
//! - Spec activation (`Precompiles::new` `0x5c18ff0..0x5c19260`, statics `0x64c07a0..0x64c0960`):
//!   `0x0a` active on `Cancun+` (scaled divisor `40` at `0x46a0eb0 -> 0x6493020 -> 0x5c3afb0`);
//!   `0x0b..=0x11` active on `Prague+` (`PrecompileSpecId >= 5`), **unscaled** (absent from `0x46a0eb0`).
//! - `0x0a` KZG Point Evaluation (`0x5c3ae10`, scaled `0x5c3afb0`, `0x5bebb30`): gas `50_000`
//!   (`0xc350`, or `2_000_000` scaled) checked before len `192` (`0xc0`), `0x9423b0` `G2_TAU`,
//!   `0x943deb` 64-byte output.
//! - `0x0b` G1Add (`0x5c0fc70 -> 0x5c0fd10 -> 0x5c1b5e0`): gas `375` (`0x177`) checked
//!   before len `256` (`0x100`), `subgroup_check = false` (`ecx = 0`).
//! - `0x0c` G1MSM (`0x5c100b0 -> 0x5c10150 -> 0x5c1b980`): `len != 0 && len % 160 == 0`
//!   checked before gas `(k * G1_MSM_DISCOUNTS[min(k-1, 127)] * 12_000) / 1000` (`0x942e9e`),
//!   `subgroup_check = true` (`ecx = 1`), arbitrary 32-byte BE scalars (`0x5d1ffd0`).
//! - `0x0d` G2Add (`0x5c10670 -> 0x5c10710 -> 0x5c1c200`): gas `600` (`0x258`) checked
//!   before len `512` (`0x200`), `subgroup_check = false` (`r9d = 0`).
//! - `0x0e` G2MSM (`0x5c10b80 -> 0x5c10c20 -> 0x5c1c5d0`): `len != 0 && len % 288 == 0`
//!   checked before gas `(k * G2_MSM_DISCOUNTS[min(k-1, 127)] * 22_500) / 1000` (`0x942f9e`),
//!   `subgroup_check = true` (`r9d = 1`), arbitrary 32-byte BE scalars.
//! - `0x0f` Pairing Check (`0x5c1afd0 -> 0x5c1b070 -> 0x5c1d370..0x5c1e632`):
//!   `len != 0 && len % 384 == 0` checked before gas `37_700 + 32_600 * k` (`0x9344 + 0x7f58 * k`),
//!   `subgroup_check = true` on all `k` G1 & G2 inputs before skipping infinity pairs.
//! - `0x10` MapFpToG1 (`0x5c0f770 -> 0x5c0f4a0 -> 0x5c1cea0`): gas `5_500` (`0x157c`) checked
//!   before len `64` (`0x40`), SWU -> 11-isogeny -> cofactor clearing (`0x5d18bd0`).
//! - `0x11` MapFp2ToG2 (`0x5c0fbd0 -> 0x5c0f810 -> 0x5c1d0c0`): gas `23_800` (`0x5cf8`) checked
//!   before len `128` (`0x80`), SWU -> 3-isogeny -> Budroni-Pintore cofactor clearing (`0x5d1b970`).

pub(crate) mod curve;
pub(crate) mod fp;
pub(crate) mod kzg;
pub(crate) mod map;
pub(crate) mod pairing;

use crate::interpreter::PrecompileResult;
use crate::precompile_error::PrecompileError;
use curve::{check_padding, decode_g1, decode_g2, encode_g1, encode_g2, field, g1_msm, g2_msm};
use fp::Fp2;
use map::{map_fp2_to_g2, map_fp_to_g1};
use pairing::pairing_check;

pub use kzg::{
    run_kzg_point_evaluation, BLS12_381_FR_MODULUS, KZG_POINT_EVALUATION_GAS,
    KZG_POINT_EVALUATION_INPUT_LEN, KZG_POINT_EVALUATION_OUTPUT,
    KZG_TRUSTED_SETUP_G2_TAU_COMPRESSED, KZG_VERSIONED_HASH_VERSION,
};

/// Fixed gas cost of `0x0b` `BLS12_G1ADD` (`#115` `0x5c0fd2d: cmp $0x177, %rcx`).
pub const BLS12_G1_ADD_GAS: u64 = 375;
/// Base multiplication gas of `0x0c` `BLS12_G1MSM` (`#115` `0x5c101e9: mov $0x2ee0, %edx`).
pub const BLS12_G1_MUL_GAS: u64 = 12_000;
/// Fixed gas cost of `0x0d` `BLS12_G2ADD` (`#115` `0x5c10721: cmp $0x258, %rcx`).
pub const BLS12_G2_ADD_GAS: u64 = 600;
/// Base multiplication gas of `0x0e` `BLS12_G2MSM` (`#115` `0x5c10cbb: mov $0x57e4, %edx`).
pub const BLS12_G2_MUL_GAS: u64 = 22_500;
/// Base gas cost of `0x0f` `BLS12_PAIRING_CHECK` (`#115` `0x5c1b0da: add $0x9344, %rax`).
pub const BLS12_PAIRING_BASE_GAS: u64 = 37_700;
/// Per-pair gas cost of `0x0f` `BLS12_PAIRING_CHECK` (`#115` `0x5c1b0bd: mov $0x7f58, %edx`).
pub const BLS12_PAIRING_PER_PAIR_GAS: u64 = 32_600;
/// Fixed gas cost of `0x10` `BLS12_MAP_FP_TO_G1` (`#115` `0x5c0f4af: cmp $0x157c, %rcx`).
pub const BLS12_MAP_FP_TO_G1_GAS: u64 = 5_500;
/// Fixed gas cost of `0x11` `BLS12_MAP_FP2_TO_G2` (`#115` `0x5c0f821: cmp $0x5cf8, %rcx`).
pub const BLS12_MAP_FP2_TO_G2_GAS: u64 = 23_800;
/// EIP-2537 MSM discount divisor (`1000`).
pub const BLS12_MSM_DISCOUNT_MULTIPLIER: u64 = 1_000;

/// Input byte lengths per EIP-2537 & `#115`.
pub const BLS12_FP_PADDED_LEN: usize = 64;
pub const BLS12_FP2_PADDED_LEN: usize = 128;
pub const BLS12_G1_LEN: usize = 128;
pub const BLS12_G2_LEN: usize = 256;
pub const BLS12_SCALAR_LEN: usize = 32;
pub const BLS12_G1_ADD_INPUT_LEN: usize = 256;
pub const BLS12_G1_MSM_PAIR_LEN: usize = 160;
pub const BLS12_G2_ADD_INPUT_LEN: usize = 512;
pub const BLS12_G2_MSM_PAIR_LEN: usize = 288;
pub const BLS12_PAIRING_PAIR_LEN: usize = 384;

/// Exact 128-entry `G1MSM` discount table from `#115` `.rodata` `0x942e9e` (EIP-2537).
pub const G1_MSM_DISCOUNTS: [u16; 128] = [
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677,
    673, 669, 665, 661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627,
    625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604, 603, 601, 599, 598,
    596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576,
    575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559,
    558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545, 544,
    543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531,
    530, 529, 528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
];

/// Exact 128-entry `G2MSM` discount table from `#115` `.rodata` `0x942f9e` (EIP-2537).
pub const G2_MSM_DISCOUNTS: [u16; 128] = [
    1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717,
    711, 704, 699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646,
    643, 640, 637, 634, 632, 629, 627, 624, 622, 620, 618, 615, 613, 611, 609, 607,
    606, 604, 602, 600, 598, 597, 595, 593, 592, 590, 589, 587, 586, 584, 583, 582,
    580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568, 567, 566, 565, 563, 562,
    561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549, 548, 547,
    546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535,
    534, 533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524,
];

/// Compute EIP-2537 / `#115` MSM gas `(k * discount * mul_cost) / 1000` for `k >= 1`.
/// Returns `None` if `k == 0` or the final cost exceeds `u64::MAX`.
pub fn msm_required_gas(k: usize, mul_cost: u64, discounts: &[u16; 128]) -> Option<u64> {
    if k == 0 {
        return None;
    }
    let discount = discounts[(k - 1).min(discounts.len() - 1)] as u128;
    let total = (k as u128)
        .checked_mul(discount)?
        .checked_mul(mul_cost as u128)?
        / (BLS12_MSM_DISCOUNT_MULTIPLIER as u128);
    u64::try_from(total).ok()
}

/// Execute `0x0b` `BLS12_G1ADD` (`#115` `0x5c0fd10`, `0x5c1b5e0`).
///
/// Gas (`375`) is checked **before** input length (`256`). Subgroup check is **disabled**
/// (`ecx = 0` in `#115` `0x5c1b695`, `0x5c1b713`).
pub fn run_bls12_g1_add(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if gas_limit < BLS12_G1_ADD_GAS {
        return PrecompileResult::OutOfGas;
    }
    if input.len() != BLS12_G1_ADD_INPUT_LEN {
        return PrecompileResult::Failed(Some(PrecompileError::Bls12381G1AddInputLength));
    }
    let mut a_buf = [0u8; BLS12_G1_LEN];
    let mut b_buf = [0u8; BLS12_G1_LEN];
    a_buf.copy_from_slice(&input[0..BLS12_G1_LEN]);
    b_buf.copy_from_slice(&input[BLS12_G1_LEN..BLS12_G1_ADD_INPUT_LEN]);

    let points = check_padding(input).and_then(|()| Ok((decode_g1(&a_buf, false)?, decode_g1(&b_buf, false)?)));
    let (a, b) = match points {
        Ok(points) => points,
        Err(error) => return PrecompileResult::Failed(Some(error)),
    };
    let sum = a.to_jacobian().add_affine(&b);
    PrecompileResult::Ok {
        gas_used: BLS12_G1_ADD_GAS,
        output: encode_g1(sum).to_vec(),
    }
}

/// Execute `0x0c` `BLS12_G1MSM` (`#115` `0x5c10150`, `0x5c1b980`).
///
/// Input length (`len != 0 && len % 160 == 0`) is checked **before** gas. Every point is
/// validated for padding, `< p`, on-curve, and `G1[r]` subgroup membership (`ecx = 1`)
/// even if its scalar is zero; scalars are arbitrary 32-byte big-endian integers (`mod r`).
pub fn run_bls12_g1_msm(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if input.is_empty() || !input.len().is_multiple_of(BLS12_G1_MSM_PAIR_LEN) {
        return PrecompileResult::Failed(Some(PrecompileError::Bls12381G1MsmInputLength));
    }
    let k = input.len() / BLS12_G1_MSM_PAIR_LEN;
    let Some(gas) = msm_required_gas(k, BLS12_G1_MUL_GAS, &G1_MSM_DISCOUNTS) else {
        return PrecompileResult::OutOfGas;
    };
    if gas > gas_limit {
        return PrecompileResult::OutOfGas;
    }

    let mut points = Vec::with_capacity(k);
    let mut scalars = Vec::with_capacity(k);
    for chunk in input.chunks_exact(BLS12_G1_MSM_PAIR_LEN) {
        let mut pt_buf = [0u8; BLS12_G1_LEN];
        let mut sc_buf = [0u8; BLS12_SCALAR_LEN];
        pt_buf.copy_from_slice(&chunk[0..BLS12_G1_LEN]);
        sc_buf.copy_from_slice(&chunk[BLS12_G1_LEN..BLS12_G1_MSM_PAIR_LEN]);
        let pt = match check_padding(&pt_buf).and_then(|()| decode_g1(&pt_buf, true)) {
            Ok(pt) => pt,
            Err(error) => return PrecompileResult::Failed(Some(error)),
        };
        points.push(pt);
        scalars.push(sc_buf);
    }

    let res = g1_msm(&points, &scalars);
    PrecompileResult::Ok {
        gas_used: gas,
        output: encode_g1(res).to_vec(),
    }
}

/// Execute `0x0d` `BLS12_G2ADD` (`#115` `0x5c10710`, `0x5c1c200`).
///
/// Gas (`600`) is checked **before** input length (`512`). Subgroup check is **disabled**
/// (`r9d = 0` in `#115` `0x5c1c36d`, `0x5c1c3d3`).
pub fn run_bls12_g2_add(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if gas_limit < BLS12_G2_ADD_GAS {
        return PrecompileResult::OutOfGas;
    }
    if input.len() != BLS12_G2_ADD_INPUT_LEN {
        return PrecompileResult::Failed(Some(PrecompileError::Bls12381G2AddInputLength));
    }
    let mut a_buf = [0u8; BLS12_G2_LEN];
    let mut b_buf = [0u8; BLS12_G2_LEN];
    a_buf.copy_from_slice(&input[0..BLS12_G2_LEN]);
    b_buf.copy_from_slice(&input[BLS12_G2_LEN..BLS12_G2_ADD_INPUT_LEN]);

    let points = check_padding(input).and_then(|()| Ok((decode_g2(&a_buf, false)?, decode_g2(&b_buf, false)?)));
    let (a, b) = match points {
        Ok(points) => points,
        Err(error) => return PrecompileResult::Failed(Some(error)),
    };
    let sum = a.to_jacobian().add_affine(&b);
    PrecompileResult::Ok {
        gas_used: BLS12_G2_ADD_GAS,
        output: encode_g2(sum).to_vec(),
    }
}

/// Execute `0x0e` `BLS12_G2MSM` (`#115` `0x5c10c20`, `0x5c1c5d0`).
///
/// Input length (`len != 0 && len % 288 == 0`) is checked **before** gas. Every point is
/// validated for padding, `< p`, on-curve, and `G2[r]` subgroup membership (`r9d = 1`)
/// even if its scalar is zero; scalars are arbitrary 32-byte big-endian integers (`mod r`).
pub fn run_bls12_g2_msm(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if input.is_empty() || !input.len().is_multiple_of(BLS12_G2_MSM_PAIR_LEN) {
        return PrecompileResult::Failed(Some(PrecompileError::Bls12381G2MsmInputLength));
    }
    let k = input.len() / BLS12_G2_MSM_PAIR_LEN;
    let Some(gas) = msm_required_gas(k, BLS12_G2_MUL_GAS, &G2_MSM_DISCOUNTS) else {
        return PrecompileResult::OutOfGas;
    };
    if gas > gas_limit {
        return PrecompileResult::OutOfGas;
    }

    let mut points = Vec::with_capacity(k);
    let mut scalars = Vec::with_capacity(k);
    for chunk in input.chunks_exact(BLS12_G2_MSM_PAIR_LEN) {
        let mut pt_buf = [0u8; BLS12_G2_LEN];
        let mut sc_buf = [0u8; BLS12_SCALAR_LEN];
        pt_buf.copy_from_slice(&chunk[0..BLS12_G2_LEN]);
        sc_buf.copy_from_slice(&chunk[BLS12_G2_LEN..BLS12_G2_MSM_PAIR_LEN]);
        let pt = match check_padding(&pt_buf).and_then(|()| decode_g2(&pt_buf, true)) {
            Ok(pt) => pt,
            Err(error) => return PrecompileResult::Failed(Some(error)),
        };
        points.push(pt);
        scalars.push(sc_buf);
    }

    let res = g2_msm(&points, &scalars);
    PrecompileResult::Ok {
        gas_used: gas,
        output: encode_g2(res).to_vec(),
    }
}

/// Compute EIP-2537 / `#115` pairing gas `37_700 + 32_600 * k` for `k >= 1`.
pub fn pairing_required_gas(k: usize) -> Option<u64> {
    if k == 0 {
        return None;
    }
    (k as u64)
        .checked_mul(BLS12_PAIRING_PER_PAIR_GAS)?
        .checked_add(BLS12_PAIRING_BASE_GAS)
}

/// Execute `0x0f` `BLS12_PAIRING_CHECK` (`#115` `0x5c1afd0 -> 0x5c1b070 -> 0x5c1d370..0x5c1e632`).
///
/// Input length (`len != 0 && len % 384 == 0`, rejecting empty input) is checked **before**
/// gas (`37_700 + 32_600 * k`). All `k` pairs are decoded and subgroup-checked on BOTH `G1[r]`
/// and `G2[r]` before skipping any infinity pair.
pub fn run_bls12_pairing_check(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if input.is_empty() || !input.len().is_multiple_of(BLS12_PAIRING_PAIR_LEN) {
        return PrecompileResult::Failed(Some(PrecompileError::Bls12381PairingInputLength));
    }
    let k = input.len() / BLS12_PAIRING_PAIR_LEN;
    let Some(gas) = pairing_required_gas(k) else {
        return PrecompileResult::OutOfGas;
    };
    if gas > gas_limit {
        return PrecompileResult::OutOfGas;
    }

    if let Err(error) = check_padding(input) {
        return PrecompileResult::Failed(Some(error));
    }
    let mut active_pairs = Vec::with_capacity(k);
    for chunk in input.chunks_exact(BLS12_PAIRING_PAIR_LEN) {
        let mut g1_buf = [0u8; BLS12_G1_LEN];
        let mut g2_buf = [0u8; BLS12_G2_LEN];
        g1_buf.copy_from_slice(&chunk[0..BLS12_G1_LEN]);
        g2_buf.copy_from_slice(&chunk[BLS12_G1_LEN..BLS12_PAIRING_PAIR_LEN]);

        let points = decode_g1(&g1_buf, true).and_then(|p| Ok((p, decode_g2(&g2_buf, true)?)));
        let (p, q) = match points {
            Ok(points) => points,
            Err(error) => return PrecompileResult::Failed(Some(error)),
        };
        if !p.infinity && !q.infinity {
            active_pairs.push((p, q));
        }
    }

    let mut out = vec![0u8; 32];
    if pairing_check(&active_pairs) {
        out[31] = 1;
    }
    PrecompileResult::Ok {
        gas_used: gas,
        output: out,
    }
}

/// Execute `0x10` `BLS12_MAP_FP_TO_G1` (`#115` `0x5c0f4a0`, `0x5c1cea0`).
///
/// Gas (`5_500`) is checked **before** input length (`64`). Enforces 16 leading zero pad
/// bytes and `< p`.
pub fn run_bls12_map_fp_to_g1(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if gas_limit < BLS12_MAP_FP_TO_G1_GAS {
        return PrecompileResult::OutOfGas;
    }
    if input.len() != BLS12_FP_PADDED_LEN {
        return PrecompileResult::Failed(Some(PrecompileError::Bls12381MapFpToG1InputLength));
    }
    let mut buf = [0u8; BLS12_FP_PADDED_LEN];
    buf.copy_from_slice(input);
    let u = match field(&buf) {
        Ok(u) => u,
        Err(error) => return PrecompileResult::Failed(Some(error)),
    };
    let pt = map_fp_to_g1(u);
    PrecompileResult::Ok {
        gas_used: BLS12_MAP_FP_TO_G1_GAS,
        output: encode_g1(pt).to_vec(),
    }
}

/// Execute `0x11` `BLS12_MAP_FP2_TO_G2` (`#115` `0x5c0f810`, `0x5c1d0c0`).
///
/// Gas (`23_800`) is checked **before** input length (`128`). Enforces 16 leading zero pad
/// bytes and `< p` for each `F_p` coordinate (`c0 || c1`).
pub fn run_bls12_map_fp2_to_g2(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if gas_limit < BLS12_MAP_FP2_TO_G2_GAS {
        return PrecompileResult::OutOfGas;
    }
    if input.len() != BLS12_FP2_PADDED_LEN {
        return PrecompileResult::Failed(Some(PrecompileError::Bls12381MapFp2ToG2InputLength));
    }
    let mut c0_buf = [0u8; BLS12_FP_PADDED_LEN];
    let mut c1_buf = [0u8; BLS12_FP_PADDED_LEN];
    c0_buf.copy_from_slice(&input[0..BLS12_FP_PADDED_LEN]);
    c1_buf.copy_from_slice(&input[BLS12_FP_PADDED_LEN..BLS12_FP2_PADDED_LEN]);
    let coordinates = check_padding(input).and_then(|()| Ok((field(&c0_buf)?, field(&c1_buf)?)));
    let (c0, c1) = match coordinates {
        Ok(coordinates) => coordinates,
        Err(error) => return PrecompileResult::Failed(Some(error)),
    };
    let pt = map_fp2_to_g2(Fp2::new(c0, c1));
    PrecompileResult::Ok {
        gas_used: BLS12_MAP_FP2_TO_G2_GAS,
        output: encode_g2(pt).to_vec(),
    }
}
