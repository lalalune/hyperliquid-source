//! RIPEMD-160 (ISO/IEC 10118-3) and the standard `0x03` Ethereum precompile.
//!
//! Node #115 binary anchors (`artifacts/node/115/hl-node`):
//! - Precompile adapter `0x5c3b3a0` -> gas/dispatch wrapper `0x5c3b150`
//!   (`gas = 600 + 120 * words`, `words = input.len().div_ceil(32)`;
//!   `gas > gas_limit` -> `OutOfGas`).
//! - Digest wrapper `0x5bed950..0x5bedbc7` returning 32 bytes (`[0u8; 12] || digest_20`)
//!   and dual-line 80-step compression `0x5c3ce60..0x5c3e4eb`.
//! - Not listed in the scaled-precompile table (`0x46a0eb0`).

use crate::interpreter::PrecompileResult;

/// Base gas cost of the `0x03` RIPEMD-160 precompile (`0x5c3b188`: `add r14, 0x258`).
pub const RIPEMD160_BASE_GAS: u64 = 600;

/// Per-32-byte-word gas cost of the `0x03` RIPEMD-160 precompile (`0x5c3b168`: `mov edx, 0x78`).
pub const RIPEMD160_PER_WORD_GAS: u64 = 120;

const IV: [u32; 5] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0];

const KL: [u32; 5] = [0x0000_0000, 0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xa953_fd4e];
const KR: [u32; 5] = [0x50a2_8be6, 0x5c4d_d124, 0x6d70_3ef3, 0x7a6d_76e9, 0x0000_0000];

const RL: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];

const RR: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];

const SL: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];

const SR: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

#[inline]
const fn round_fn(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

fn compress(state: &mut [u32; 5], block: &[u8]) {
    let mut x = [0u32; 16];
    for (dst, chunk) in x.iter_mut().zip(block.chunks_exact(4)) {
        *dst = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }

    let [mut al, mut bl, mut cl, mut dl, mut el] = *state;
    let [mut ar, mut br, mut cr, mut dr, mut er] = *state;

    for j in 0..80 {
        let r = j / 16;

        let tl = al
            .wrapping_add(round_fn(r, bl, cl, dl))
            .wrapping_add(x[RL[j]])
            .wrapping_add(KL[r])
            .rotate_left(SL[j])
            .wrapping_add(el);
        al = el;
        el = dl;
        dl = cl.rotate_left(10);
        cl = bl;
        bl = tl;

        let tr = ar
            .wrapping_add(round_fn(4 - r, br, cr, dr))
            .wrapping_add(x[RR[j]])
            .wrapping_add(KR[r])
            .rotate_left(SR[j])
            .wrapping_add(er);
        ar = er;
        er = dr;
        dr = cr.rotate_left(10);
        cr = br;
        br = tr;
    }

    let t = state[1].wrapping_add(cl).wrapping_add(dr);
    state[1] = state[2].wrapping_add(dl).wrapping_add(er);
    state[2] = state[3].wrapping_add(el).wrapping_add(ar);
    state[3] = state[4].wrapping_add(al).wrapping_add(br);
    state[4] = state[0].wrapping_add(bl).wrapping_add(cr);
    state[0] = t;
}

/// Compute the 20-byte RIPEMD-160 digest of `data`.
pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    let mut state = IV;
    let mut chunks = data.chunks_exact(64);
    for block in &mut chunks {
        compress(&mut state, block);
    }

    let rem = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[total - 8..total].copy_from_slice(&bit_len.to_le_bytes());

    for block in tail[..total].chunks_exact(64) {
        compress(&mut state, block);
    }

    let mut out = [0u8; 20];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Gas cost of the `0x03` RIPEMD-160 precompile for `input_len` bytes (`600 + 120 * words`).
pub const fn ripemd160_gas(input_len: usize) -> Option<u64> {
    let words = (input_len as u64).div_ceil(32);
    let Some(word_gas) = words.checked_mul(RIPEMD160_PER_WORD_GAS) else {
        return None;
    };
    RIPEMD160_BASE_GAS.checked_add(word_gas)
}

/// Execute the standard `0x03` RIPEMD-160 precompile (`#115` `0x5c3b150` + `0x5bed950`).
///
/// Output is left-padded with 12 zero bytes to 32 bytes (`[0u8; 12] || ripemd160(input)`).
pub fn run_ripemd160(input: &[u8], gas_limit: u64) -> PrecompileResult {
    let Some(gas) = ripemd160_gas(input.len()) else {
        return PrecompileResult::OutOfGas;
    };
    if gas > gas_limit {
        return PrecompileResult::OutOfGas;
    }
    let mut output = vec![0u8; 32];
    output[12..32].copy_from_slice(&ripemd160(input));
    PrecompileResult::Ok { gas_used: gas, output }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn official_ripemd160_vectors() {
        assert_eq!(hex(&ripemd160(b"")), "9c1185a5c5e9fc54612808977ee8f548b2258d31");
        assert_eq!(hex(&ripemd160(b"a")), "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe");
        assert_eq!(hex(&ripemd160(b"abc")), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
        assert_eq!(
            hex(&ripemd160(b"message digest")),
            "5d0689ef49d2fae572b881b123a85ffa21595f36"
        );
        assert_eq!(
            hex(&ripemd160(b"abcdefghijklmnopqrstuvwxyz")),
            "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"
        );
        assert_eq!(
            hex(&ripemd160(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "12a053384a9c0c88e405a06c27dcf49ada62eb2b"
        );
        assert_eq!(
            hex(&ripemd160(
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            )),
            "b0e20b6e3116640286ed3a87a5713079b21f5189"
        );
        let rep = b"1234567890".repeat(8);
        assert_eq!(hex(&ripemd160(&rep)), "9b752e45573d4b39f4dbd3323cab82bf63326bfb");
    }

    #[test]
    fn padding_boundaries_and_gas_edges() {
        // 55, 56, 63, 64, 65, 128 byte padding boundaries (verified against #115 & OpenSSL).
        assert_eq!(
            hex(&ripemd160(&[b'a'; 55])),
            "0d8a8c9063a48576a7c97e9f95253a6e53ff6765"
        );
        assert_eq!(
            hex(&ripemd160(&[b'a'; 56])),
            "e72334b46c83cc70bef979e15453706c95b888be"
        );
        assert_eq!(
            hex(&ripemd160(&[b'a'; 63])),
            "e640041293fe663b9bf3f8c21ffecac03819e6b2"
        );
        assert_eq!(
            hex(&ripemd160(&[b'a'; 64])),
            "9dfb7d374ad924f3f88de96291c33e9abed53e32"
        );
        assert_eq!(
            hex(&ripemd160(&[b'a'; 65])),
            "99724bb11811e7166af38f671b6a082d8ab4960b"
        );
        assert_eq!(
            hex(&ripemd160(&[b'a'; 128])),
            "8dfdfb32b2ed5cb41a73478b4fd60cc5b4648b15"
        );

        // Gas: empty = 600, 1..=32 = 720, 33 = 840
        assert_eq!(ripemd160_gas(0), Some(600));
        assert_eq!(ripemd160_gas(1), Some(720));
        assert_eq!(ripemd160_gas(32), Some(720));
        assert_eq!(ripemd160_gas(33), Some(840));
        assert_eq!(run_ripemd160(b"", 599), PrecompileResult::OutOfGas);
        assert_eq!(run_ripemd160(b"abc", 719), PrecompileResult::OutOfGas);
        match run_ripemd160(b"abc", 720) {
            PrecompileResult::Ok { gas_used, output } => {
                assert_eq!(gas_used, 720);
                assert_eq!(output.len(), 32);
                assert_eq!(&output[..12], &[0u8; 12]);
                assert_eq!(hex(&output[12..]), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }
}
