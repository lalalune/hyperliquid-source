//! BLAKE2b F compression function (RFC 7693) and the standard `0x09` Ethereum
//! precompile (EIP-152).
//!
//! Node #115 binary anchors (`artifacts/node/115/hl-node`):
//! - Precompile adapter `0x5c165b0` -> wrapper `0x5c16650..0x5c16863` -> scalar
//!   compression `0x5c38870..0x5c38d51` (`RE-021-blake2b-lookup-115`).
//! - Exact validation precedence in `0x5c16650`:
//!   1. `input.len() != 213` -> `PrecompileResult::Failed` (`0x8000000000000002`).
//!   2. `rounds = u32::from_be_bytes(input[0..4]) as u64`; `gas_limit < rounds` ->
//!      `PrecompileResult::OutOfGas` (`0x8000000000000001`).
//!   3. `input[212] >= 2` -> `PrecompileResult::Failed` (`0x8000000000000003`).
//!   4. Run `rounds` BLAKE2b F rounds; return 64-byte little-endian state with
//!      `gas_used = rounds`.
//! - Scaled table entry (`0x46a0eb0 -> 0x6493010` (`0x6492ff8 + 0x18`) `-> 0x5c16650`, divisor `10`).

use crate::interpreter::PrecompileResult;
use crate::precompile_error::PrecompileError;

/// Exact required input length for EIP-152 BLAKE2F (`0x5c1665d`: `cmp rdx, 0xd5`).
pub const BLAKE2F_INPUT_LEN: usize = 213;

/// Exact output length for EIP-152 BLAKE2F (`0x5c167b6`: `mov edi, 0x40`).
pub const BLAKE2F_OUTPUT_LEN: usize = 64;

const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// Run `rounds` iterations of the BLAKE2b F compression function in place on `h`.
pub fn blake2b_compress(rounds: u32, h: &mut [u64; 8], m: &[u64; 16], t: [u64; 2], f: bool) {
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&IV);
    v[12] ^= t[0];
    v[13] ^= t[1];
    if f {
        v[14] = !v[14];
    }

    for r in 0..rounds {
        let s = &SIGMA[(r % 10) as usize];
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);

        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Execute the standard `0x09` BLAKE2F precompile (`#115` `0x5c16650` + `0x5c38870`).
pub fn run_blake2f(input: &[u8], gas_limit: u64) -> PrecompileResult {
    // 1. Exact length check (0x5c1665d: cmp rdx, 0xd5).
    if input.len() != BLAKE2F_INPUT_LEN {
        return PrecompileResult::Failed(Some(PrecompileError::Blake2WrongLength));
    }

    // 2. Round count & gas check BEFORE final-flag validation (0x5c16666..0x5c16679).
    let rounds = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    let gas_used = u64::from(rounds);
    if gas_limit < gas_used {
        return PrecompileResult::OutOfGas;
    }

    // 3. Final block indicator flag check (0x5c166a4..0x5c166af: cmp bpl, 2).
    let f = match input[212] {
        0 => false,
        1 => true,
        _ => return PrecompileResult::Failed(Some(PrecompileError::Blake2WrongFinalIndicatorFlag)),
    };

    let mut h = [0u64; 8];
    for (i, dst) in h.iter_mut().enumerate() {
        let off = 4 + i * 8;
        *dst = u64::from_le_bytes(input[off..off + 8].try_into().unwrap());
    }

    let mut m = [0u64; 16];
    for (i, dst) in m.iter_mut().enumerate() {
        let off = 68 + i * 8;
        *dst = u64::from_le_bytes(input[off..off + 8].try_into().unwrap());
    }

    let t = [
        u64::from_le_bytes(input[196..204].try_into().unwrap()),
        u64::from_le_bytes(input[204..212].try_into().unwrap()),
    ];

    blake2b_compress(rounds, &mut h, &m, t, f);

    let mut output = vec![0u8; BLAKE2F_OUTPUT_LEN];
    for (i, word) in h.iter().enumerate() {
        output[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }

    PrecompileResult::Ok { gas_used, output }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn eip152_rfc7693_abc_vector() {
        // Official EIP-152 test vector (BLAKE2b-512("abc"), 12 rounds, t0=3, f=1).
        let input = decode_hex(
            "0000000c \
             48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5 \
             d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b \
             6162630000000000000000000000000000000000000000000000000000000000 \
             0000000000000000000000000000000000000000000000000000000000000000 \
             0000000000000000000000000000000000000000000000000000000000000000 \
             0000000000000000000000000000000000000000000000000000000000000000 \
             03000000000000000000000000000000 \
             01",
        );
        assert_eq!(input.len(), 213);
        let expected = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
                        7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";

        assert_eq!(run_blake2f(&input, 11), PrecompileResult::OutOfGas);
        match run_blake2f(&input, 12) {
            PrecompileResult::Ok { gas_used, output } => {
                assert_eq!(gas_used, 12);
                assert_eq!(hex(&output), expected);
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn precedence_length_then_gas_then_flag() {
        // Length != 213 fails even with gas_limit == 0.
        assert!(matches!(run_blake2f(&[0u8; 212], 0), PrecompileResult::Failed(Some(_))));
        assert!(matches!(run_blake2f(&[0u8; 214], 0), PrecompileResult::Failed(Some(_))));

        // Underfunded input with invalid flag reports OutOfGas BEFORE flag check (0x5c1666a).
        let mut bad_flag = vec![0u8; 213];
        bad_flag[3] = 5; // rounds = 5
        bad_flag[212] = 2; // invalid final flag
        assert_eq!(run_blake2f(&bad_flag, 4), PrecompileResult::OutOfGas);
        assert!(matches!(run_blake2f(&bad_flag, 5), PrecompileResult::Failed(Some(_))));

        // Zero rounds with zero gas succeeds and yields IV ^ t ^ (f ? mask : 0).
        let zero_rounds = vec![0u8; 213];
        match run_blake2f(&zero_rounds, 0) {
            PrecompileResult::Ok { gas_used, output } => {
                assert_eq!(gas_used, 0);
                let mut expected = Vec::with_capacity(64);
                for w in IV {
                    expected.extend_from_slice(&w.to_le_bytes());
                }
                assert_eq!(output, expected);
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }
}
