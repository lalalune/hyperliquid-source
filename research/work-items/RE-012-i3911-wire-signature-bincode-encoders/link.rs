//! ThinLTO driver and runtime contract check for `wire_sig_lib`.

#![forbid(unsafe_code)]

use wire_sig_lib::*;

pub static F_APPEND: fn(&mut Vec<u64>, &[u64]) = append_u64;
pub static F_VARINT: fn(&mut Vec<u8>, bool, u64) -> Result<(), EncodeError> = varint_encode_u64;
pub static F_TUP: fn(&(U256, U256, &u8), &mut EncoderImpl<Vec<u8>, Cfg>) -> Result<(), EncodeError> =
    encode_sig_tuple;
pub static F_VEC: fn(&Vec<WireSignature>, &mut EncoderImpl<Vec<u8>, Cfg>) -> Result<(), EncodeError> =
    encode_sig_vec;

fn main() {
    // Exercise both endiannesses & all varint boundaries (0, 250, 251, 65535, 65536, u32::MAX, u64::MAX).
    for big in [false, true] {
        for (val, expected_len) in [
            (0u64, 1usize),
            (250, 1),
            (251, 3),
            (u16::MAX as u64, 3),
            (65_536, 5),
            (u32::MAX as u64, 5),
            (1u64 << 32, 9),
            (u64::MAX, 9),
        ] {
            let mut buf = Vec::new();
            F_VARINT(&mut buf, std::hint::black_box(big), std::hint::black_box(val)).unwrap();
            assert_eq!(buf.len(), expected_len);
        }
    }

    // Empty Vec<WireSignature> encodes solely the 0-length tag.
    let mut enc_empty = EncoderImpl {
        writer: Vec::new(),
        config: None,
    };
    F_VEC(&Vec::new(), &mut enc_empty).unwrap();
    assert_eq!(enc_empty.writer, [0u8]);

    // Single signature with small limbs + boundary v = 28.
    let sig1 = WireSignature {
        r: U256([1, 2, 3, 4]),
        s: U256([5, 6, 7, 8]),
        v: 28,
    };
    let mut enc_one = EncoderImpl {
        writer: Vec::new(),
        config: None,
    };
    F_VEC(&vec![sig1], &mut enc_one).unwrap();
    assert_eq!(enc_one.writer, [1, 1, 2, 3, 4, 5, 6, 7, 8, 28]);

    // Multi-element Vec<WireSignature> with u16/u32/u64 varint limbs.
    let sig2 = WireSignature {
        r: U256([250, 251, 65_536, u64::MAX]),
        s: U256([0, 0x1234, 0x1234_5678, 1u64 << 40]),
        v: 27,
    };
    let mut enc_two = EncoderImpl {
        writer: Vec::new(),
        config: None,
    };
    F_VEC(&vec![sig1, sig2], &mut enc_two).unwrap();
    let expected_sig2: Vec<u8> = vec![
        // r limbs: 250, 251 (u16 LE), 65536 (u32 LE), u64::MAX (u64 LE)
        250,
        251, 251, 0,
        252, 0, 0, 1, 0,
        253, 255, 255, 255, 255, 255, 255, 255, 255,
        // s limbs: 0, 0x1234 (u16 LE), 0x12345678 (u32 LE), 1<<40 (u64 LE)
        0,
        251, 0x34, 0x12,
        252, 0x78, 0x56, 0x34, 0x12,
        253, 0, 0, 0, 0, 0, 1, 0, 0,
        // v
        27,
    ];
    let mut expected_two = vec![2, 1, 2, 3, 4, 5, 6, 7, 8, 28];
    expected_two.extend_from_slice(&expected_sig2);
    assert_eq!(enc_two.writer, expected_two);

    // Direct tuple encoder matches sig2 encoding byte-for-byte.
    let mut enc_tup = EncoderImpl {
        writer: Vec::new(),
        config: None,
    };
    F_TUP(&(sig2.r, sig2.s, &sig2.v), &mut enc_tup).unwrap();
    assert_eq!(enc_tup.writer, expected_sig2);

    let mut scratch = Vec::new();
    F_APPEND(&mut scratch, &[1, 2, 3]);
    assert_eq!(scratch, [1, 2, 3]);
}
