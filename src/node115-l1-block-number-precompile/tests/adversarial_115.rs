use node115_l1_block_number_precompile::{
    BlockContext, Error, ReadPrecompile, NODE115_L1_BLOCK_NUMBER,
};

fn invoke(input: &[u8], gas_limit: u64, l1_block_number: u64) -> Result<([u8; 32], u64), Error> {
    let block = BlockContext {
        preceding: [0x1111_2222_3333_4444; 5],
        l1_block_number,
    };
    let state = ReadPrecompile {
        preceding: [0x5555_6666_7777_8888; 6],
        block: &block,
    };
    let out = state.l1_block_number(input, gas_limit)?;
    assert_eq!(out.bytes.len(), 32);
    let mut word = [0u8; 32];
    word.copy_from_slice(&out.bytes);
    Ok((word, out.gas_used))
}

#[test]
fn zero_and_max_block_numbers_encode_as_big_endian_u256() {
    let (z_word, z_gas) = invoke(&[], 2056, 0).ok().unwrap();
    assert_eq!(z_word, [0u8; 32]);
    assert_eq!(z_gas, 2056);

    let (m_word, m_gas) = invoke(&[], 2056, u64::MAX).ok().unwrap();
    assert_eq!(&m_word[..24], &[0u8; 24]);
    assert_eq!(&m_word[24..], &[0xff; 8]);
    assert_eq!(m_gas, 2056);

    let (single_bit, _) = invoke(&[], 2056, 1u64 << 63).ok().unwrap();
    assert_eq!(&single_bit[..24], &[0u8; 24]);
    assert_eq!(single_bit[24], 0x80);
    assert_eq!(&single_bit[25..], &[0u8; 7]);
}

#[test]
fn input_bytes_content_is_ignored_while_length_drives_exact_gas_formula() {
    let block_num = 0xdead_beef_cafe_babe;
    let a = invoke(&[0x00; 64], 2056 + 33 * 64, block_num).ok().unwrap();
    let b = invoke(&[0xff; 64], 2056 + 33 * 64, block_num).ok().unwrap();
    assert_eq!(a, b);
    assert_eq!(a.1, 1000 + 33 * (64 + 32));
}

#[test]
fn exact_2000_byte_cap_accepts_and_2001_or_larger_always_oog() {
    let exact_cap_gas = 1000 + 33 * (2000 + 32);
    let (word, gas) = invoke(&vec![0xaa; 2000], exact_cap_gas, 123_456).ok().unwrap();
    assert_eq!(gas, exact_cap_gas);
    assert_eq!(&word[24..], &123_456u64.to_be_bytes());

    assert!(matches!(
        invoke(&vec![0xaa; 2000], exact_cap_gas - 1, 123_456),
        Err(Error::OutOfGas)
    ));
    for over in [2001usize, 2048, 4096, 65_536] {
        assert!(matches!(
            invoke(&vec![0u8; over], u64::MAX, 123_456),
            Err(Error::OutOfGas)
        ));
    }
}

#[test]
fn admission_stage_gas_boundary_rejects_before_output_charge() {
    // Admission requires 1000 + 33 * len; output adds 33 * 32 = 1056.
    for len in [0usize, 1, 32, 500, 2000] {
        let admission_only = 1000 + 33 * len as u64;
        assert!(matches!(
            invoke(&vec![0u8; len], 0, 1),
            Err(Error::OutOfGas)
        ));
        assert!(matches!(
            invoke(&vec![0u8; len], admission_only.saturating_sub(1), 1),
            Err(Error::OutOfGas)
        ));
        assert!(matches!(
            invoke(&vec![0u8; len], admission_only, 1),
            Err(Error::OutOfGas)
        ));
        assert!(matches!(
            invoke(&vec![0u8; len], admission_only + 1055, 1),
            Err(Error::OutOfGas)
        ));
        assert!(invoke(&vec![0u8; len], admission_only + 1056, 1).is_ok());
    }
}

#[test]
fn static_callback_pointer_matches_direct_method_and_ignores_preceding_words() {
    static BLOCK_A: BlockContext = BlockContext {
        preceding: [0; 5],
        l1_block_number: 9_876_543,
    };
    static BLOCK_B: BlockContext = BlockContext {
        preceding: [u64::MAX; 5],
        l1_block_number: 9_876_543,
    };
    let state_a = ReadPrecompile {
        preceding: [0; 6],
        block: &BLOCK_A,
    };
    let state_b = ReadPrecompile {
        preceding: [u64::MAX; 6],
        block: &BLOCK_B,
    };
    let out_a = NODE115_L1_BLOCK_NUMBER(&state_a, b"abcd", 10_000).ok().unwrap();
    let out_b = NODE115_L1_BLOCK_NUMBER(&state_b, b"wxyz", 10_000).ok().unwrap();
    assert_eq!(out_a.bytes, out_b.bytes);
    assert_eq!(out_a.gas_used, out_b.gas_used);
    assert_eq!(out_a.gas_used, 2056 + 33 * 4);
}
