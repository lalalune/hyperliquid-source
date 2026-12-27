use super::*;
use system_transfer_115::push_word;

const USER: Address = Address::new([
    0xa1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0xb1,
]);
const SYSTEM: Address = Address::repeat_byte(0xc2);
const CONTRACT: Address = Address::repeat_byte(0xd3);
const AMOUNT: U256 = U256::from_limbs([1, 0x0807060504030201, u64::MAX, 0xddeeaabbccdd0123]);

fn token(destination: Option<Destination>, token: u64) -> Transfer {
    Transfer::Token(Erc20 {
        user: USER,
        contract: CONTRACT,
        system_address: SYSTEM,
        amount: AMOUNT,
        token,
        destination,
    })
}

// Construct a right-aligned ABI word without the library's encoder.
fn word(value: &[u8]) -> B256 {
    let mut out = [0u8; 32];
    out[32 - value.len()..].copy_from_slice(value);
    B256::new(out)
}

fn check_token(req: &Request, bytes: &[u8], gas_limit: u64, kind: u8) {
    assert_eq!(req.caller, SYSTEM);
    assert_eq!(req.to, CONTRACT);
    assert_eq!(req.input, bytes);
    assert_eq!(req.value, U256::ZERO);
    assert_eq!(req.gas_limit, gas_limit);
    assert_eq!(req.kind, kind)
}

#[test]
fn native_full_width_value() {
    for amount in [U256::ZERO, AMOUNT, U256::MAX] {
        let req = encode_request(&Transfer::Native(Native { amount, user: USER }));
        assert_eq!(req.caller, Address::new([0x22; 20]));
        assert_eq!(req.to, USER);
        assert_eq!(req.value, amount);
        assert_eq!(req.gas_limit, 30_000);
        assert_eq!(req.kind, 0);
        assert!(req.input.is_empty());
    }
}

#[test]
fn erc20_without_destination() {
    let mut expected = vec![0xa9, 0x05, 0x9c, 0xbb];
    expected.extend([0; 12]);
    expected.extend(USER.as_slice());
    expected.extend(AMOUNT.to_be_bytes::<32>());
    for marker in [0, u64::MAX] {
        check_token(&encode_request(&token(None, marker)), &expected, 200_000, 1);
    }
}

#[test]
fn destination_data_lengths_and_limits() {
    let recipient = B256::new(std::array::from_fn(|i| 0xff - i as u8));
    for (chain, gas_limit, nonce) in [
        (0u32, 0u64, 0u64),
        (0x01020304, 123456, 0xff_ab_01_02_03_04_05_06),
        (u32::MAX, u64::MAX, u64::MAX),
    ] {
        for n in [
            0usize, 1, 2, 31, 32, 33, 63, 64, 65, 191, 192, 193, 255, 256, 257, 4096,
        ] {
            let payload: Vec<u8> = (0..n).map(|i| (17 + 5 * i) as u8).collect();
            let data = Bytes::from(payload.clone());
            let mut words = Vec::new();
            push_word(&mut words, word(USER.as_slice()));
            push_word(&mut words, recipient);
            push_word(&mut words, word(&chain.to_be_bytes()));
            push_word(&mut words, word(&AMOUNT.to_be_bytes::<32>()));
            push_word(&mut words, word(&nonce.to_be_bytes()));
            push_word(&mut words, word(&[192]));
            push_word(&mut words, word(&n.to_be_bytes()));
            let mut expected = vec![0x6d, 0xdd, 0xe3, 0x5e];
            for head in words {
                expected.extend(head.as_slice());
            }
            expected.extend(&payload);
            expected.resize(228 + n.div_ceil(32) * 32, 0);
            for marker in [0, u64::MAX] {
                let to = Destination {
                    chain,
                    gas_limit,
                    recipient,
                    data: data.clone(),
                    nonce,
                };
                let request = encode_request(&token(Some(to), marker));
                check_token(&request, &expected, gas_limit, 2);
            }
            assert_eq!(data.as_ref(), &payload[..]);
        }
    }
}
