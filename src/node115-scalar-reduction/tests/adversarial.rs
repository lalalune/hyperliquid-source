//! Target-grounded and adversarial secp256k1 order boundary tests for node #115
//! scalar reduction (`0x6321680`, `0x6330f50`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_scalar_reduction::{reduce_be, ReducedScalar};

// secp256k1 group order n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
const ORDER_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
    0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

#[test]
fn zero_and_order_minus_one_do_not_overflow() {
    assert_eq!(
        reduce_be(&[0u8; 32]),
        ReducedScalar { limbs: [0; 4], overflow: false }
    );

    let mut order_minus_1 = ORDER_BE;
    order_minus_1[31] -= 1;
    let res = reduce_be(&order_minus_1);
    assert!(!res.overflow);
    assert_eq!(
        res.limbs,
        [
            0xbfd2_5e8c_d036_4140,
            0xbaae_dce6_af48_a03b,
            0xffff_ffff_ffff_fffe,
            0xffff_ffff_ffff_ffff,
        ]
    );
}

#[test]
fn exact_order_and_order_plus_one_reduce_with_overflow_flag() {
    assert_eq!(
        reduce_be(&ORDER_BE),
        ReducedScalar { limbs: [0; 4], overflow: true }
    );

    let mut order_plus_1 = ORDER_BE;
    order_plus_1[31] += 1;
    assert_eq!(
        reduce_be(&order_plus_1),
        ReducedScalar { limbs: [1, 0, 0, 0], overflow: true }
    );
}

#[test]
fn max_u256_reduces_by_exact_group_order() {
    // 2^256 - 1 - n = 0x0000000000000000_0000000000000001_4551231950b75fc4_402da1732fc9bebe
    let res = reduce_be(&[0xffu8; 32]);
    assert!(res.overflow);
    assert_eq!(
        res.limbs,
        [
            0x402d_a173_2fc9_bebe,
            0x4551_2319_50b7_5fc4,
            0x0000_0000_0000_0001,
            0x0000_0000_0000_0000,
        ]
    );
}
