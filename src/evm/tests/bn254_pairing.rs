use evm::bn254_pairing::{
    bn254_pairing_check, bn254_pairing_gas, run_bn254_pairing, BN254_PAIRING_BASE_GAS,
    BN254_PAIRING_PAIR_LEN, BN254_PAIRING_PER_PAIR_GAS,
};
use evm::interpreter::PrecompileResult;
use evm::{
    build_evm_block_and_apply_l1_effects, keccak256, Address, EvmAccountRecord, EvmBlockKind,
    EvmStateAdapter, ExecError, ExecutorConfig, ExitKind, Halt, HyperEvmBlockEnv,
    HyperEvmPrecompiles, HyperEvmSpecId, Precompiles, Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const CALLER_CONTRACT: Address = [0xc8; 20];
const GWEI: u64 = 1_000_000_000;

// BN254 base field prime p = 21888242871839275222246405745257275088696311157297823662689037894645226208583.
const BN254_P_HEX: &str = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";

// G1 points (64 bytes: x || y).
const G1_INF: &str = concat!(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
);
const G1_1: &str = concat!(
    "0000000000000000000000000000000000000000000000000000000000000001",
    "0000000000000000000000000000000000000000000000000000000000000002",
);
const NEG_G1_1: &str = concat!(
    "0000000000000000000000000000000000000000000000000000000000000001",
    "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45",
);
const G1_7: &str = concat!(
    "17072b2ed3bb8d759a5325f477629386cb6fc6ecb801bd76983a6b86abffe078",
    "168ada6cd130dd52017bb54bfa19377aadfe3bf05d18f41b77809f7f60d4af9e",
);
const NEG_G1_11: &str = concat!(
    "2a14705537b009189da8808651eecdb82482477fe92ac12ca8b71f80fc3d49ef",
    "026c5ff3bcf2f7762a3266a27eeeffd61d1fde19c89d590f86090dfcee15110f",
);
const G1_23: &str = concat!(
    "1e28260f0ee971dec1e84cf81ff2776ad314d2cfb9ef81d4c970620c29b811f1",
    "28fc8a72d4ff12654c3c39dab54eaef9638d28de738959779fcd3e7ac918b396",
);
const NEG_G1_23: &str = concat!(
    "1e28260f0ee971dec1e84cf81ff2776ad314d2cfb9ef81d4c970620c29b811f1",
    "0767c4000c328dc46c140bdbcc32a96433f441b2f4e871159c534d9c0f6449b1",
);
const NEG_G1_31: &str = concat!(
    "14b4fa251277a6f4cbbfe379a152a976641f58a4a2bffd3b677ea093bdad853c",
    "07964528741b781efb576d67877b2bd8466950b3e098f067e39abe1157910f11",
);
const NEG_G1_91: &str = concat!(
    "17aeccdfcef327e99215d4756aa6b3cdd436b63760daacfb71f6ba6f07f56d78",
    "1ebfc86a9d89fb23f010d68217aa519ab5ff6b569178cb5dfccb9a20d704a770",
);

// G2 points (128 bytes in EIP-197 order: x_im || x_re || y_im || y_re).
const G2_INF: &str = concat!(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
);
const G2_1: &str = concat!(
    "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
    "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
    "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
    "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
);
const G2_2: &str = concat!(
    "203e205db4f19b37b60121b83a7333706db86431c6d835849957ed8c3928ad79",
    "27dc7234fd11d3e8c36c59277c3e6f149d5cd3cfa9a62aee49f8130962b4b3b9",
    "195e8aa5b7827463722b8c153931579d3505566b4edf48d498e185f0509de152",
    "04bb53b8977e5f92a0bc372742c4830944a59b4fe6b1c0466e2a6dad122b5d2e",
);
const G2_13: &str = concat!(
    "009edaf0698a8c56f51139588acc094cee3c37d427bb6d2eab830aae529097d1",
    "23ad66f3a7cca9dc75049635faebd124316244b91de5fb2764cd151572a905f7",
    "2700e8a29b7bb45f3022a18a07bdc66d0254559e17cce64e3b4ad21578fcf410",
    "1ad4f87d3b4375a39988ac099b042b1e7c0c715678e4c2bea8905f607cf950f8",
);
const G2_17: &str = concat!(
    "227071bba5ff3b47ed8b504bb5b215bc701d7a3259b933bff1a4164eae499c2c",
    "0c51a367b61d3119677b29739ddccbb78002b5558d8f49ff16e299c1b41f8098",
    "08bb188b2a6187bb1e87834c85a6a917763d65b98febf2c45ea339dd77fac415",
    "18fd2fd13be8494c39e8a91325d1ef3ba7d1a205d10788e38bc9e09d9be87769",
);
const G2_29: &str = concat!(
    "01cf2a133d7ef6f147fbb6ca741560a3e3e29b2289b072425f9b4ee5d1d4df43",
    "135753ec2345d0a7afed8b315842be0d4a8bfe12aabfc17e1ef505a6a101bac8",
    "058c1fa13bffdcfa53a4050df9f5989ef6f2e85779b697fb70fd3fd6d1b8d5f0",
    "1ea2d9ee6b6bf93f13ba95c0b2ff4d86bc4bb03fa5fd1301cade34ff52cc4983",
);
const G2_37: &str = concat!(
    "0476be093a6d2b4bbf907172049874af11e1b6267606e00804d3ff0037ec57fd",
    "3010c68cb50161b7d1d96bb71edfec9880171954e56871abf3d93cc94d745fa1",
    "14c059d74e5b6c4ec14ae5864ebe23a71781d86c29fb8fb6cce94f70d3de7a21",
    "01b33461f39d9e887dbb100f170a2345dde3c07e256d1dfa2b657ba5cd030427",
);
const G2_87: &str = concat!(
    "22ddd7172c629cf7091792d79cf57480058a7c2b0cd7515d573bbe68ce6604ea",
    "28b97b989d1e841010ff3cece07290f483ba10e43408cb24c8ec8dfaf9be1aa6",
    "14430d0bafa7e8325e52a8b5f263da1aa41657e87001fa6178c27295339d6e0f",
    "2f66888dfc67947db5cd60b0f7fcb4c8f2273ca88aebd6fb7a72fcd90caac54d",
);

// Valid point on E'(Fp2): y^2 = x^3 + 3/(9+u) with x = 2 + u, NOT in the r-torsion subgroup G2!
const G2_ON_CURVE_OFF_SUBGROUP: &str = concat!(
    "0000000000000000000000000000000000000000000000000000000000000001",
    "0000000000000000000000000000000000000000000000000000000000000002",
    "2b76c179599bb92a963dac85546a005a777f7c13f6a7b75d5918b6b5808f5fde",
    "101f7278419308b95099eca02dcee0c5381f4d26d1d62313f057167f064101ce",
);

fn precompile_addr(last: u8) -> Address {
    let mut a = [0u8; 20];
    a[19] = last;
    a
}

fn decode_hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn encode_pairs(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pairs.len() * BN254_PAIRING_PAIR_LEN);
    for &(g1, g2) in pairs {
        let b1 = decode_hex(g1);
        let b2 = decode_hex(g2);
        assert_eq!(b1.len(), 64);
        assert_eq!(b2.len(), 128);
        out.extend_from_slice(&b1);
        out.extend_from_slice(&b2);
    }
    out
}

fn word_bool(ok: bool) -> Vec<u8> {
    let mut w = vec![0u8; 32];
    w[31] = u8::from(ok);
    w
}

fn run_single_tx(
    st: &mut EvmStateAdapter,
    spec: HyperEvmSpecId,
    scaled: bool,
    to: Address,
    data: Vec<u8>,
    gas_limit: u64,
) -> Result<evm::BlockOutput, ExecError> {
    let env = HyperEvmBlockEnv::build(
        100,
        1_700_000_000,
        EvmBlockKind::Big,
        0,
        spec,
        u32::from(scaled),
        100,
        100,
    );
    assert_eq!(env.scaled_precompiles_active, scaled);
    let tx = Transaction::legacy(
        ALICE,
        TxKind::Call(to),
        0,
        U256::ZERO,
        data,
        gas_limit,
        U256::from_u64(GWEI),
    );
    let mut effects = Vec::new();
    build_evm_block_and_apply_l1_effects(
        st,
        env,
        ExecutorConfig::default(),
        &[tx],
        None,
        &|_, _| false,
        &mut effects,
    )
}

#[test]
fn empty_input_and_node115_gas_precedes_length_check() {
    assert_eq!(BN254_PAIRING_BASE_GAS, 45_000);
    assert_eq!(BN254_PAIRING_PER_PAIR_GAS, 34_000);
    assert_eq!(bn254_pairing_gas(0), Some(45_000));
    assert_eq!(bn254_pairing_gas(1), Some(45_000));
    assert_eq!(bn254_pairing_gas(191), Some(45_000));
    assert_eq!(bn254_pairing_gas(192), Some(79_000));
    assert_eq!(bn254_pairing_gas(193), Some(79_000));
    assert_eq!(bn254_pairing_gas(384), Some(113_000));
    assert_eq!(bn254_pairing_gas(768), Some(181_000));

    // Empty input succeeds with 1 at 45,000 gas, OOG at 44,999.
    assert_eq!(run_bn254_pairing(&[], 44_999), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bn254_pairing(&[], 45_000),
        PrecompileResult::Ok { gas_used: 45_000, output: word_bool(true) }
    );

    // #115 `0x5c162c1..0x5c1631f` checks `gas <= gas_limit` BEFORE `len % 192 == 0`.
    for bad_len in [1usize, 64, 191] {
        let buf = vec![0u8; bad_len];
        assert_eq!(run_bn254_pairing(&buf, 44_999), PrecompileResult::OutOfGas);
        assert!(matches!(run_bn254_pairing(&buf, 45_000), PrecompileResult::Failed(Some(_))));
    }
    for bad_len in [193usize, 383] {
        let buf = vec![0u8; bad_len];
        assert_eq!(run_bn254_pairing(&buf, 78_999), PrecompileResult::OutOfGas);
        assert!(matches!(run_bn254_pairing(&buf, 79_000), PrecompileResult::Failed(Some(_))));
    }

    // Two all-zero (infinity) pairs: 384 bytes -> 113,000 gas.
    let two_inf = vec![0u8; 384];
    assert_eq!(run_bn254_pairing(&two_inf, 112_999), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bn254_pairing(&two_inf, 113_000),
        PrecompileResult::Ok { gas_used: 113_000, output: word_bool(true) }
    );
}

#[test]
fn single_pair_non_degeneracy_and_infinity_handling() {
    let p_g1_g2 = encode_pairs(&[(G1_1, G2_1)]);
    assert_eq!(run_bn254_pairing(&p_g1_g2, 78_999), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bn254_pairing(&p_g1_g2, 79_000),
        PrecompileResult::Ok { gas_used: 79_000, output: word_bool(false) }
    );

    let p_neg_g1_g2 = encode_pairs(&[(NEG_G1_1, G2_1)]);
    assert_eq!(
        run_bn254_pairing(&p_neg_g1_g2, 79_000),
        PrecompileResult::Ok { gas_used: 79_000, output: word_bool(false) }
    );

    // Infinity in either coordinate contributes 1 to the product.
    for pair in [(G1_INF, G2_1), (G1_1, G2_INF), (G1_INF, G2_INF)] {
        let input = encode_pairs(&[pair]);
        assert_eq!(
            run_bn254_pairing(&input, 79_000),
            PrecompileResult::Ok { gas_used: 79_000, output: word_bool(true) }
        );
    }
}

#[test]
fn multi_pair_bilinear_and_groth16_four_pair_checks() {
    // 2-pair: e(G1, G2) * e(-G1, G2) == 1.
    let cancel = encode_pairs(&[(G1_1, G2_1), (NEG_G1_1, G2_1)]);
    assert_eq!(run_bn254_pairing(&cancel, 112_999), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bn254_pairing(&cancel, 113_000),
        PrecompileResult::Ok { gas_used: 113_000, output: word_bool(true) }
    );

    // 2-pair bilinearity: e(7*G1, 13*G2) * e(-91*G1, G2) == 1.
    let bilinear_ok = encode_pairs(&[(G1_7, G2_13), (NEG_G1_91, G2_1)]);
    assert_eq!(
        run_bn254_pairing(&bilinear_ok, 113_000),
        PrecompileResult::Ok { gas_used: 113_000, output: word_bool(true) }
    );
    // Negative control: 7*13 != 23*1.
    let bilinear_bad = encode_pairs(&[(G1_7, G2_13), (NEG_G1_23, G2_1)]);
    assert_eq!(
        run_bn254_pairing(&bilinear_bad, 113_000),
        PrecompileResult::Ok { gas_used: 113_000, output: word_bool(false) }
    );

    // Interleaved infinity pairs do not disturb valid non-infinity terms.
    let mixed_inf = encode_pairs(&[
        (G1_INF, G2_1),
        (G1_7, G2_13),
        (G1_1, G2_INF),
        (NEG_G1_91, G2_1),
    ]);
    assert_eq!(
        run_bn254_pairing(&mixed_inf, 181_000),
        PrecompileResult::Ok { gas_used: 181_000, output: word_bool(true) }
    );

    // 3-pair: -11*2 - 1*1 + 23*1 == 0.
    let three_ok = encode_pairs(&[(NEG_G1_11, G2_2), (NEG_G1_1, G2_1), (G1_23, G2_1)]);
    assert_eq!(
        run_bn254_pairing(&three_ok, 147_000),
        PrecompileResult::Ok { gas_used: 147_000, output: word_bool(true) }
    );
    let three_bad = encode_pairs(&[(NEG_G1_11, G2_2), (G1_1, G2_1), (G1_23, G2_1)]);
    assert_eq!(
        run_bn254_pairing(&three_bad, 147_000),
        PrecompileResult::Ok { gas_used: 147_000, output: word_bool(false) }
    );

    // 4-pair Groth16 shape: 23*87 == 11*17 + 23*29 + 31*37 == 2001.
    let groth16_ok = encode_pairs(&[
        (G1_23, G2_87),
        (NEG_G1_11, G2_17),
        (NEG_G1_23, G2_29),
        (NEG_G1_31, G2_37),
    ]);
    assert_eq!(
        run_bn254_pairing(&groth16_ok, 181_000),
        PrecompileResult::Ok { gas_used: 181_000, output: word_bool(true) }
    );

    // Flipping a single G1 sign or swapping a single G2 term must evaluate to 0.
    let groth16_flip = encode_pairs(&[
        (G1_23, G2_87),
        (NEG_G1_11, G2_17),
        (G1_23, G2_29),
        (NEG_G1_31, G2_37),
    ]);
    assert_eq!(
        run_bn254_pairing(&groth16_flip, 181_000),
        PrecompileResult::Ok { gas_used: 181_000, output: word_bool(false) }
    );

    let groth16_swap = encode_pairs(&[
        (G1_23, G2_87),
        (NEG_G1_11, G2_17),
        (NEG_G1_23, G2_29),
        (NEG_G1_31, G2_29),
    ]);
    assert_eq!(
        run_bn254_pairing(&groth16_swap, 181_000),
        PrecompileResult::Ok { gas_used: 181_000, output: word_bool(false) }
    );
}

#[test]
fn invalid_g1_g2_and_off_subgroup_points_fail_even_with_infinity_partner() {
    let p_bytes = decode_hex(BN254_P_HEX);

    // G1 x >= p and y >= p (even when paired with G2 == O).
    for coord_offset in [0usize, 32] {
        let mut input = encode_pairs(&[(G1_1, G2_INF)]);
        input[coord_offset..coord_offset + 32].copy_from_slice(&p_bytes);
        assert!(bn254_pairing_check(&input).is_err());
        assert!(matches!(run_bn254_pairing(&input, 79_000), PrecompileResult::Failed(Some(_))));
    }

    // G1 off-curve (1, 3) paired with G2 == O.
    let g1_off_curve = concat!(
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000003",
    );
    assert!(matches!(run_bn254_pairing(&encode_pairs(&[(g1_off_curve, G2_INF)]), 79_000), PrecompileResult::Failed(Some(_))));

    // G1 partial zero (0, 1).
    let g1_partial_zero = concat!(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000001",
    );
    assert!(matches!(run_bn254_pairing(&encode_pairs(&[(g1_partial_zero, G2_1)]), 79_000), PrecompileResult::Failed(Some(_))));

    // G2 coordinate >= p in each of x_im, x_re, y_im, y_re (even when paired with G1 == O).
    for g2_coord in [64usize, 96, 128, 160] {
        let mut input = encode_pairs(&[(G1_INF, G2_1)]);
        input[g2_coord..g2_coord + 32].copy_from_slice(&p_bytes);
        assert!(matches!(run_bn254_pairing(&input, 79_000), PrecompileResult::Failed(Some(_))));
    }

    // G2 swapped EIP-197 limbs (x_re || x_im || y_re || y_im) is off-curve and MUST fail.
    let g2_swapped_order = concat!(
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
    );
    assert!(matches!(run_bn254_pairing(&encode_pairs(&[(G1_1, g2_swapped_order)]), 79_000), PrecompileResult::Failed(Some(_))));

    // On-curve OFF-SUBGROUP G2 point MUST fail both when paired with G1 AND with G1 == O!
    // (#115 `0x5bed21a`: full G2 curve + subgroup validation precedes the infinity skip.)
    assert!(matches!(run_bn254_pairing(&encode_pairs(&[(G1_1, G2_ON_CURVE_OFF_SUBGROUP)]), 79_000), PrecompileResult::Failed(Some(_))));
    assert!(matches!(run_bn254_pairing(&encode_pairs(&[(G1_INF, G2_ON_CURVE_OFF_SUBGROUP)]), 79_000), PrecompileResult::Failed(Some(_))));

    // Off-subgroup G2 in a trailing pair after a valid pair also fails the whole call.
    let trailing_bad = encode_pairs(&[
        (G1_1, G2_1),
        (NEG_G1_1, G2_1),
        (G1_INF, G2_ON_CURVE_OFF_SUBGROUP),
    ]);
    assert!(matches!(run_bn254_pairing(&trailing_bad, 147_000), PrecompileResult::Failed(Some(_))));
}

#[test]
fn scaled_precompile_0x08_dispatch_scales_by_10x_per_node115() {
    let addr08 = precompile_addr(0x08);
    let mut scaled = HyperEvmPrecompiles { spec: HyperEvmSpecId::Osaka, read_provider: None }
        .with_scaled(true);
    let mut unscaled = HyperEvmPrecompiles { spec: HyperEvmSpecId::Osaka, read_provider: None }
        .with_scaled(false);

    // k = 0: 45,000 unscaled vs 450,000 scaled (divisor 10, #115 0x6492ff0).
    assert_eq!(scaled.run(&addr08, &[], 449_999), Ok(PrecompileResult::OutOfGas));
    assert_eq!(
        scaled.run(&addr08, &[], 450_000),
        Ok(PrecompileResult::Ok { gas_used: 450_000, output: word_bool(true) })
    );

    // Scaled gas-before-length precedence on len = 1: 449_999 / 10 = 44_999 -> OOG; 450_000 / 10 = 45_000 -> Failed.
    assert_eq!(scaled.run(&addr08, &[1], 449_999), Ok(PrecompileResult::OutOfGas));
    assert!(matches!(scaled.run(&addr08, &[1], 450_000), Ok(PrecompileResult::Failed(None))));

    // k = 2 valid pair: 113,000 unscaled vs 1,130,000 scaled.
    let two_pair = encode_pairs(&[(G1_7, G2_13), (NEG_G1_91, G2_1)]);
    assert_eq!(
        unscaled.run(&addr08, &two_pair, 113_000),
        Ok(PrecompileResult::Ok { gas_used: 113_000, output: word_bool(true) })
    );
    assert_eq!(scaled.run(&addr08, &two_pair, 1_129_999), Ok(PrecompileResult::OutOfGas));
    assert_eq!(
        scaled.run(&addr08, &two_pair, 1_130_000),
        Ok(PrecompileResult::Ok { gas_used: 1_130_000, output: word_bool(true) })
    );

    // Full block-executor Osaka transaction: unscaled vs scaled gas delta is exact
    // (1_130_000 - 113_000 = 1_017_000; both clear the EIP-7623 calldata floor cleanly).
    let mut st_unscaled = EvmStateAdapter::new();
    st_unscaled.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    let mut st_scaled = st_unscaled.clone();

    let out_unscaled = run_single_tx(
        &mut st_unscaled,
        HyperEvmSpecId::Osaka,
        false,
        addr08,
        two_pair.clone(),
        2_000_000,
    )
    .expect("unscaled 0x08 tx must succeed");
    let out_scaled = run_single_tx(
        &mut st_scaled,
        HyperEvmSpecId::Osaka,
        true,
        addr08,
        two_pair,
        2_000_000,
    )
    .expect("scaled 0x08 tx must succeed");

    let r_u = &out_unscaled.receipts[0].1;
    let r_s = &out_scaled.receipts[0].1;
    assert_eq!(r_u.exit, ExitKind::Success);
    assert_eq!(r_s.exit, ExitKind::Success);
    assert_eq!(r_u.output, word_bool(true));
    assert_eq!(r_s.output, word_bool(true));
    assert_eq!(r_s.gas_used - r_u.gas_used, 1_130_000 - 113_000);

    // Invalid off-subgroup G2 halts with PrecompileFailure rather than aborting the block.
    for is_scaled in [false, true] {
        let mut st_fail = EvmStateAdapter::new();
        st_fail.set_account(
            ALICE,
            EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
        );
        let out_fail = run_single_tx(
            &mut st_fail,
            HyperEvmSpecId::Osaka,
            is_scaled,
            addr08,
            encode_pairs(&[(G1_INF, G2_ON_CURVE_OFF_SUBGROUP)]),
            2_000_000,
        )
        .expect("invalid G2 point must halt frame, not abort block");
        // The scaled route of #115 keeps no reason.
        let reason = (!is_scaled).then_some(evm::PrecompileError::Bn254AffineGFailedToCreate);
        assert_eq!(out_fail.receipts[0].1.exit, ExitKind::Halt(Halt::PrecompileFailure(reason)));
    }
}

#[test]
fn evm_bytecode_staticcall_executes_0x08_end_to_end() {
    // Contract bytecode:
    //   CALLDATASIZE PUSH1 0 PUSH1 0x20 CALLDATACOPY
    //   PUSH1 0x20 PUSH1 0 CALLDATASIZE PUSH1 0x20 PUSH1 0x08 GAS STATICCALL
    //   PUSH1 0 SSTORE                // slot 0 = staticcall status (0 or 1)
    //   RETURNDATASIZE PUSH1 1 SSTORE // slot 1 = returndatasize (32 or 0)
    //   PUSH1 0 MLOAD PUSH1 2 SSTORE  // slot 2 = returned 32-byte word (0 on failure)
    //   STOP
    let bytecode = decode_hex(concat!(
        "36 6000 6020 37",
        "6020 6000 36 6020 6008 5a fa",
        "6000 55",
        "3d 6001 55",
        "6000 51 6002 55",
        "00",
    ));

    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    st.set_contract(CALLER_CONTRACT, keccak256(&bytecode), bytecode);

    let env = HyperEvmBlockEnv::build(
        100,
        1_700_000_000,
        EvmBlockKind::Big,
        0,
        HyperEvmSpecId::Osaka,
        0,
        100,
        100,
    );

    let tx_ok = Transaction::legacy(
        ALICE,
        TxKind::Call(CALLER_CONTRACT),
        0,
        U256::ZERO,
        encode_pairs(&[(G1_7, G2_13), (NEG_G1_91, G2_1)]),
        500_000,
        U256::from_u64(GWEI),
    );
    let mut effects = Vec::new();
    let out = build_evm_block_and_apply_l1_effects(
        &mut st,
        env,
        ExecutorConfig::default(),
        &[tx_ok],
        None,
        &|_, _| false,
        &mut effects,
    )
    .unwrap();
    assert_eq!(out.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(0).to_be_bytes()), U256::ONE.to_be_bytes());
    assert_eq!(st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(1).to_be_bytes()), U256::from_u64(32).to_be_bytes());
    assert_eq!(st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(2).to_be_bytes()), U256::ONE.to_be_bytes());

    // Non-matching pairing: STATICCALL succeeds (status=1, returndatasize=32) with word = 0.
    let tx_false = Transaction::legacy(
        ALICE,
        TxKind::Call(CALLER_CONTRACT),
        1,
        U256::ZERO,
        encode_pairs(&[(G1_7, G2_13), (NEG_G1_23, G2_1)]),
        500_000,
        U256::from_u64(GWEI),
    );
    let out = build_evm_block_and_apply_l1_effects(
        &mut st,
        env,
        ExecutorConfig::default(),
        &[tx_false],
        None,
        &|_, _| false,
        &mut effects,
    )
    .unwrap();
    assert_eq!(out.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(0).to_be_bytes()), U256::ONE.to_be_bytes());
    assert_eq!(st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(1).to_be_bytes()), U256::from_u64(32).to_be_bytes());
    assert_eq!(st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(2).to_be_bytes()), U256::ZERO.to_be_bytes());

    // Off-subgroup G2: STATICCALL burns forwarded 63/64 gas and returns status=0, returndatasize=0;
    // the remaining 1/64 gas is enough for the caller's SSTOREs and the outer tx still succeeds!
    let tx_bad = Transaction::legacy(
        ALICE,
        TxKind::Call(CALLER_CONTRACT),
        2,
        U256::ZERO,
        encode_pairs(&[(G1_INF, G2_ON_CURVE_OFF_SUBGROUP)]),
        2_000_000,
        U256::from_u64(GWEI),
    );
    let out = build_evm_block_and_apply_l1_effects(
        &mut st,
        env,
        ExecutorConfig::default(),
        &[tx_bad],
        None,
        &|_, _| false,
        &mut effects,
    )
    .unwrap();
    assert_eq!(out.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(0).to_be_bytes()), U256::ZERO.to_be_bytes());
    assert_eq!(st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(1).to_be_bytes()), U256::ZERO.to_be_bytes());
    assert_eq!(st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(2).to_be_bytes()), U256::ZERO.to_be_bytes());
}
