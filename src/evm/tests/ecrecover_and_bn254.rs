use evm::bn254::{
    bn254_g1_add, bn254_g1_mul, run_bn254_add, run_bn254_mul, BN254_ADD_GAS, BN254_MUL_GAS,
    BN254_R_BE,
};
use evm::ecrecover::{recover_address, run_ecrecover, ECRECOVER_GAS};
use evm::interpreter::PrecompileResult;
use evm::{
    build_evm_block_and_apply_l1_effects, keccak256, Address, EvmAccountRecord, EvmBlockKind,
    EvmStateAdapter, ExecError, ExecutorConfig, ExitKind, Halt, HyperEvmBlockEnv,
    HyperEvmPrecompiles, HyperEvmSpecId, Precompiles, Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const CALLER_CONTRACT: Address = [0xcc; 20];
const GWEI: u64 = 1_000_000_000;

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

fn decode_hex32(s: &str) -> [u8; 32] {
    decode_hex(s).try_into().expect("32 bytes")
}

fn decode_hex20(s: &str) -> [u8; 20] {
    decode_hex(s).try_into().expect("20 bytes")
}

fn decode_hex64(s: &str) -> [u8; 64] {
    decode_hex(s).try_into().expect("64 bytes")
}

fn ecrecover_input(msg: &[u8; 32], v: u8, r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(msg);
    out.extend_from_slice(&[0u8; 31]);
    out.push(v);
    out.extend_from_slice(r);
    out.extend_from_slice(s);
    out
}

fn padded_address(addr: [u8; 20]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[12..32].copy_from_slice(&addr);
    out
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
fn ecrecover_valid_v27_v28_high_s_edge_messages_and_padding() {
    // Canonical Ethereum key priv=1 -> address 0x7e5f4552091a69125d5dfcb7b8c2659029395bdf.
    let addr_priv1 = decode_hex20("7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    // Canonical go-ethereum / web3.js test key 0x4c0883...2318 -> 0x2c7536e3605d9c16a7a3d7b1898e529396a65c23.
    let addr_geth = decode_hex20("2c7536e3605d9c16a7a3d7b1898e529396a65c23");

    let msg_yp = decode_hex32("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad");
    let r_k2 = decode_hex32("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    // s > n/2 (high-s) with v=27 AND low-s malleated twin (n - s) with v=28.
    let s_k2_high =
        decode_hex32("868dd90cf56258c5c76e381a8674702eaa3d439d67ca948357b401ef54905f49");
    let s_k2_low =
        decode_hex32("797226f30a9da73a3891c7e5798b8fd010719949477e0bb8681e5c9d7ba5e1f8");

    // Both low-s (v=28) and high-s (v=27) MUST recover the exact same address (#115 Yellow Paper).
    assert_eq!(
        run_ecrecover(&ecrecover_input(&msg_yp, 27, &r_k2, &s_k2_high), ECRECOVER_GAS),
        PrecompileResult::Ok { gas_used: ECRECOVER_GAS, output: padded_address(addr_priv1) }
    );
    assert_eq!(
        run_ecrecover(&ecrecover_input(&msg_yp, 28, &r_k2, &s_k2_low), ECRECOVER_GAS),
        PrecompileResult::Ok { gas_used: ECRECOVER_GAS, output: padded_address(addr_priv1) }
    );

    // Second key & msg_hash >= n (n + 0x1234 -> reduced mod n).
    let msg_ge_n =
        decode_hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0365375");
    let r_gn = decode_hex32("5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc");
    let s_gn_low =
        decode_hex32("7e9646ded8e452693335cee650c56ce39a8f93e60593c1ee34c611cebebf00e1");
    let s_gn_high =
        decode_hex32("8169b921271bad96ccca3119af3a931b201f4900a9b4de4d8b0c4cbe11774060");
    assert_eq!(recover_address(&msg_ge_n, 0, &r_gn, &s_gn_low), Some(addr_geth));
    assert_eq!(recover_address(&msg_ge_n, 1, &r_gn, &s_gn_high), Some(addr_geth));

    // msg_hash == 0 is valid (u1 == 0, Q = r^{-1} * s * R).
    let msg_zero = [0u8; 32];
    let r_z = decode_hex32("2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4");
    let s_z = decode_hex32("3cb592dc3867d350aabdbb076878dd07ed7213874f220bca4f18a3fe1a17d6a1");
    assert_eq!(recover_address(&msg_zero, 0, &r_z, &s_z), Some(addr_priv1));

    // Input > 128 bytes is truncated to 128 bytes (trailing non-zero bytes ignored).
    let mut long_in = ecrecover_input(&msg_yp, 28, &r_k2, &s_k2_low);
    long_in.extend_from_slice(&[0xff; 64]);
    assert_eq!(
        run_ecrecover(&long_in, ECRECOVER_GAS),
        PrecompileResult::Ok { gas_used: ECRECOVER_GAS, output: padded_address(addr_priv1) }
    );

    // Short input (< 128 bytes) is right-padded with zeros: strip trailing 0x00 from s.
    let s_z_high =
        decode_hex32("c34a6d23c7982caf554244f8978722f6cd3cc95f6026947170b9ba8eb61e6aa0");
    // Construct a signature whose s ends in 0x00 by checking a 127-byte slice against a padded 128-byte input.
    let full_128 = ecrecover_input(&msg_zero, 28, &r_z, &s_z_high);
    assert_eq!(
        run_ecrecover(&full_128, ECRECOVER_GAS),
        PrecompileResult::Ok { gas_used: ECRECOVER_GAS, output: padded_address(addr_priv1) }
    );
    // Input with s ending in 0x00: take `s_zero_tail = [..31 bytes.., 0x00]`; 127-byte input must equal 128-byte input.
    let mut s_tail0 = s_k2_low;
    s_tail0[31] = 0x00;
    let in_128 = ecrecover_input(&msg_yp, 28, &r_k2, &s_tail0);
    let expected_128 = run_ecrecover(&in_128, ECRECOVER_GAS);
    assert!(matches!(expected_128, PrecompileResult::Ok { ref output, .. } if output.len() == 32));
    assert_eq!(run_ecrecover(&in_128[..127], ECRECOVER_GAS), expected_128);
}

#[test]
fn ecrecover_invalid_inputs_return_empty_output_and_charge_3000_gas() {
    let msg = decode_hex32("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad");
    let r_ok = decode_hex32("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    let s_ok = decode_hex32("797226f30a9da73a3891c7e5798b8fd010719949477e0bb8681e5c9d7ba5e1f8");
    let n_be = decode_hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let n_plus_1 =
        decode_hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142");
    let mut r_non_res = [0u8; 32];
    r_non_res[31] = 5; // 5^3 + 7 = 132 is a quadratic non-residue mod p_secp

    // Q == O case: R = 5*G (v=27), s = 3, z = 15 => s*R - z*G = 15*G - 15*G = O.
    let mut msg_15 = [0u8; 32];
    msg_15[31] = 15;
    let r_5g = decode_hex32("2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4");
    let mut s_3 = [0u8; 32];
    s_3[31] = 3;

    let mut bad_v_prefix = ecrecover_input(&msg, 27, &r_ok, &s_ok);
    bad_v_prefix[32] = 1; // v_word[0] != 0
    let mut bad_v_prefix2 = ecrecover_input(&msg, 28, &r_ok, &s_ok);
    bad_v_prefix2[62] = 1; // v_word[30] != 0

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("v=0", ecrecover_input(&msg, 0, &r_ok, &s_ok)),
        ("v=1", ecrecover_input(&msg, 1, &r_ok, &s_ok)),
        ("v=26", ecrecover_input(&msg, 26, &r_ok, &s_ok)),
        ("v=29", ecrecover_input(&msg, 29, &r_ok, &s_ok)),
        ("v=255", ecrecover_input(&msg, 255, &r_ok, &s_ok)),
        ("v_nonzero_prefix_byte0", bad_v_prefix),
        ("v_nonzero_prefix_byte30", bad_v_prefix2),
        ("r=0", ecrecover_input(&msg, 27, &[0; 32], &s_ok)),
        ("s=0", ecrecover_input(&msg, 27, &r_ok, &[0; 32])),
        ("r=n", ecrecover_input(&msg, 27, &n_be, &s_ok)),
        ("r=n+1", ecrecover_input(&msg, 27, &n_plus_1, &s_ok)),
        ("s=n", ecrecover_input(&msg, 27, &r_ok, &n_be)),
        ("s=max", ecrecover_input(&msg, 27, &r_ok, &[0xff; 32])),
        ("r_non_residue", ecrecover_input(&msg, 27, &r_non_res, &s_ok)),
        ("q_is_infinity", ecrecover_input(&msg_15, 27, &r_5g, &s_3)),
    ];

    for (label, input) in cases {
        assert_eq!(
            run_ecrecover(&input, ECRECOVER_GAS - 1),
            PrecompileResult::OutOfGas,
            "OOG check failed for {label}"
        );
        assert_eq!(
            run_ecrecover(&input, ECRECOVER_GAS),
            PrecompileResult::Ok { gas_used: ECRECOVER_GAS, output: Vec::new() },
            "invalid ecrecover case {label} must return empty Ok with 3000 gas"
        );
    }
}

#[test]
fn bn254_add_vectors_edge_cases_and_invalid_points() {
    let inf = [0u8; 64];
    let mut g1 = [0u8; 64];
    g1[31] = 1;
    g1[63] = 2;
    let g2 = decode_hex64(
        "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3 \
         15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4",
    );
    let g3 = decode_hex64(
        "0769bf9ac56bea3ff40232bcb1b6bd159315d84715b8e679f2d355961915abf0 \
         2ab799bee0489429554fdb7c8d086475319e63b40b9c5b57cdf1ff3dd9fe2261",
    );
    let neg_g1 = decode_hex64(
        "0000000000000000000000000000000000000000000000000000000000000001 \
         30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45",
    );
    let p7 = decode_hex64(
        "17072b2ed3bb8d759a5325f477629386cb6fc6ecb801bd76983a6b86abffe078 \
         168ada6cd130dd52017bb54bfa19377aadfe3bf05d18f41b77809f7f60d4af9e",
    );
    let p13 = decode_hex64(
        "05e86f8cc8a7a4f10f56093465679f17f8b8c3fdb41469e408b529e030f52f3f \
         2857bd14bbc09767bed8e913d3ccb42b2bc8738f715417dd6f020725d22bcd90",
    );
    let p20 = decode_hex64(
        "29e3af2e9b9fc756f0aad5f65c3e7fa3261511aaccdf6db64bcccd46be00aada \
         1b2d12d6440e9a25be30cef27d46de19bc37a81eee974111ca578bd44e0340a0",
    );

    assert_eq!(bn254_g1_add(&inf, &inf), Ok(inf));
    assert_eq!(bn254_g1_add(&g1, &inf), Ok(g1));
    assert_eq!(bn254_g1_add(&inf, &g1), Ok(g1));
    assert_eq!(bn254_g1_add(&g1, &g1), Ok(g2));
    assert_eq!(bn254_g1_add(&g2, &g1), Ok(g3));
    assert_eq!(bn254_g1_add(&g1, &neg_g1), Ok(inf));
    assert_eq!(bn254_g1_add(&p7, &p13), Ok(p20));
    assert_eq!(bn254_g1_add(&p13, &p7), Ok(p20));

    // Short & long inputs through run_bn254_add.
    assert_eq!(
        run_bn254_add(&[], BN254_ADD_GAS),
        PrecompileResult::Ok { gas_used: BN254_ADD_GAS, output: inf.to_vec() }
    );
    assert_eq!(
        run_bn254_add(&g1, BN254_ADD_GAS),
        PrecompileResult::Ok { gas_used: BN254_ADD_GAS, output: g1.to_vec() }
    );
    let mut long_add = Vec::with_capacity(160);
    long_add.extend_from_slice(&p7);
    long_add.extend_from_slice(&p13);
    long_add.extend_from_slice(&[0xff; 32]);
    assert_eq!(
        run_bn254_add(&long_add, BN254_ADD_GAS),
        PrecompileResult::Ok { gas_used: BN254_ADD_GAS, output: p20.to_vec() }
    );

    // Invalid points -> PrecompileResult::Failed.
    let p_bn = decode_hex32("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47");
    let mut x_eq_p = [0u8; 64];
    x_eq_p[0..32].copy_from_slice(&p_bn);
    let mut y_eq_p = [0u8; 64];
    y_eq_p[32..64].copy_from_slice(&p_bn);
    let mut off_curve = g1;
    off_curve[63] = 3; // (1, 3): 9 != 1 + 3
    let mut zero_one = [0u8; 64];
    zero_one[63] = 1;
    let mut one_zero = [0u8; 64];
    one_zero[31] = 1;

    for (label, a, b) in [
        ("x==p + O", x_eq_p, inf),
        ("O + y==p", inf, y_eq_p),
        ("off_curve + O", off_curve, inf),
        ("O + off_curve", inf, off_curve),
        ("(0,1) + O", zero_one, inf),
        ("O + (1,0)", inf, one_zero),
    ] {
        let mut inp = Vec::with_capacity(128);
        inp.extend_from_slice(&a);
        inp.extend_from_slice(&b);
        assert_eq!(
            run_bn254_add(&inp, BN254_ADD_GAS - 1),
            PrecompileResult::OutOfGas,
            "OOG before decode on {label}"
        );
        assert!(matches!(run_bn254_add(&inp, BN254_ADD_GAS), PrecompileResult::Failed(Some(_))),
            "invalid point {label} must fail"
        );
    }
}

#[test]
fn bn254_mul_vectors_large_scalars_padding_and_point_before_scalar_validation() {
    let inf = [0u8; 64];
    let mut g1 = [0u8; 64];
    g1[31] = 1;
    g1[63] = 2;
    let g5 = decode_hex64(
        "17c139df0efee0f766bc0204762b774362e4ded88953a39ce849a8a7fa163fa9 \
         01e0559bacb160664764a357af8a9fe70baa9258e0b959273ffc5718c6d4cc7c",
    );
    let neg_g1 = decode_hex64(
        "0000000000000000000000000000000000000000000000000000000000000001 \
         30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45",
    );
    let g_max = decode_hex64(
        "2f588cffe99db877a4434b598ab28f81e0522910ea52b45f0adaa772b2d5d352 \
         12f42fa8fd34fb1b33d8c6a718b6590198389b26fc9d8808d971f8b009777a97",
    );
    let p7 = decode_hex64(
        "17072b2ed3bb8d759a5325f477629386cb6fc6ecb801bd76983a6b86abffe078 \
         168ada6cd130dd52017bb54bfa19377aadfe3bf05d18f41b77809f7f60d4af9e",
    );
    let s95 = decode_hex32("123456789abcdef0112233445566778899aabbccddeeff001122334455667700");
    let ps95 = decode_hex64(
        "0d45edb6f633c193191207dbd23255b7e38df185df7114037a4958c85bc95f38 \
         29a2f6be97da9c5caeaa1afa83d4b9f271af065e548c3007febf4e4f9ac92e13",
    );

    let mut s_1 = [0u8; 32];
    s_1[31] = 1;
    let mut s_5 = [0u8; 32];
    s_5[31] = 5;
    let mut r_plus_1 = BN254_R_BE;
    r_plus_1[31] += 1;
    let mut r_minus_1 = BN254_R_BE;
    r_minus_1[31] -= 1;

    assert_eq!(bn254_g1_mul(&g1, &[0u8; 32]), Ok(inf));
    assert_eq!(bn254_g1_mul(&g1, &s_1), Ok(g1));
    assert_eq!(bn254_g1_mul(&g1, &s_5), Ok(g5));
    assert_eq!(bn254_g1_mul(&g1, &BN254_R_BE), Ok(inf));
    assert_eq!(bn254_g1_mul(&g1, &r_plus_1), Ok(g1));
    assert_eq!(bn254_g1_mul(&g1, &r_minus_1), Ok(neg_g1));
    assert_eq!(bn254_g1_mul(&g1, &[0xff; 32]), Ok(g_max));
    assert_eq!(bn254_g1_mul(&inf, &[0xff; 32]), Ok(inf));

    // Short 95-byte input right-pads trailing 0x00 scalar byte; > 96 bytes truncates trailing garbage.
    let mut inp_95 = Vec::with_capacity(95);
    inp_95.extend_from_slice(&p7);
    inp_95.extend_from_slice(&s95[..31]);
    assert_eq!(
        run_bn254_mul(&inp_95, BN254_MUL_GAS),
        PrecompileResult::Ok { gas_used: BN254_MUL_GAS, output: ps95.to_vec() }
    );
    let mut inp_long = Vec::with_capacity(128);
    inp_long.extend_from_slice(&p7);
    inp_long.extend_from_slice(&s95);
    inp_long.extend_from_slice(&[0xff; 32]);
    assert_eq!(
        run_bn254_mul(&inp_long, BN254_MUL_GAS),
        PrecompileResult::Ok { gas_used: BN254_MUL_GAS, output: ps95.to_vec() }
    );
    assert_eq!(
        run_bn254_mul(&[], BN254_MUL_GAS),
        PrecompileResult::Ok { gas_used: BN254_MUL_GAS, output: inf.to_vec() }
    );
    assert_eq!(
        run_bn254_mul(&g1, BN254_MUL_GAS),
        PrecompileResult::Ok { gas_used: BN254_MUL_GAS, output: inf.to_vec() }
    );

    // #115 `0x5beb600`: invalid point MUST fail even when scalar == 0!
    let mut bad = g1;
    bad[63] = 3;
    let mut bad_zero_scalar = Vec::with_capacity(96);
    bad_zero_scalar.extend_from_slice(&bad);
    bad_zero_scalar.extend_from_slice(&[0u8; 32]);
    assert_eq!(run_bn254_mul(&bad_zero_scalar, BN254_MUL_GAS - 1), PrecompileResult::OutOfGas);
    assert!(matches!(run_bn254_mul(&bad_zero_scalar, BN254_MUL_GAS), PrecompileResult::Failed(Some(_))));
}

#[test]
fn scaled_precompiles_charge_exact_node115_divisors_for_0x01_0x06_0x07() {
    let msg_yp = decode_hex32("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad");
    let r_k2 = decode_hex32("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    let s_k2_low =
        decode_hex32("797226f30a9da73a3891c7e5798b8fd010719949477e0bb8681e5c9d7ba5e1f8");
    let addr_priv1 = decode_hex20("7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    let ec_in = ecrecover_input(&msg_yp, 28, &r_k2, &s_k2_low);

    let mut g1 = [0u8; 64];
    g1[31] = 1;
    g1[63] = 2;
    let g2 = decode_hex64(
        "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3 \
         15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4",
    );
    let mut add_in = Vec::with_capacity(128);
    add_in.extend_from_slice(&g1);
    add_in.extend_from_slice(&g1);

    let mut mul_in = Vec::with_capacity(96);
    mul_in.extend_from_slice(&g1);
    let mut s_2 = [0u8; 32];
    s_2[31] = 2;
    mul_in.extend_from_slice(&s_2);

    // Direct ScaledHyperEvmPrecompiles boundary tests:
    // 0x01 div=5 -> 14999 OOG, 15000 Ok; 0x06 div=10 -> 1499 OOG, 1500 Ok; 0x07 div=10 -> 59999 OOG, 60000 Ok.
    let mut scaled = HyperEvmPrecompiles { spec: HyperEvmSpecId::Osaka, read_provider: None }
        .with_scaled(true);
    assert_eq!(scaled.run(&precompile_addr(0x01), &ec_in, 14_999), Ok(PrecompileResult::OutOfGas));
    assert_eq!(
        scaled.run(&precompile_addr(0x01), &ec_in, 15_000),
        Ok(PrecompileResult::Ok { gas_used: 15_000, output: padded_address(addr_priv1) })
    );
    assert_eq!(scaled.run(&precompile_addr(0x06), &add_in, 1_499), Ok(PrecompileResult::OutOfGas));
    assert_eq!(
        scaled.run(&precompile_addr(0x06), &add_in, 1_500),
        Ok(PrecompileResult::Ok { gas_used: 1_500, output: g2.to_vec() })
    );
    assert_eq!(scaled.run(&precompile_addr(0x07), &mul_in, 59_999), Ok(PrecompileResult::OutOfGas));
    assert_eq!(
        scaled.run(&precompile_addr(0x07), &mul_in, 60_000),
        Ok(PrecompileResult::Ok { gas_used: 60_000, output: g2.to_vec() })
    );

    // Full block-executor tx gas deltas:
    // 1. 0x01 on Cancun (no EIP-7623 floor): 15_000 - 3_000 = 12_000 gas delta.
    let mut st_ec_un = EvmStateAdapter::new();
    st_ec_un.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let mut st_ec_sc = st_ec_un.clone();
    let out_ec_un = run_single_tx(&mut st_ec_un, HyperEvmSpecId::Cancun, false, precompile_addr(0x01), ec_in.clone(), 200_000).unwrap();
    let out_ec_sc = run_single_tx(&mut st_ec_sc, HyperEvmSpecId::Cancun, true, precompile_addr(0x01), ec_in, 200_000).unwrap();
    assert_eq!(out_ec_un.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out_ec_sc.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out_ec_un.receipts[0].1.output, padded_address(addr_priv1));
    assert_eq!(out_ec_sc.receipts[0].1.output, padded_address(addr_priv1));
    assert_eq!(out_ec_sc.receipts[0].1.gas_used - out_ec_un.receipts[0].1.gas_used, 12_000);

    // 2. 0x06 on Cancun: 1_500 - 150 = 1_350 gas delta.
    let mut st_add_un = EvmStateAdapter::new();
    st_add_un.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let mut st_add_sc = st_add_un.clone();
    let out_add_un = run_single_tx(&mut st_add_un, HyperEvmSpecId::Cancun, false, precompile_addr(0x06), add_in.clone(), 200_000).unwrap();
    let out_add_sc = run_single_tx(&mut st_add_sc, HyperEvmSpecId::Cancun, true, precompile_addr(0x06), add_in, 200_000).unwrap();
    assert_eq!(out_add_un.receipts[0].1.output, g2.to_vec());
    assert_eq!(out_add_sc.receipts[0].1.output, g2.to_vec());
    assert_eq!(out_add_sc.receipts[0].1.gas_used - out_add_un.receipts[0].1.gas_used, 1_350);

    // 3. 0x07 on Osaka (both unscaled 6_000 and scaled 60_000 clear the EIP-7623 floor cleanly): 60_000 - 6_000 = 54_000 delta.
    let mut st_mul_un = EvmStateAdapter::new();
    st_mul_un.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let mut st_mul_sc = st_mul_un.clone();
    let out_mul_un = run_single_tx(&mut st_mul_un, HyperEvmSpecId::Osaka, false, precompile_addr(0x07), mul_in.clone(), 200_000).unwrap();
    let out_mul_sc = run_single_tx(&mut st_mul_sc, HyperEvmSpecId::Osaka, true, precompile_addr(0x07), mul_in, 200_000).unwrap();
    assert_eq!(out_mul_un.receipts[0].1.output, g2.to_vec());
    assert_eq!(out_mul_sc.receipts[0].1.output, g2.to_vec());
    assert_eq!(out_mul_sc.receipts[0].1.gas_used - out_mul_un.receipts[0].1.gas_used, 54_000);

    // 4. Failed 0x06 / 0x07 halts frame with PrecompileFailure (not Fatal block abort!).
    let mut st_fail = EvmStateAdapter::new();
    st_fail.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let mut bad_pt = g1;
    bad_pt[63] = 3;
    let out_fail6 = run_single_tx(&mut st_fail, HyperEvmSpecId::Osaka, false, precompile_addr(0x06), bad_pt.to_vec(), 100_000)
        .expect("invalid 0x06 point halts frame without aborting block");
    assert_eq!(out_fail6.receipts[0].1.exit, ExitKind::Halt(Halt::PrecompileFailure(Some(evm::PrecompileError::Bn254AffineGFailedToCreate))));

    let mut st_fail7 = EvmStateAdapter::new();
    st_fail7.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out_fail7 = run_single_tx(&mut st_fail7, HyperEvmSpecId::Osaka, false, precompile_addr(0x07), bad_pt.to_vec(), 100_000)
        .expect("invalid 0x07 point halts frame without aborting block");
    assert_eq!(out_fail7.receipts[0].1.exit, ExitKind::Halt(Halt::PrecompileFailure(Some(evm::PrecompileError::Bn254AffineGFailedToCreate))));
}

#[test]
fn evm_bytecode_staticcall_executes_0x01_0x06_0x07_and_handles_failure_semantics() {
    // Contract calls:
    //  1. 0x01 (ecrecover) with calldata[0..128] -> slot 0 = recovered word, slot 1 = status
    //  2. 0x06 (bn254_add) with calldata[128..256] -> slot 2 = x, slot 3 = y
    //  3. 0x07 (bn254_mul) with calldata[256..352] -> slot 4 = x, slot 5 = y
    //  4. 0x01 (ecrecover) with invalid empty input (0 bytes) -> slot 6 = status (1!), slot 7 = returndatasize (0!)
    //  5. 0x06 (bn254_add) with invalid point calldata[352..416] -> slot 8 = status (0!), slot 9 = returndatasize (0!)
    let mut code = Vec::new();
    // Copy all calldata (416 = 0x1a0 bytes) into memory[0..0x1a0].
    code.extend_from_slice(&[
        0x61, 0x01, 0xa0, // PUSH2 0x1a0
        0x60, 0x00, // PUSH1 0
        0x60, 0x00, // PUSH1 0
        0x37, // CALLDATACOPY
    ]);
    // 1. STATICCALL(gas, 0x01, 0x00, 0x80, 0x200, 0x20)
    code.extend_from_slice(&[
        0x60, 0x20, 0x61, 0x02, 0x00, 0x60, 0x80, 0x60, 0x00, 0x60, 0x01, 0x5a, 0xfa,
        0x60, 0x01, 0x55, // SSTORE(1, status)
        0x61, 0x02, 0x00, 0x51, 0x60, 0x00, 0x55, // SSTORE(0, mem[0x200])
    ]);
    // 2. STATICCALL(gas, 0x06, 0x80, 0x80, 0x220, 0x40)
    code.extend_from_slice(&[
        0x60, 0x40, 0x61, 0x02, 0x20, 0x60, 0x80, 0x60, 0x80, 0x60, 0x06, 0x5a, 0xfa, 0x50,
        0x61, 0x02, 0x20, 0x51, 0x60, 0x02, 0x55, // SSTORE(2, x)
        0x61, 0x02, 0x40, 0x51, 0x60, 0x03, 0x55, // SSTORE(3, y)
    ]);
    // 3. STATICCALL(gas, 0x07, 0x100, 0x60, 0x260, 0x40)
    code.extend_from_slice(&[
        0x60, 0x40, 0x61, 0x02, 0x60, 0x60, 0x60, 0x61, 0x01, 0x00, 0x60, 0x07, 0x5a, 0xfa, 0x50,
        0x61, 0x02, 0x60, 0x51, 0x60, 0x04, 0x55, // SSTORE(4, x)
        0x61, 0x02, 0x80, 0x51, 0x60, 0x05, 0x55, // SSTORE(5, y)
    ]);
    // 4. STATICCALL(gas, 0x01, 0, 0, 0, 0) -> status=1, returndatasize=0
    code.extend_from_slice(&[
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x01, 0x5a, 0xfa,
        0x60, 0x06, 0x55, // SSTORE(6, status)
        0x3d, 0x60, 0x07, 0x55, // SSTORE(7, RETURNDATASIZE)
    ]);
    // 5. STATICCALL(gas, 0x06, 0x160, 0x40, 0, 0) with off-curve point -> status=0, returndatasize=0
    code.extend_from_slice(&[
        0x60, 0x00, 0x60, 0x00, 0x60, 0x40, 0x61, 0x01, 0x60, 0x60, 0x06, 0x5a, 0xfa,
        0x60, 0x08, 0x55, // SSTORE(8, status)
        0x3d, 0x60, 0x09, 0x55, // SSTORE(9, RETURNDATASIZE)
        0x00, // STOP
    ]);

    let msg_yp = decode_hex32("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad");
    let r_k2 = decode_hex32("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    let s_k2_high =
        decode_hex32("868dd90cf56258c5c76e381a8674702eaa3d439d67ca948357b401ef54905f49");
    let addr_priv1 = decode_hex20("7e5f4552091a69125d5dfcb7b8c2659029395bdf");

    let p7 = decode_hex64(
        "17072b2ed3bb8d759a5325f477629386cb6fc6ecb801bd76983a6b86abffe078 \
         168ada6cd130dd52017bb54bfa19377aadfe3bf05d18f41b77809f7f60d4af9e",
    );
    let p13 = decode_hex64(
        "05e86f8cc8a7a4f10f56093465679f17f8b8c3fdb41469e408b529e030f52f3f \
         2857bd14bbc09767bed8e913d3ccb42b2bc8738f715417dd6f020725d22bcd90",
    );
    let p20 = decode_hex64(
        "29e3af2e9b9fc756f0aad5f65c3e7fa3261511aaccdf6db64bcccd46be00aada \
         1b2d12d6440e9a25be30cef27d46de19bc37a81eee974111ca578bd44e0340a0",
    );
    let mut g1 = [0u8; 64];
    g1[31] = 1;
    g1[63] = 2;
    let g5 = decode_hex64(
        "17c139df0efee0f766bc0204762b774362e4ded88953a39ce849a8a7fa163fa9 \
         01e0559bacb160664764a357af8a9fe70baa9258e0b959273ffc5718c6d4cc7c",
    );
    let mut s_5 = [0u8; 32];
    s_5[31] = 5;
    let mut bad_pt = g1;
    bad_pt[63] = 3;

    let mut calldata = Vec::with_capacity(416);
    calldata.extend_from_slice(&ecrecover_input(&msg_yp, 27, &r_k2, &s_k2_high)); // 0..128
    calldata.extend_from_slice(&p7); // 128..192
    calldata.extend_from_slice(&p13); // 192..256
    calldata.extend_from_slice(&g1); // 256..320
    calldata.extend_from_slice(&s_5); // 320..352
    calldata.extend_from_slice(&bad_pt); // 352..416
    assert_eq!(calldata.len(), 416);

    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    st.set_contract(CALLER_CONTRACT, keccak256(&code), code);

    let out = run_single_tx(&mut st, HyperEvmSpecId::Osaka, false, CALLER_CONTRACT, calldata, 500_000)
        .expect("contract STATICCALL execution must succeed");
    assert_eq!(out.receipts[0].1.exit, ExitKind::Success);

    let slot_val = |idx: u64| st.storage_peek(&CALLER_CONTRACT, &U256::from_u64(idx).to_be_bytes());
    assert_eq!(slot_val(0).as_slice(), padded_address(addr_priv1).as_slice());
    assert_eq!(slot_val(1), U256::from_u64(1).to_be_bytes());
    assert_eq!(slot_val(2), p20[0..32]);
    assert_eq!(slot_val(3), p20[32..64]);
    assert_eq!(slot_val(4), g5[0..32]);
    assert_eq!(slot_val(5), g5[32..64]);
    assert_eq!(slot_val(6), U256::from_u64(1).to_be_bytes(), "invalid ecrecover returns status=1");
    assert_eq!(slot_val(7), U256::ZERO.to_be_bytes(), "invalid ecrecover returns 0 bytes");
    assert_eq!(slot_val(8), U256::ZERO.to_be_bytes(), "invalid bn254_add returns status=0");
    assert_eq!(slot_val(9), U256::ZERO.to_be_bytes(), "invalid bn254_add returns 0 bytes");
}
