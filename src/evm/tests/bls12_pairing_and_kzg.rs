use evm::bls12_381::{
    pairing_required_gas, run_bls12_pairing_check, run_kzg_point_evaluation,
    BLS12_381_FR_MODULUS, BLS12_PAIRING_BASE_GAS, BLS12_PAIRING_PER_PAIR_GAS,
    KZG_POINT_EVALUATION_GAS, KZG_POINT_EVALUATION_OUTPUT, KZG_VERSIONED_HASH_VERSION,
};
use evm::interpreter::PrecompileResult;
use evm::sha256::sha256;
use evm::{
    build_evm_block_and_apply_l1_effects, keccak256, Address, EvmAccountRecord, EvmBlockKind,
    EvmStateAdapter, ExecError, ExecutorConfig, ExitKind, Halt, HyperEvmBlockEnv,
    HyperEvmPrecompiles, HyperEvmSpecId, Precompiles, Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const CALLER_CONTRACT: Address = [0xcc; 20];
const GWEI: u64 = 1_000_000_000;

const FP_P_HEX: &str =
    "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";

// Uncompressed G1 / G2 generators, multiples, negations, and off-subgroup points (48B BE limbs).
const G1_X_HEX: &str =
    "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
const G1_Y_HEX: &str =
    "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";
const G1_NEG_Y_HEX: &str =
    "114d1d6855d545a8aa7d76c8cf2e21f267816aef1db507c96655b9d5caac42364e6f38ba0ecb751bad54dcd6b939c2ca";
const G1_2X_HEX: &str =
    "0572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e";
const G1_2Y_HEX: &str =
    "166a9d8cabc673a322fda673779d8e3822ba3ecb8670e461f73bb9021d5fd76a4c56d9d4cd16bd1bba86881979749d28";
const G1_3X_HEX: &str =
    "09ece308f9d1f0131765212deca99697b112d61f9be9a5f1f3780a51335b3ff981747a0b2ca2179b96d2c0c9024e5224";
const G1_3Y_HEX: &str =
    "032b80d3a6f5b09f8a84623389c5f80ca69a0cddabc3097f9d9c27310fd43be6e745256c634af45ca3473b0590ae30d1";
const G1_OFF_X_HEX: &str =
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004";
const G1_OFF_Y_HEX: &str =
    "0a989badd40d6212b33cffc3f3763e9bc760f988c9926b26da9dd85e928483446346b8ed00e1de5d5ea93e354abe706c";

const G2_X0_HEX: &str =
    "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8";
const G2_X1_HEX: &str =
    "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e";
const G2_Y0_HEX: &str =
    "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801";
const G2_Y1_HEX: &str =
    "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be";
const G2_NEG_Y0_HEX: &str =
    "0d1b3cc2c7027888be51d9ef691d77bcb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa";
const G2_NEG_Y1_HEX: &str =
    "13fa4d4a0ad8b1ce186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed";
const G2_3_HEX: &str = concat!(
    "122915c824a0857e2ee414a3dccb23ae691ae54329781315a0c75df1c04d6d7a50a030fc866f09d516020ef82324afae",
    "09380275bbc8e5dcea7dc4dd7e0550ff2ac480905396eda55062650f8d251c96eb480673937cc6d9d6a44aaa56ca66dc",
    "0b21da7955969e61010c7a1abc1a6f0136961d1e3b20b1a7326ac738fef5c721479dfd948b52fdf2455e44813ecfd892",
    "08f239ba329b3967fe48d718a36cfe5f62a7e42e0bf1c1ed714150a166bfbd6bcf6b3b58b975b9edea56d53f23a0e849",
);
const G2_OFF_HEX: &str = concat!(
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
    "17faa6201231304f270b858dad9462089f2a5b83388e4b10773abc1eef6d193b9fce4e8ea2d9d28e3c3a315aa7de14ca",
    "00cc12449be6ac4e7f367e7242250427c4fb4c39325d3164ad397c1837a90f0ea1a534757df374dd6569345eb41ed76e",
);

// Real Ethereum Mainnet KZG Ceremony compressed G1 points verified against #115's 0x9423b0 G2_TAU:
/// Compressed `G1` generator (`c_flag=1, b_flag=0, a_flag=0`).
const G1_GEN_COMPRESSED_HEX: &str =
    "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
/// Compressed Ethereum Mainnet `[tau]_1` (`c_flag=1, b_flag=0, a_flag=1`).
const G1_TAU_COMPRESSED_HEX: &str =
    "ad3eb50121139aa34db1d545093ac9374ab7bca2c0f3bf28e27c8dcd8fc7cb42d25926fc0c97b336e9f0fb35e5a04c81";
/// Compressed commitment `C = [3*tau^2 + 5*tau + 7]_1` for `p(X) = 3X^2 + 5X + 7`.
const KZG_DEG2_C_HEX: &str =
    "aef231b6b456fa731c3b7cb58fa8ea8318668eabb2f89fd9310a0d4dd64419ae85b79ea1994b30f2a32a45bbbcb7bdd2";
/// Compressed proof `Q = [3*tau + 38]_1` for `p(11) = 425`.
const KZG_DEG2_Q_Z11_HEX: &str =
    "a709792ef53378212880593eba4f2e987577fe11f2fb9914b798c6c17b31487662f5b0ae133b0163bd17f2d2ac9c9737";
/// Compressed proof `Q = [3*tau + 2]_1` for `p(r - 1) = 5`.
const KZG_DEG2_Q_ZNEG1_HEX: &str =
    "b035021c0f860f9188d5f0f27dd7db1a9c6b3a15060347069017eeb0c077a350a0e8de6996e2bd5dd590af579fe43948";
/// Compressed on-curve OFF-SUBGROUP G1 point `P_off` (`x = 4`).
const G1_OFF_COMPRESSED_HEX: &str =
    "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004";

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

fn decode_48(hex: &str) -> [u8; 48] {
    let v = decode_hex(hex);
    let mut out = [0u8; 48];
    out.copy_from_slice(&v);
    out
}

fn pad64_hex(hex48: &str) -> [u8; 64] {
    let raw = decode_hex(hex48);
    assert_eq!(raw.len(), 48);
    let mut out = [0u8; 64];
    out[16..64].copy_from_slice(&raw);
    out
}

fn encode_g1_hex(x_hex: &str, y_hex: &str) -> [u8; 128] {
    let mut out = [0u8; 128];
    out[0..64].copy_from_slice(&pad64_hex(x_hex));
    out[64..128].copy_from_slice(&pad64_hex(y_hex));
    out
}

fn encode_g2_hex(x0: &str, x1: &str, y0: &str, y1: &str) -> [u8; 256] {
    let mut out = [0u8; 256];
    out[0..64].copy_from_slice(&pad64_hex(x0));
    out[64..128].copy_from_slice(&pad64_hex(x1));
    out[128..192].copy_from_slice(&pad64_hex(y0));
    out[192..256].copy_from_slice(&pad64_hex(y1));
    out
}

fn encode_g2_hex_concat(hex192: &str) -> [u8; 256] {
    let raw = decode_hex(hex192);
    assert_eq!(raw.len(), 192);
    let mut out = [0u8; 256];
    for i in 0..4 {
        out[i * 64 + 16..(i + 1) * 64].copy_from_slice(&raw[i * 48..(i + 1) * 48]);
    }
    out
}

fn scalar_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&v.to_be_bytes());
    out
}

fn kzg_versioned_hash(commitment: &[u8; 48]) -> [u8; 32] {
    let mut h = sha256(commitment);
    h[0] = KZG_VERSIONED_HASH_VERSION;
    h
}

fn build_kzg_input(z: &[u8; 32], y: &[u8; 32], commitment: &[u8; 48], proof: &[u8; 48]) -> [u8; 192] {
    let vh = kzg_versioned_hash(commitment);
    let mut out = [0u8; 192];
    out[0..32].copy_from_slice(&vh);
    out[32..64].copy_from_slice(z);
    out[64..96].copy_from_slice(y);
    out[96..144].copy_from_slice(commitment);
    out[144..192].copy_from_slice(proof);
    out
}

fn concat_bytes(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

fn word_bool(val: bool) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    if val {
        out[31] = 1;
    }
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
fn bls12_pairing_0x0f_vectors_bilinearity_infinity_subgroup_and_precedence() {
    let g1 = encode_g1_hex(G1_X_HEX, G1_Y_HEX);
    let neg_g1 = encode_g1_hex(G1_X_HEX, G1_NEG_Y_HEX);
    let g1_2 = encode_g1_hex(G1_2X_HEX, G1_2Y_HEX);
    let g1_3 = encode_g1_hex(G1_3X_HEX, G1_3Y_HEX);
    let g1_inf = [0u8; 128];
    let p_off = encode_g1_hex(G1_OFF_X_HEX, G1_OFF_Y_HEX);

    let g2 = encode_g2_hex(G2_X0_HEX, G2_X1_HEX, G2_Y0_HEX, G2_Y1_HEX);
    let neg_g2 = encode_g2_hex(G2_X0_HEX, G2_X1_HEX, G2_NEG_Y0_HEX, G2_NEG_Y1_HEX);
    let g2_3 = encode_g2_hex_concat(G2_3_HEX);
    let g2_inf = [0u8; 256];
    let q_off = encode_g2_hex_concat(G2_OFF_HEX);

    let gas1 = pairing_required_gas(1).unwrap();
    let gas2 = pairing_required_gas(2).unwrap();
    let gas3 = pairing_required_gas(3).unwrap();
    assert_eq!(gas1, BLS12_PAIRING_BASE_GAS + BLS12_PAIRING_PER_PAIR_GAS);
    assert_eq!(gas1, 70_300);
    assert_eq!(gas2, 102_900);
    assert_eq!(gas3, 135_500);
    assert_eq!(pairing_required_gas(0), None);

    // 1. Non-degeneracy: e(G1, G2) != 1.
    let p1 = concat_bytes(&[&g1, &g2]);
    assert_eq!(run_bls12_pairing_check(&p1, gas1 - 1), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bls12_pairing_check(&p1, gas1),
        PrecompileResult::Ok { gas_used: gas1, output: word_bool(false) }
    );

    // 2. Bilinearity: e(G1, G2) * e(-G1, G2) == 1 and e(G1, G2) * e(G1, -G2) == 1.
    let cancel_g1 = concat_bytes(&[&g1, &g2, &neg_g1, &g2]);
    assert_eq!(run_bls12_pairing_check(&cancel_g1, gas2 - 1), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bls12_pairing_check(&cancel_g1, gas2),
        PrecompileResult::Ok { gas_used: gas2, output: word_bool(true) }
    );
    let cancel_g2 = concat_bytes(&[&g1, &g2, &g1, &neg_g2]);
    assert_eq!(
        run_bls12_pairing_check(&cancel_g2, gas2),
        PrecompileResult::Ok { gas_used: gas2, output: word_bool(true) }
    );

    // 3. 2-pair bilinearity: e(2*G1, 3*G2) * e(3*G1, -G2) * e(3*G1, -G2) == e(6*G1, G2) * e(-6*G1, G2) == 1.
    let neg_g2_copy = neg_g2;
    let bil_3 = concat_bytes(&[&g1_2, &g2_3, &g1_3, &neg_g2, &g1_3, &neg_g2_copy]);
    assert_eq!(run_bls12_pairing_check(&bil_3, gas3 - 1), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bls12_pairing_check(&bil_3, gas3),
        PrecompileResult::Ok { gas_used: gas3, output: word_bool(true) }
    );

    // 4. Infinity pairs: (O, O) == 1, (O, G2) == 1, (G1, O) == 1, and mixed with active pairs.
    for inp in [
        concat_bytes(&[&g1_inf, &g2_inf]),
        concat_bytes(&[&g1_inf, &g2]),
        concat_bytes(&[&g1, &g2_inf]),
    ] {
        assert_eq!(
            run_bls12_pairing_check(&inp, gas1),
            PrecompileResult::Ok { gas_used: gas1, output: word_bool(true) }
        );
    }
    let mixed_false = concat_bytes(&[&g1, &g2, &g1_inf, &g2_inf]);
    assert_eq!(
        run_bls12_pairing_check(&mixed_false, gas2),
        PrecompileResult::Ok { gas_used: gas2, output: word_bool(false) }
    );
    let mixed_true = concat_bytes(&[&g1, &g2, &g1_inf, &g2, &neg_g1, &g2]);
    assert_eq!(
        run_bls12_pairing_check(&mixed_true, gas3),
        PrecompileResult::Ok { gas_used: gas3, output: word_bool(true) }
    );

    // 5. #115 `0x5c1b09e..0x5c1b0bb`: empty & non-multiple-of-384 length rejected BEFORE gas (even gas=0)!
    for bad_len in [0usize, 1, 128, 256, 383, 385, 767, 769] {
        assert!(matches!(run_bls12_pairing_check(&vec![0u8; bad_len], 0), PrecompileResult::Failed(Some(_))));
    }

    // 6. Gas checked BEFORE point decoding: invalid 384B payload at gas1 - 1 -> OOG, at gas1 -> Failed.
    let bad_384 = vec![0xffu8; 384];
    assert_eq!(run_bls12_pairing_check(&bad_384, gas1 - 1), PrecompileResult::OutOfGas);
    assert!(matches!(run_bls12_pairing_check(&bad_384, gas1), PrecompileResult::Failed(Some(_))));

    // 7. Critical #115 `0x5c1d370..0x5c1e100` rule: ALL inputs must be valid & in subgroup EVEN WHEN PAIRED WITH INFINITY!
    for invalid_pair in [
        concat_bytes(&[&p_off, &g2_inf]),
        concat_bytes(&[&g1_inf, &q_off]),
        concat_bytes(&[&p_off, &g2]),
        concat_bytes(&[&g1, &q_off]),
    ] {
        assert!(matches!(run_bls12_pairing_check(&invalid_pair, gas1), PrecompileResult::Failed(Some(_))));
    }

    // Non-zero top-16 pad or >= p on G1 or G2 paired with infinity must also fail.
    let mut bad_g1_pad = g1;
    bad_g1_pad[15] = 1;
    assert!(matches!(run_bls12_pairing_check(&concat_bytes(&[&bad_g1_pad, &g2_inf]), gas1), PrecompileResult::Failed(Some(_))));
    let mut bad_g2_p = g2;
    bad_g2_p[0..64].copy_from_slice(&pad64_hex(FP_P_HEX));
    assert!(matches!(run_bls12_pairing_check(&concat_bytes(&[&g1_inf, &bad_g2_p]), gas1), PrecompileResult::Failed(Some(_))));
}

#[test]
fn kzg_0x0a_mainnet_degree0_degree1_degree2_proofs_and_negative_controls() {
    let mut comp_inf = [0u8; 48];
    comp_inf[0] = 0xc0;
    let g1_gen_c = decode_48(G1_GEN_COMPRESSED_HEX);
    let g1_tau_c = decode_48(G1_TAU_COMPRESSED_HEX);
    let deg2_c = decode_48(KZG_DEG2_C_HEX);
    let deg2_q_z11 = decode_48(KZG_DEG2_Q_Z11_HEX);
    let deg2_q_zneg1 = decode_48(KZG_DEG2_Q_ZNEG1_HEX);
    let p_off_c = decode_48(G1_OFF_COMPRESSED_HEX);

    // r - 1 (canonical Fr element representing -1 mod r).
    let mut r_minus_1 = BLS12_381_FR_MODULUS;
    r_minus_1[31] -= 1;

    // 1. Constant zero polynomial p(X) = 0: C = O, Q = O, y = 0, any canonical z < r.
    for z in [scalar_u64(0), scalar_u64(42), r_minus_1] {
        let inp = build_kzg_input(&z, &scalar_u64(0), &comp_inf, &comp_inf);
        assert_eq!(
            run_kzg_point_evaluation(&inp, KZG_POINT_EVALUATION_GAS),
            PrecompileResult::Ok {
                gas_used: KZG_POINT_EVALUATION_GAS,
                output: KZG_POINT_EVALUATION_OUTPUT.to_vec(),
            }
        );
    }

    // 2. Constant polynomial p(X) = 1: C = G1 (a_flag=0), Q = O, y = 1, z = 999.
    let inp_const1 = build_kzg_input(&scalar_u64(999), &scalar_u64(1), &g1_gen_c, &comp_inf);
    assert_eq!(
        run_kzg_point_evaluation(&inp_const1, KZG_POINT_EVALUATION_GAS),
        PrecompileResult::Ok {
            gas_used: KZG_POINT_EVALUATION_GAS,
            output: KZG_POINT_EVALUATION_OUTPUT.to_vec(),
        }
    );

    // 3. Real Mainnet degree-1 polynomial p(X) = X: C = [tau]_1 (a_flag=1), Q = G1, y = z.
    for z in [scalar_u64(0), scalar_u64(123_456_789), r_minus_1] {
        let inp = build_kzg_input(&z, &z, &g1_tau_c, &g1_gen_c);
        assert_eq!(
            run_kzg_point_evaluation(&inp, KZG_POINT_EVALUATION_GAS),
            PrecompileResult::Ok {
                gas_used: KZG_POINT_EVALUATION_GAS,
                output: KZG_POINT_EVALUATION_OUTPUT.to_vec(),
            }
        );
    }

    // 4. Real Mainnet degree-2 polynomial p(X) = 3X^2 + 5X + 7 against #115's 0x9423b0 G2_TAU!
    let inp_deg2_z11 = build_kzg_input(&scalar_u64(11), &scalar_u64(425), &deg2_c, &deg2_q_z11);
    assert_eq!(
        run_kzg_point_evaluation(&inp_deg2_z11, KZG_POINT_EVALUATION_GAS),
        PrecompileResult::Ok {
            gas_used: KZG_POINT_EVALUATION_GAS,
            output: KZG_POINT_EVALUATION_OUTPUT.to_vec(),
        }
    );
    let inp_deg2_zneg1 = build_kzg_input(&r_minus_1, &scalar_u64(5), &deg2_c, &deg2_q_zneg1);
    assert_eq!(
        run_kzg_point_evaluation(&inp_deg2_zneg1, KZG_POINT_EVALUATION_GAS),
        PrecompileResult::Ok {
            gas_used: KZG_POINT_EVALUATION_GAS,
            output: KZG_POINT_EVALUATION_OUTPUT.to_vec(),
        }
    );

    // 5. Cryptographic negative controls on the real Mainnet degree-2 proof:
    // wrong y (426), wrong z (12), swapped proof, negated proof (sort bit flipped).
    assert!(matches!(run_kzg_point_evaluation(
            &build_kzg_input(&scalar_u64(11), &scalar_u64(426), &deg2_c, &deg2_q_z11),
            KZG_POINT_EVALUATION_GAS,
        ), PrecompileResult::Failed(Some(_))));
    assert!(matches!(run_kzg_point_evaluation(
            &build_kzg_input(&scalar_u64(12), &scalar_u64(425), &deg2_c, &deg2_q_z11),
            KZG_POINT_EVALUATION_GAS,
        ), PrecompileResult::Failed(Some(_))));
    assert!(matches!(run_kzg_point_evaluation(
            &build_kzg_input(&scalar_u64(11), &scalar_u64(425), &deg2_c, &deg2_q_zneg1),
            KZG_POINT_EVALUATION_GAS,
        ), PrecompileResult::Failed(Some(_))));
    let mut neg_proof = deg2_q_z11;
    neg_proof[0] ^= 0x20; // flip sort bit -> -proof
    assert!(matches!(run_kzg_point_evaluation(
            &build_kzg_input(&scalar_u64(11), &scalar_u64(425), &deg2_c, &neg_proof),
            KZG_POINT_EVALUATION_GAS,
        ), PrecompileResult::Failed(Some(_))));

    // 6. #115 `0x5c3ae31..0x5c3ae3e`: gas (50_000) checked BEFORE length (192)!
    for bad_len in [0usize, 32, 191, 193] {
        let bad = vec![0u8; bad_len];
        assert_eq!(
            run_kzg_point_evaluation(&bad, KZG_POINT_EVALUATION_GAS - 1),
            PrecompileResult::OutOfGas
        );
        assert!(matches!(run_kzg_point_evaluation(&bad, KZG_POINT_EVALUATION_GAS), PrecompileResult::Failed(Some(_))));
    }

    // 7. Versioned hash checks (`0x5c3ae7d..0x5c3aeb1`): bad version byte or mutated digest -> Failed.
    for mut_idx in [0usize, 1, 31] {
        let mut bad_vh = inp_deg2_z11;
        bad_vh[mut_idx] ^= 0x01;
        assert!(matches!(run_kzg_point_evaluation(&bad_vh, KZG_POINT_EVALUATION_GAS), PrecompileResult::Failed(Some(_))));
    }

    // 8. Strict Fr bounds (`0x5c1aec0`): z >= r or y >= r MUST be rejected (not reduced mod r)!
    let mut r_plus_1 = BLS12_381_FR_MODULUS;
    r_plus_1[31] += 1;
    for bad_scalar in [BLS12_381_FR_MODULUS, r_plus_1, [0xff; 32]] {
        let bad_z = build_kzg_input(&bad_scalar, &scalar_u64(0), &comp_inf, &comp_inf);
        assert!(matches!(run_kzg_point_evaluation(&bad_z, KZG_POINT_EVALUATION_GAS), PrecompileResult::Failed(Some(_))));
        let bad_y = build_kzg_input(&scalar_u64(0), &bad_scalar, &comp_inf, &comp_inf);
        assert!(matches!(run_kzg_point_evaluation(&bad_y, KZG_POINT_EVALUATION_GAS), PrecompileResult::Failed(Some(_))));
    }

    // 9. Zcash compressed G1 edge cases (tested on BOTH commitment and proof, with matching versioned hash):
    // - missing compression bit (c_flag=0)
    let mut no_cflag = g1_gen_c;
    no_cflag[0] &= 0x7f;
    // - infinity with sort bit set (0xe0 00..00)
    let mut inf_with_sort = [0u8; 48];
    inf_with_sort[0] = 0xe0;
    // - infinity with non-zero payload (0xc0 00..01)
    let mut inf_nonzero = [0u8; 48];
    inf_nonzero[0] = 0xc0;
    inf_nonzero[47] = 1;
    // - non-canonical x == p
    let mut x_eq_p = decode_48(FP_P_HEX);
    x_eq_p[0] |= 0x80;
    // - non-square x = 1 (1^3 + 4 = 5 is QNR mod p)
    let mut x_nonsq = [0u8; 48];
    x_nonsq[0] = 0x80;
    x_nonsq[47] = 1;

    for bad_g1 in [no_cflag, inf_with_sort, inf_nonzero, x_eq_p, x_nonsq, p_off_c] {
        let bad_comm = build_kzg_input(&scalar_u64(0), &scalar_u64(0), &bad_g1, &comp_inf);
        assert!(matches!(run_kzg_point_evaluation(&bad_comm, KZG_POINT_EVALUATION_GAS), PrecompileResult::Failed(Some(_))));
        let bad_prf = build_kzg_input(&scalar_u64(0), &scalar_u64(0), &comp_inf, &bad_g1);
        assert!(matches!(run_kzg_point_evaluation(&bad_prf, KZG_POINT_EVALUATION_GAS), PrecompileResult::Failed(Some(_))));
    }
}

#[test]
fn spec_gating_scaled_div40_kzg_unscaled_pairing_and_evm_staticcall() {
    let kzg_addr = precompile_addr(0x0a);
    let pair_addr = precompile_addr(0x0f);

    // 1. Spec gating: Paris has neither; Cancun has 0x0a only; Prague+ has both.
    let paris = HyperEvmPrecompiles { spec: HyperEvmSpecId::Paris, read_provider: None };
    assert!(!paris.is_precompile(&kzg_addr));
    assert!(!paris.is_precompile(&pair_addr));

    let cancun = HyperEvmPrecompiles { spec: HyperEvmSpecId::Cancun, read_provider: None };
    assert!(cancun.is_precompile(&kzg_addr));
    assert!(cancun.warm_addresses().contains(&kzg_addr));
    assert!(!cancun.is_precompile(&pair_addr));

    for spec in [HyperEvmSpecId::Prague, HyperEvmSpecId::Osaka, HyperEvmSpecId::Amsterdam] {
        let pre = HyperEvmPrecompiles { spec, read_provider: None };
        assert!(pre.is_precompile(&kzg_addr));
        assert!(pre.is_precompile(&pair_addr));
        let warm = pre.warm_addresses();
        assert!(warm.contains(&kzg_addr));
        assert!(warm.contains(&pair_addr));
    }

    // 2. #115 `0x46a0eb0 -> 0x6493020 -> 0x5c3afb0`: 0x0a is SCALED by divisor 40 (2_000_000 gas)!
    let deg2_inp = build_kzg_input(
        &scalar_u64(11),
        &scalar_u64(425),
        &decode_48(KZG_DEG2_C_HEX),
        &decode_48(KZG_DEG2_Q_Z11_HEX),
    );
    let mut unscaled_cancun = HyperEvmPrecompiles { spec: HyperEvmSpecId::Cancun, read_provider: None };
    let mut scaled_cancun =
        HyperEvmPrecompiles { spec: HyperEvmSpecId::Cancun, read_provider: None }.with_scaled(true);

    assert_eq!(unscaled_cancun.run(&kzg_addr, &deg2_inp, 49_999), Ok(PrecompileResult::OutOfGas));
    assert_eq!(
        unscaled_cancun.run(&kzg_addr, &deg2_inp, 50_000),
        Ok(PrecompileResult::Ok {
            gas_used: 50_000,
            output: KZG_POINT_EVALUATION_OUTPUT.to_vec(),
        })
    );
    assert_eq!(scaled_cancun.run(&kzg_addr, &deg2_inp, 1_999_999), Ok(PrecompileResult::OutOfGas));
    assert_eq!(
        scaled_cancun.run(&kzg_addr, &deg2_inp, 2_000_000),
        Ok(PrecompileResult::Ok {
            gas_used: 2_000_000,
            output: KZG_POINT_EVALUATION_OUTPUT.to_vec(),
        })
    );
    // Scaled 0x0a still checks gas (2_000_000) BEFORE length (192).
    assert_eq!(scaled_cancun.run(&kzg_addr, &[], 1_999_999), Ok(PrecompileResult::OutOfGas));
    assert!(matches!(scaled_cancun.run(&kzg_addr, &[], 2_000_000), Ok(PrecompileResult::Failed(None))));

    // 3. 0x0f Pairing is UNSCALED even when scaled_active == true.
    let g1 = encode_g1_hex(G1_X_HEX, G1_Y_HEX);
    let neg_g1 = encode_g1_hex(G1_X_HEX, G1_NEG_Y_HEX);
    let g2 = encode_g2_hex(G2_X0_HEX, G2_X1_HEX, G2_Y0_HEX, G2_Y1_HEX);
    let pair_inp = concat_bytes(&[&g1, &g2, &neg_g1, &g2]);
    let mut scaled_prague =
        HyperEvmPrecompiles { spec: HyperEvmSpecId::Prague, read_provider: None }.with_scaled(true);
    assert_eq!(
        scaled_prague.run(&pair_addr, &pair_inp, 102_900),
        Ok(PrecompileResult::Ok { gas_used: 102_900, output: word_bool(true) })
    );

    // 4. End-to-end EVM STATICCALL proxy through build_evm_block_and_apply_l1_effects!
    // calldatacopy(0, 0, calldatasize); pop(staticcall(gas, target, 0, calldatasize, 0, 0));
    // returndatacopy(0, 0, returndatasize); return(0, returndatasize)
    let make_proxy = |target: u8| -> Vec<u8> {
        vec![
            0x36, 0x5f, 0x5f, 0x37, 0x5f, 0x5f, 0x36, 0x5f, 0x60, target, 0x5a, 0xfa, 0x50, 0x3d,
            0x5f, 0x5f, 0x3e, 0x3d, 0x5f, 0xf3,
        ]
    };

    // 0x0a KZG via STATICCALL: unscaled vs scaled (exact +1_950_000 gas delta!).
    let proxy_kzg = make_proxy(0x0a);
    let mut st_ku = EvmStateAdapter::new();
    st_ku.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    st_ku.set_contract(CALLER_CONTRACT, keccak256(&proxy_kzg), proxy_kzg.clone());
    let out_ku = run_single_tx(
        &mut st_ku,
        HyperEvmSpecId::Prague,
        false,
        CALLER_CONTRACT,
        deg2_inp.to_vec(),
        3_000_000,
    )
    .expect("unscaled KZG STATICCALL must succeed");
    assert_eq!(out_ku.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out_ku.receipts[0].1.output, KZG_POINT_EVALUATION_OUTPUT);

    let mut st_ks = EvmStateAdapter::new();
    st_ks.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    st_ks.set_contract(CALLER_CONTRACT, keccak256(&proxy_kzg), proxy_kzg);
    let out_ks = run_single_tx(
        &mut st_ks,
        HyperEvmSpecId::Prague,
        true,
        CALLER_CONTRACT,
        deg2_inp.to_vec(),
        3_000_000,
    )
    .expect("scaled KZG STATICCALL must succeed");
    assert_eq!(out_ks.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out_ks.receipts[0].1.output, KZG_POINT_EVALUATION_OUTPUT);
    assert_eq!(out_ks.receipts[0].1.gas_used - out_ku.receipts[0].1.gas_used, 2_000_000 - 50_000);

    // 0x0f Pairing via STATICCALL: identical gas unscaled vs scaled!
    let proxy_pair = make_proxy(0x0f);
    let mut st_pu = EvmStateAdapter::new();
    st_pu.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    st_pu.set_contract(CALLER_CONTRACT, keccak256(&proxy_pair), proxy_pair.clone());
    let out_pu = run_single_tx(
        &mut st_pu,
        HyperEvmSpecId::Prague,
        false,
        CALLER_CONTRACT,
        pair_inp.clone(),
        500_000,
    )
    .expect("unscaled Pairing STATICCALL must succeed");
    assert_eq!(out_pu.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out_pu.receipts[0].1.output, word_bool(true));

    let mut st_ps = EvmStateAdapter::new();
    st_ps.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    st_ps.set_contract(CALLER_CONTRACT, keccak256(&proxy_pair), proxy_pair);
    let out_ps = run_single_tx(
        &mut st_ps,
        HyperEvmSpecId::Prague,
        true,
        CALLER_CONTRACT,
        pair_inp,
        500_000,
    )
    .expect("scaled Pairing STATICCALL must succeed");
    assert_eq!(out_ps.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out_ps.receipts[0].1.output, word_bool(true));
    assert_eq!(out_ps.receipts[0].1.gas_used, out_pu.receipts[0].1.gas_used);

    // Invalid KZG proof halts direct call with PrecompileFailure (not Fatal).
    let mut st_fail = EvmStateAdapter::new();
    st_fail.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    let out_fail = run_single_tx(
        &mut st_fail,
        HyperEvmSpecId::Cancun,
        false,
        kzg_addr,
        vec![0u8; 192],
        200_000,
    )
    .expect("invalid KZG input halts frame cleanly");
    assert_eq!(out_fail.receipts[0].1.exit, ExitKind::Halt(Halt::PrecompileFailure(Some(evm::PrecompileError::BlobMismatchedVersion))));
}
