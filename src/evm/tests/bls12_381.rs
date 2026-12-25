use evm::bls12_381::{
    msm_required_gas, run_bls12_g1_add, run_bls12_g1_msm, run_bls12_g2_add, run_bls12_g2_msm,
    run_bls12_map_fp2_to_g2, run_bls12_map_fp_to_g1, BLS12_G1_ADD_GAS, BLS12_G1_MUL_GAS,
    BLS12_G2_ADD_GAS, BLS12_G2_MUL_GAS, BLS12_MAP_FP2_TO_G2_GAS, BLS12_MAP_FP_TO_G1_GAS,
    G1_MSM_DISCOUNTS, G2_MSM_DISCOUNTS,
};
use evm::interpreter::PrecompileResult;
use evm::{
    build_evm_block_and_apply_l1_effects, keccak256, Address, EvmAccountRecord, EvmBlockKind,
    EvmStateAdapter, ExecError, ExecutorConfig, ExitKind, Halt, HyperEvmBlockEnv,
    HyperEvmPrecompiles, HyperEvmSpecId, Precompiles, Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const CALLER_CONTRACT: Address = [0xbb; 20];
const GWEI: u64 = 1_000_000_000;

/// BLS12-381 base field prime `p` (48-byte big-endian).
const FP_P_HEX: &str =
    "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";
/// `p - 1` (48-byte big-endian).
const FP_P_MINUS_1_HEX: &str =
    "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaaa";
/// BLS12-381 scalar field subgroup order `r` (32-byte big-endian).
const FR_R_HEX: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
/// `r + 1` (32-byte big-endian).
const FR_R_PLUS_1_HEX: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002";

/// Standard BLS12-381 `G1` generator `(x, y)` (48-byte BE each).
const G1_X_HEX: &str =
    "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
const G1_Y_HEX: &str =
    "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";
/// `-G1.y = p - G1.y`.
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

const G1_52X_HEX: &str =
    "0fbdab59d6171f31107ff330af9f2c1a8078bb630abe379868670c61f8fa5f05a27c78f6a1fd80cde658417ef5d6a951";
const G1_52Y_HEX: &str =
    "040f49cbb35f535d2cdab3704eba01a25a3c7d8a60c4f886d8442c4dbf4a692a66f96feb03b44868c3ec8323cf649e7d";

const G1_MAX256_X_HEX: &str =
    "16ea601ca88f7d3489479129b258960b4c1df37194d30803627c30c34252679a0ada1a51bc7a4006a4f0564050d31746";
const G1_MAX256_Y_HEX: &str =
    "039e394a6f95c4a2f27bf38f950b2af8d2aa8e0c4a1ffbe9ca518d1bedb573e310fba8f436aec3a3c8f2655fad5e2013";

/// On-curve OFF-SUBGROUP G1 point `P_off` (`x = 4`, `P_off in E1(F_p) \ G1[r]`) and `2 * P_off`.
const G1_OFF_X_HEX: &str =
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004";
const G1_OFF_Y_HEX: &str =
    "0a989badd40d6212b33cffc3f3763e9bc760f988c9926b26da9dd85e928483446346b8ed00e1de5d5ea93e354abe706c";
const G1_OFF2_X_HEX: &str =
    "061e5e9176f0eaf720bb36853d02bf41bd493ef21b2e5ec39fcf409e5829a353cafb4b4afc8c3c3c2bc3878787877374";
const G1_OFF2_Y_HEX: &str =
    "03dce838b58d784d9e663fdf809f630c630692751c8af8af9b42d50ff90694b2e211bc0c19a333160a1ee6891b38838e";

/// Standard BLS12-381 `G2` generator `(x0, x1, y0, y1)` (`c0 || c1` EIP-2537 order).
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

const G2_2_HEX: &str = concat!(
    "1638533957d540a9d2370f17cc7ed5863bc0b995b8825e0ee1ea1e1e4d00dbae81f14b0bf3611b78c952aacab827a053",
    "0a4edef9c1ed7f729f520e47730a124fd70662a904ba1074728114d1031e1572c6c886f6b57ec72a6178288c47c33577",
    "0468fb440d82b0630aeb8dca2b5256789a66da69bf91009cbfe6bd221e47aa8ae88dece9764bf3bd999d95d71e4c9899",
    "0f6d4552fa65dd2638b361543f887136a43253d9c66c411697003f7a13c308f5422e1aa0a59c8967acdefd8b6e36ccf3",
);
const G2_3_HEX: &str = concat!(
    "122915c824a0857e2ee414a3dccb23ae691ae54329781315a0c75df1c04d6d7a50a030fc866f09d516020ef82324afae",
    "09380275bbc8e5dcea7dc4dd7e0550ff2ac480905396eda55062650f8d251c96eb480673937cc6d9d6a44aaa56ca66dc",
    "0b21da7955969e61010c7a1abc1a6f0136961d1e3b20b1a7326ac738fef5c721479dfd948b52fdf2455e44813ecfd892",
    "08f239ba329b3967fe48d718a36cfe5f62a7e42e0bf1c1ed714150a166bfbd6bcf6b3b58b975b9edea56d53f23a0e849",
);
const G2_52_HEX: &str = concat!(
    "076147fc1a30a666d36b43fa11419b6fa517b642c143cc2ad863426f2c7832c9c9fb62fd3c6f9dc94801523782f9b37b",
    "12f4b28115b81c38e3bbf17cf69059247c386ecccbaed914cbf1417f24431096f49191365acd1aafeffe8c4489a89415",
    "164aaf1243752293eb1376a3448bc1941c8b25df7cfd0bcb708514d7f477439817f367d8ffbf02b95629d336e7da1574",
    "0e46ddd6615bd3583b69fe7156087f35ed4b8896375ccd7f52459f56836fa38e0b596d289800df74c3a361e813b24550",
);
const G2_MAX256_HEX: &str = concat!(
    "1894914549a2c52cf2780a07ca06db9147bf7b6a8ca3bc54915a6b3173986be41448500d2f103b6b51c59d71cb8ffcff",
    "103fce7f3245b093eb614cb59dadb177f3462b162204f785dda90bdc1b5a34bf93ad1b41289bea4a9a944887974cfda2",
    "0a37200b9f3309d4c123ef920f20424e10d075f130057e3d4e7390b4eaca02d59e46171ef74907370b6277418252ff88",
    "170fc445500aeebc2a728d9c10a760f94e4076091493430284434c67e1bd5561516c1ad102430cd7c115fe7903e95e96",
);

/// On-curve OFF-SUBGROUP G2 point `Q_off` (`x = 1 + u`, `Q_off in E2(F_{p^2}) \ G2[r]`) and `2 * Q_off`.
const G2_OFF_HEX: &str = concat!(
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
    "17faa6201231304f270b858dad9462089f2a5b83388e4b10773abc1eef6d193b9fce4e8ea2d9d28e3c3a315aa7de14ca",
    "00cc12449be6ac4e7f367e7242250427c4fb4c39325d3164ad397c1837a90f0ea1a534757df374dd6569345eb41ed76e",
);
const G2_OFF2_HEX: &str = concat!(
    "0919f97860ecc3e933e3477fcac0e2e4fcc35a6e886e935c97511685232456263def6665f143ccccb44c733333331553",
    "18b4376b50398178fa8d78ed2654b0ffd2a487be4dbe6b69086e61b283f4e9d58389cccb8edc99995718a66666661555",
    "026898f699c4b07a405ab4183a10b47f923d1c0fda1018682dd2ccc88968c1b90d44534d6b9270cf57f8dc6d4891678a",
    "03270414330ead5ec92219a03a24dfa059dbcbe610868be1851cc13dac447f60b40d41113fd007d3307b19add4b0f061",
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

fn pad64_hex(hex48: &str) -> [u8; 64] {
    let raw = decode_hex(hex48);
    assert_eq!(raw.len(), 48);
    let mut out = [0u8; 64];
    out[16..64].copy_from_slice(&raw);
    out
}

fn pad64_u64(v: u64) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[56..64].copy_from_slice(&v.to_be_bytes());
    out
}

fn scalar_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&v.to_be_bytes());
    out
}

fn encode_g1_hex(x_hex: &str, y_hex: &str) -> [u8; 128] {
    let mut out = [0u8; 128];
    out[0..64].copy_from_slice(&pad64_hex(x_hex));
    out[64..128].copy_from_slice(&pad64_hex(y_hex));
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

fn encode_g2_hex(x0: &str, x1: &str, y0: &str, y1: &str) -> [u8; 256] {
    let mut out = [0u8; 256];
    out[0..64].copy_from_slice(&pad64_hex(x0));
    out[64..128].copy_from_slice(&pad64_hex(x1));
    out[128..192].copy_from_slice(&pad64_hex(y0));
    out[192..256].copy_from_slice(&pad64_hex(y1));
    out
}

fn g1_gen() -> [u8; 128] {
    encode_g1_hex(G1_X_HEX, G1_Y_HEX)
}

fn g1_neg_gen() -> [u8; 128] {
    encode_g1_hex(G1_X_HEX, G1_NEG_Y_HEX)
}

fn g2_gen() -> [u8; 256] {
    encode_g2_hex(G2_X0_HEX, G2_X1_HEX, G2_Y0_HEX, G2_Y1_HEX)
}

fn g2_neg_gen() -> [u8; 256] {
    encode_g2_hex(G2_X0_HEX, G2_X1_HEX, G2_NEG_Y0_HEX, G2_NEG_Y1_HEX)
}

fn concat_bytes(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    v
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
fn g1_add_0x0b_vectors_off_subgroup_and_precedence() {
    let g1 = g1_gen();
    let neg_g1 = g1_neg_gen();
    let g1_2 = encode_g1_hex(G1_2X_HEX, G1_2Y_HEX);
    let g1_3 = encode_g1_hex(G1_3X_HEX, G1_3Y_HEX);
    let inf = [0u8; 128];

    // G1 + G1 == 2*G1, G1 + 2*G1 == 3*G1, G1 + (-G1) == O, identity laws.
    let cases: &[([u8; 128], [u8; 128], [u8; 128])] = &[
        (g1, g1, g1_2),
        (g1, g1_2, g1_3),
        (g1_2, g1, g1_3),
        (g1, neg_g1, inf),
        (g1, inf, g1),
        (inf, g1, g1),
        (inf, inf, inf),
    ];
    for &(a, b, want) in cases {
        let inp = concat_bytes(&[&a, &b]);
        assert_eq!(
            run_bls12_g1_add(&inp, BLS12_G1_ADD_GAS),
            PrecompileResult::Ok { gas_used: BLS12_G1_ADD_GAS, output: want.to_vec() }
        );
    }

    // Critical EIP-2537 & #115 (`0x5c1b695`, `0x5c1b713` `ecx = 0`) rule:
    // G1Add MUST NOT perform a subgroup check — on-curve off-subgroup P_off + P_off == 2*P_off succeeds!
    let p_off = encode_g1_hex(G1_OFF_X_HEX, G1_OFF_Y_HEX);
    let p_off2 = encode_g1_hex(G1_OFF2_X_HEX, G1_OFF2_Y_HEX);
    assert_eq!(
        run_bls12_g1_add(&concat_bytes(&[&p_off, &p_off]), BLS12_G1_ADD_GAS),
        PrecompileResult::Ok { gas_used: BLS12_G1_ADD_GAS, output: p_off2.to_vec() }
    );

    // #115 `0x5c0fd2d..0x5c0fd46`: gas (375) checked BEFORE length (256)!
    for bad_len in [0usize, 128, 255, 257] {
        let bad = vec![0u8; bad_len];
        assert_eq!(run_bls12_g1_add(&bad, BLS12_G1_ADD_GAS - 1), PrecompileResult::OutOfGas);
        assert!(matches!(run_bls12_g1_add(&bad, BLS12_G1_ADD_GAS), PrecompileResult::Failed(Some(_))));
    }

    // Reject non-zero top-16 pad byte in any of the 4 Fp limbs (ax, ay, bx, by).
    let valid = concat_bytes(&[&g1, &g1]);
    for coord in 0..4 {
        for pad_pos in [0usize, 7, 15] {
            let mut mutated = valid.clone();
            mutated[coord * 64 + pad_pos] = 1;
            assert!(matches!(run_bls12_g1_add(&mutated, BLS12_G1_ADD_GAS), PrecompileResult::Failed(Some(_))));
        }
    }

    // Reject coordinate == p.
    let mut eq_p = valid.clone();
    eq_p[0..64].copy_from_slice(&pad64_hex(FP_P_HEX));
    assert!(matches!(run_bls12_g1_add(&eq_p, BLS12_G1_ADD_GAS), PrecompileResult::Failed(Some(_))));

    // Reject off-curve point (1, 1): 1^2 != 1^3 + 4.
    let mut off_curve = [0u8; 128];
    off_curve[63] = 1;
    off_curve[127] = 1;
    assert!(matches!(run_bls12_g1_add(&concat_bytes(&[&off_curve, &inf]), BLS12_G1_ADD_GAS), PrecompileResult::Failed(Some(_))));
}

#[test]
fn g1_msm_0x0c_vectors_discounts_subgroup_pippenger_and_precedence() {
    let g1 = g1_gen();
    let g1_2 = encode_g1_hex(G1_2X_HEX, G1_2Y_HEX);
    let g1_3 = encode_g1_hex(G1_3X_HEX, G1_3Y_HEX);
    let g1_52 = encode_g1_hex(G1_52X_HEX, G1_52Y_HEX);
    let g1_max256 = encode_g1_hex(G1_MAX256_X_HEX, G1_MAX256_Y_HEX);
    let inf = [0u8; 128];
    let r_be = decode_hex(FR_R_HEX);
    let r_plus_1_be = decode_hex(FR_R_PLUS_1_HEX);

    // 1. Single-pair vectors, including scalar == 0, infinity, scalar == r, r + 1, and 2^256 - 1.
    let single_cases: &[(&[u8], &[u8], [u8; 128])] = &[
        (&g1, &scalar_u64(0), inf),
        (&g1, &scalar_u64(1), g1),
        (&g1, &scalar_u64(2), g1_2),
        (&g1, &scalar_u64(3), g1_3),
        (&inf, &scalar_u64(12345), inf),
        (&g1, &r_be, inf),
        (&g1, &r_plus_1_be, g1),
        (&g1, &[0xff; 32], g1_max256),
    ];
    for &(pt, sc, want) in single_cases {
        let inp = concat_bytes(&[pt, sc]);
        assert_eq!(run_bls12_g1_msm(&inp, BLS12_G1_MUL_GAS - 1), PrecompileResult::OutOfGas);
        assert_eq!(
            run_bls12_g1_msm(&inp, BLS12_G1_MUL_GAS),
            PrecompileResult::Ok { gas_used: BLS12_G1_MUL_GAS, output: want.to_vec() }
        );
    }

    // 2. Multi-pair MSM: 5*G1 + 7*(2*G1) + 11*(3*G1) == 52*G1; k=3 gas = (3 * 848 * 12000)/1000 = 30_528.
    let inp3 = concat_bytes(&[&g1, &scalar_u64(5), &g1_2, &scalar_u64(7), &g1_3, &scalar_u64(11)]);
    let gas3 = msm_required_gas(3, BLS12_G1_MUL_GAS, &G1_MSM_DISCOUNTS).unwrap();
    assert_eq!(gas3, 30_528);
    assert_eq!(run_bls12_g1_msm(&inp3, gas3 - 1), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bls12_g1_msm(&inp3, gas3),
        PrecompileResult::Ok { gas_used: gas3, output: g1_52.to_vec() }
    );

    // 3. Pippenger window boundaries: k = 32 (c=6) and k = 128 / 129 (c=8, clamped discount 519).
    for k in [32usize, 128, 129] {
        // Choose scalars summing to 52: first pair scalar = 52 - (k - 1) if k<=52, else alternate +1 / r-1!
        // Simplest exact check for any k: 52 pairs with scalar 1 + (k - 52) pairs with scalar 0,
        // or for k = 32: 20 pairs of (2*G1, 1) + 12 pairs of (G1, 1) = 52*G1!
        let mut inp = Vec::with_capacity(k * 160);
        if k == 32 {
            for _ in 0..20 {
                inp.extend_from_slice(&g1_2);
                inp.extend_from_slice(&scalar_u64(1));
            }
            for _ in 0..12 {
                inp.extend_from_slice(&g1);
                inp.extend_from_slice(&scalar_u64(1));
            }
        } else {
            for i in 0..k {
                inp.extend_from_slice(&g1);
                let sc = if i < 52 { scalar_u64(1) } else { scalar_u64(0) };
                inp.extend_from_slice(&sc);
            }
        }
        let gas = msm_required_gas(k, BLS12_G1_MUL_GAS, &G1_MSM_DISCOUNTS).unwrap();
        if k == 128 {
            assert_eq!(gas, 797_184);
        } else if k == 129 {
            assert_eq!(gas, 803_412);
        }
        assert_eq!(run_bls12_g1_msm(&inp, gas - 1), PrecompileResult::OutOfGas);
        assert_eq!(
            run_bls12_g1_msm(&inp, gas),
            PrecompileResult::Ok { gas_used: gas, output: g1_52.to_vec() }
        );
    }

    // 4. Verify discount formula across k = 0..=130.
    assert_eq!(msm_required_gas(0, BLS12_G1_MUL_GAS, &G1_MSM_DISCOUNTS), None);
    for k in 1..=130usize {
        let d = G1_MSM_DISCOUNTS[(k - 1).min(127)] as u64;
        assert_eq!(
            msm_required_gas(k, BLS12_G1_MUL_GAS, &G1_MSM_DISCOUNTS),
            Some((k as u64 * d * 12_000) / 1_000)
        );
    }

    // 5. #115 `0x5c10150`: empty / non-multiple-of-160 length checked BEFORE gas (even at gas = 0)!
    for bad_len in [0usize, 1, 159, 161, 319, 321] {
        assert!(matches!(run_bls12_g1_msm(&vec![0u8; bad_len], 0), PrecompileResult::Failed(Some(_))));
    }

    // 6. Gas checked BEFORE decoding: malformed 160-byte input at gas 11_999 -> OutOfGas, at 12_000 -> Failed.
    let bad_pair = vec![0xffu8; 160];
    assert_eq!(run_bls12_g1_msm(&bad_pair, BLS12_G1_MUL_GAS - 1), PrecompileResult::OutOfGas);
    assert!(matches!(run_bls12_g1_msm(&bad_pair, BLS12_G1_MUL_GAS), PrecompileResult::Failed(Some(_))));

    // 7. Critical #115 (`0x5c1b980` `ecx = 1`) subgroup check: P_off MUST be rejected even with scalar = 0!
    let p_off = encode_g1_hex(G1_OFF_X_HEX, G1_OFF_Y_HEX);
    assert!(matches!(run_bls12_g1_msm(&concat_bytes(&[&p_off, &scalar_u64(0)]), BLS12_G1_MUL_GAS), PrecompileResult::Failed(Some(_))));
    assert!(matches!(run_bls12_g1_msm(
            &concat_bytes(&[&g1, &scalar_u64(1), &p_off, &scalar_u64(0)]),
            100_000,
        ), PrecompileResult::Failed(Some(_))));
}

#[test]
fn g2_add_0x0d_vectors_off_subgroup_and_precedence() {
    let g2 = g2_gen();
    let neg_g2 = g2_neg_gen();
    let g2_2 = encode_g2_hex_concat(G2_2_HEX);
    let g2_3 = encode_g2_hex_concat(G2_3_HEX);
    let inf = [0u8; 256];

    let cases: &[([u8; 256], [u8; 256], [u8; 256])] = &[
        (g2, g2, g2_2),
        (g2, g2_2, g2_3),
        (g2_2, g2, g2_3),
        (g2, neg_g2, inf),
        (g2, inf, g2),
        (inf, g2, g2),
        (inf, inf, inf),
    ];
    for &(a, b, want) in cases {
        let inp = concat_bytes(&[&a, &b]);
        assert_eq!(
            run_bls12_g2_add(&inp, BLS12_G2_ADD_GAS),
            PrecompileResult::Ok { gas_used: BLS12_G2_ADD_GAS, output: want.to_vec() }
        );
    }

    // Critical EIP-2537 & #115 (`0x5c1c36d`, `0x5c1c3d3` `r9d = 0`) rule:
    // G2Add MUST NOT perform a subgroup check — on-curve off-subgroup Q_off + Q_off == 2*Q_off succeeds!
    let q_off = encode_g2_hex_concat(G2_OFF_HEX);
    let q_off2 = encode_g2_hex_concat(G2_OFF2_HEX);
    assert_eq!(
        run_bls12_g2_add(&concat_bytes(&[&q_off, &q_off]), BLS12_G2_ADD_GAS),
        PrecompileResult::Ok { gas_used: BLS12_G2_ADD_GAS, output: q_off2.to_vec() }
    );

    // #115 `0x5c10721..0x5c10740`: gas (600) checked BEFORE length (512)!
    for bad_len in [0usize, 256, 511, 513] {
        let bad = vec![0u8; bad_len];
        assert_eq!(run_bls12_g2_add(&bad, BLS12_G2_ADD_GAS - 1), PrecompileResult::OutOfGas);
        assert!(matches!(run_bls12_g2_add(&bad, BLS12_G2_ADD_GAS), PrecompileResult::Failed(Some(_))));
    }

    // Reject non-zero top-16 pad byte or coordinate == p in each of the 8 Fp limbs.
    let valid = concat_bytes(&[&g2, &g2]);
    for coord in 0..8 {
        let mut bad_pad = valid.clone();
        bad_pad[coord * 64 + 15] = 0x01;
        assert!(matches!(run_bls12_g2_add(&bad_pad, BLS12_G2_ADD_GAS), PrecompileResult::Failed(Some(_))));

        let mut eq_p = valid.clone();
        eq_p[coord * 64..(coord + 1) * 64].copy_from_slice(&pad64_hex(FP_P_HEX));
        assert!(matches!(run_bls12_g2_add(&eq_p, BLS12_G2_ADD_GAS), PrecompileResult::Failed(Some(_))));
    }

    // Reject off-curve point (1 + u, 1 + u).
    let mut off_curve = [0u8; 256];
    for c in 0..4 {
        off_curve[c * 64 + 63] = 1;
    }
    assert!(matches!(run_bls12_g2_add(&concat_bytes(&[&off_curve, &inf]), BLS12_G2_ADD_GAS), PrecompileResult::Failed(Some(_))));
}

#[test]
fn g2_msm_0x0e_vectors_discounts_subgroup_pippenger_and_precedence() {
    let g2 = g2_gen();
    let g2_2 = encode_g2_hex_concat(G2_2_HEX);
    let g2_3 = encode_g2_hex_concat(G2_3_HEX);
    let g2_52 = encode_g2_hex_concat(G2_52_HEX);
    let g2_max256 = encode_g2_hex_concat(G2_MAX256_HEX);
    let inf = [0u8; 256];
    let r_be = decode_hex(FR_R_HEX);
    let r_plus_1_be = decode_hex(FR_R_PLUS_1_HEX);

    // 1. Single-pair vectors, including scalar == 0, infinity, r, r + 1, and 2^256 - 1.
    let single_cases: &[(&[u8], &[u8], [u8; 256])] = &[
        (&g2, &scalar_u64(0), inf),
        (&g2, &scalar_u64(1), g2),
        (&g2, &scalar_u64(2), g2_2),
        (&g2, &scalar_u64(3), g2_3),
        (&inf, &scalar_u64(999), inf),
        (&g2, &r_be, inf),
        (&g2, &r_plus_1_be, g2),
        (&g2, &[0xff; 32], g2_max256),
    ];
    for &(pt, sc, want) in single_cases {
        let inp = concat_bytes(&[pt, sc]);
        assert_eq!(run_bls12_g2_msm(&inp, BLS12_G2_MUL_GAS - 1), PrecompileResult::OutOfGas);
        assert_eq!(
            run_bls12_g2_msm(&inp, BLS12_G2_MUL_GAS),
            PrecompileResult::Ok { gas_used: BLS12_G2_MUL_GAS, output: want.to_vec() }
        );
    }

    // 2. Multi-pair MSM: 5*G2 + 7*(2*G2) + 11*(3*G2) == 52*G2; k=3 gas = (3 * 923 * 22500)/1000 = 62_302.
    let inp3 = concat_bytes(&[&g2, &scalar_u64(5), &g2_2, &scalar_u64(7), &g2_3, &scalar_u64(11)]);
    let gas3 = msm_required_gas(3, BLS12_G2_MUL_GAS, &G2_MSM_DISCOUNTS).unwrap();
    assert_eq!(gas3, 62_302);
    assert_eq!(run_bls12_g2_msm(&inp3, gas3 - 1), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bls12_g2_msm(&inp3, gas3),
        PrecompileResult::Ok { gas_used: gas3, output: g2_52.to_vec() }
    );

    // 3. Pippenger c=6 window (k = 32): 20*(2*G2) + 12*(1*G2) == 52*G2.
    let mut inp32 = Vec::with_capacity(32 * 288);
    for _ in 0..20 {
        inp32.extend_from_slice(&g2_2);
        inp32.extend_from_slice(&scalar_u64(1));
    }
    for _ in 0..12 {
        inp32.extend_from_slice(&g2);
        inp32.extend_from_slice(&scalar_u64(1));
    }
    let gas32 = msm_required_gas(32, BLS12_G2_MUL_GAS, &G2_MSM_DISCOUNTS).unwrap();
    assert_eq!(gas32, (32 * 646 * 22_500) / 1_000);
    assert_eq!(
        run_bls12_g2_msm(&inp32, gas32),
        PrecompileResult::Ok { gas_used: gas32, output: g2_52.to_vec() }
    );

    // 4. Pippenger c=8 window (k = 128, discount 524 -> 1_509_120 gas):
    // 52 pairs of (G2, 1) + 76 pairs of (O, 1) exercises c=8 bucket path + clamped discount boundary!
    let mut inp128 = Vec::with_capacity(128 * 288);
    for i in 0..128 {
        if i < 52 {
            inp128.extend_from_slice(&g2);
        } else {
            inp128.extend_from_slice(&inf);
        }
        inp128.extend_from_slice(&scalar_u64(1));
    }
    let gas128 = msm_required_gas(128, BLS12_G2_MUL_GAS, &G2_MSM_DISCOUNTS).unwrap();
    assert_eq!(gas128, 1_509_120);
    assert_eq!(run_bls12_g2_msm(&inp128, gas128 - 1), PrecompileResult::OutOfGas);
    assert_eq!(
        run_bls12_g2_msm(&inp128, gas128),
        PrecompileResult::Ok { gas_used: gas128, output: g2_52.to_vec() }
    );

    // 5. Verify discount formula across k = 0..=130 (including clamped k = 129 -> 1_520_910).
    assert_eq!(msm_required_gas(0, BLS12_G2_MUL_GAS, &G2_MSM_DISCOUNTS), None);
    assert_eq!(msm_required_gas(129, BLS12_G2_MUL_GAS, &G2_MSM_DISCOUNTS), Some(1_520_910));
    for k in 1..=130usize {
        let d = G2_MSM_DISCOUNTS[(k - 1).min(127)] as u64;
        assert_eq!(
            msm_required_gas(k, BLS12_G2_MUL_GAS, &G2_MSM_DISCOUNTS),
            Some((k as u64 * d * 22_500) / 1_000)
        );
    }

    // 6. #115 `0x5c10c20`: empty / non-multiple-of-288 length checked BEFORE gas (even at gas = 0)!
    for bad_len in [0usize, 1, 287, 289, 575, 577] {
        assert!(matches!(run_bls12_g2_msm(&vec![0u8; bad_len], 0), PrecompileResult::Failed(Some(_))));
    }

    // 7. Gas checked BEFORE decoding: malformed 288-byte input at gas 22_499 -> OutOfGas, at 22_500 -> Failed.
    let bad_pair = vec![0xffu8; 288];
    assert_eq!(run_bls12_g2_msm(&bad_pair, BLS12_G2_MUL_GAS - 1), PrecompileResult::OutOfGas);
    assert!(matches!(run_bls12_g2_msm(&bad_pair, BLS12_G2_MUL_GAS), PrecompileResult::Failed(Some(_))));

    // 8. Critical #115 (`0x5c1c5d0` `r9d = 1`) subgroup check: Q_off MUST be rejected even with scalar = 0!
    let q_off = encode_g2_hex_concat(G2_OFF_HEX);
    assert!(matches!(run_bls12_g2_msm(&concat_bytes(&[&q_off, &scalar_u64(0)]), BLS12_G2_MUL_GAS), PrecompileResult::Failed(Some(_))));
    assert!(matches!(run_bls12_g2_msm(
            &concat_bytes(&[&g2, &scalar_u64(1), &q_off, &scalar_u64(0)]),
            100_000,
        ), PrecompileResult::Failed(Some(_))));
}

#[test]
fn map_fp_to_g1_0x10_vectors_branches_subgroups_and_precedence() {
    // Vectors covering all SWU branches:
    // - u = 0: exceptional tv1 == 0, gx1 square, sgn0 no-flip
    // - u = 1: normal, gx2 square, sgn0 no-flip
    // - u = 2: normal, gx1 square, sgn0 flip
    // - u = 3: normal, gx2 square, sgn0 flip
    // - u = p - 1: oddness check map(-1) == -map(1)
    // - u = sqrt(-1/11 mod p): non-zero exceptional tv1 == 0 (Z*u^2 == -1), even -> equals map(0)
    let u_exc_hex =
        "01f7462c8b6cbf74db38f4a9a3d71bda12f01df4948d09ff046edbdd403fc31088b69520ee5c57fb7cc51062bde821b8";
    let vectors: &[([u8; 64], &str, &str)] = &[
        (
            pad64_u64(0),
            "11a9a0372b8f332d5c30de9ad14e50372a73fa4c45d5f2fa5097f2d6fb93bcac592f2e1711ac43db0519870c7d0ea415",
            "092c0f994164a0719f51c24ba3788de240ff926b55f58c445116e8bc6a47cd63392fd4e8e22bdf9feaa96ee773222133",
        ),
        (
            pad64_u64(1),
            "1073311196f8ef19477219ccee3a48035ff432295aa9419eed45d186027d88b90832e14c4f0e2aa4d15f54d1c3ed0f93",
            "034d6e3755a2073039d609db4cf3aef548283b5cc92f1021cbdb276414bcd8072b112d80a2b0a7dbf22bdaf17e006d45",
        ),
        (
            pad64_u64(2),
            "163d8bde8d53a02f733c7c48a57d31e7d3419f7c0ca8eee26bea104da6eed8641b2769feda6ba1f8984bcc84d3c9ffdc",
            "0843845d8cbf2013d604a35de7c1a2ae5e9d7ca2e048f386e193c661f949a5eb47de84ee3bf0c8567594275da9425d0b",
        ),
        (
            pad64_u64(3),
            "0dcf99aa9c7b8fd541a339bbca840216418a79a796bfafdefe05c389c6695ebde5820bbcc583834f0cd4a13475c1664c",
            "11e6756f93e6c222f6e78f7e93a1bde2aa928cb237b7fd639c23b533f4082f40c4fb8e44526ba42907e9d08c23ba84d6",
        ),
        (
            pad64_hex(FP_P_MINUS_1_HEX),
            "1073311196f8ef19477219ccee3a48035ff432295aa9419eed45d186027d88b90832e14c4f0e2aa4d15f54d1c3ed0f93",
            "16b3a3b2e3dddf6a11459ddaf657fde21c4f10282a56029d9b55ab3ce1f41e1cf39ad27e0ea35823c7d3250e81ff3d66",
        ),
        (
            pad64_hex(u_exc_hex),
            "11a9a0372b8f332d5c30de9ad14e50372a73fa4c45d5f2fa5097f2d6fb93bcac592f2e1711ac43db0519870c7d0ea415",
            "092c0f994164a0719f51c24ba3788de240ff926b55f58c445116e8bc6a47cd63392fd4e8e22bdf9feaa96ee773222133",
        ),
    ];

    let r_be = decode_hex(FR_R_HEX);
    for &(u, want_x, want_y) in vectors {
        let want = encode_g1_hex(want_x, want_y);
        let res = run_bls12_map_fp_to_g1(&u, BLS12_MAP_FP_TO_G1_GAS);
        assert_eq!(
            res,
            PrecompileResult::Ok { gas_used: BLS12_MAP_FP_TO_G1_GAS, output: want.to_vec() }
        );
        // Every mapped point MUST pass G1MSM subgroup check AND satisfy r * P == O.
        assert_eq!(
            run_bls12_g1_msm(&concat_bytes(&[&want, &r_be]), BLS12_G1_MUL_GAS),
            PrecompileResult::Ok { gas_used: BLS12_G1_MUL_GAS, output: vec![0u8; 128] }
        );
    }

    // Oddness: map(1) + map(p - 1) == O.
    let m1 = match run_bls12_map_fp_to_g1(&pad64_u64(1), BLS12_MAP_FP_TO_G1_GAS) {
        PrecompileResult::Ok { output, .. } => output,
        other => panic!("unexpected map(1): {other:?}"),
    };
    let m_neg1 = match run_bls12_map_fp_to_g1(&pad64_hex(FP_P_MINUS_1_HEX), BLS12_MAP_FP_TO_G1_GAS) {
        PrecompileResult::Ok { output, .. } => output,
        other => panic!("unexpected map(-1): {other:?}"),
    };
    assert_eq!(
        run_bls12_g1_add(&concat_bytes(&[&m1, &m_neg1]), BLS12_G1_ADD_GAS),
        PrecompileResult::Ok { gas_used: BLS12_G1_ADD_GAS, output: vec![0u8; 128] }
    );

    // #115 `0x5c0f4af..0x5c0f4cb`: gas (5_500) checked BEFORE length (64)!
    for bad_len in [0usize, 48, 63, 65] {
        let bad = vec![0u8; bad_len];
        assert_eq!(run_bls12_map_fp_to_g1(&bad, BLS12_MAP_FP_TO_G1_GAS - 1), PrecompileResult::OutOfGas);
        assert!(matches!(run_bls12_map_fp_to_g1(&bad, BLS12_MAP_FP_TO_G1_GAS), PrecompileResult::Failed(Some(_))));
    }

    // Reject non-zero top-16 pad & u >= p.
    let mut bad_pad = pad64_u64(1);
    bad_pad[15] = 1;
    assert!(matches!(run_bls12_map_fp_to_g1(&bad_pad, BLS12_MAP_FP_TO_G1_GAS), PrecompileResult::Failed(Some(_))));
    assert!(matches!(run_bls12_map_fp_to_g1(&pad64_hex(FP_P_HEX), BLS12_MAP_FP_TO_G1_GAS), PrecompileResult::Failed(Some(_))));
}

#[test]
fn map_fp2_to_g2_0x11_vectors_branches_subgroups_and_precedence() {
    // Vectors covering all SWU branches in F_{p^2}, including c0 == 0 sgn0 fallback!
    let vectors: &[([u8; 64], [u8; 64], &str)] = &[
        (
            pad64_u64(0),
            pad64_u64(0),
            concat!(
                "018320896ec9eef9d5e619848dc29ce266f413d02dd31d9b9d44ec0c79cd61f18b075ddba6d7bd20b7ff27a4b324bfce",
                "0a67d12118b5a35bb02d2e86b3ebfa7e23410db93de39fb06d7025fa95e96ffa428a7a27c3ae4dd4b40bd251ac658892",
                "0260e03644d1a2c321256b3246bad2b895cad13890cbe6f85df55106a0d334604fb143c7a042d878006271865bc35941",
                "04c69777a43f0bda07679d5805e63f18cf4e0e7c6112ac7f70266d199b4f76ae27c6269a3ceebdae30806e9a76aadf5c",
            ),
        ),
        (
            pad64_u64(1),
            pad64_u64(0),
            concat!(
                "1770d4f641225e1a1c0f7d05857299763e98e47ec6355b81dd6cdaf6db6825052f71d35ede3af8b70f046474c48d712e",
                "00e12b55d801607d9760f8637ac80a4fececd3eb74045b342ee3c7dddd2037e72dedccc27e9a89491d4e57bde555fead",
                "05695a740eaae8452a882e7647f22bc17782b00afa7b6be2d974824a2a7cba7eece26c60671d41145266582912235323",
                "143ef77ba72f284b5b4f5c5ea227d269d98a8cf74a5c048a07852874d50632806cf66bc25db089319df2ee3f0212fc1c",
            ),
        ),
        (
            pad64_u64(0),
            pad64_u64(1),
            concat!(
                "0f5ab9ab512bac0e5aa9d4be326afefbfa5db2dba6c88000f1cfeaa0cd62b2b2604935e2794933d76f9887bae7ed2851",
                "05d991fb690fdad1923ac1834188ed45d160a15ee5547a4476b836a158a9884236846408b8abd5d99217876d12f8f5d6",
                "1055354681ba663d288d9a5256844c48ec43e27e9f2b87ce06850d4a5661095c189f8bab578093d2161db0b32550f3a0",
                "184ee89023a361021f9d288e65deb12b2045b1e3d2560590fc3139354c51b756018cf3c54a13f60cb7b970567c39c08f",
            ),
        ),
        (
            pad64_u64(0),
            pad64_u64(2),
            concat!(
                "0dcf7590b6310edc332b3d7c5877096fd29c880c444ed340a1c53ff6a5d8ef0c6362a038d574570857e4f1cac2c4cdb8",
                "047d381c25116c7a29acff884c33c88edadc36cbfd34788d336e41d65042b3b8ade82eec3a6375aa1ab20c039dd01efa",
                "1927c295e0b57fd5974ba26767b96052b005573155a633857121c58ea3575550d3a5274f3d840bf9e9d58f83f5027e6a",
                "12f8055032644379d8d46b563a63f1e366ec017a8fc67287421fb46c4d841c96599eb86a2c2cc381d014b5e22acc44a0",
            ),
        ),
        (
            pad64_u64(1),
            pad64_u64(2),
            concat!(
                "03affe41434a0ba0c57a12a44659cb0a3880ab68671d59e14ada0697e1e284a24bbd1027e73fb2a5fa1b7b83a2ee3693",
                "0afb7419b48cf4b1d4205cb7a65b76bb00da7a3bdfa1b8da5bfda384aa78e27dbe4838d2660c885c80845e83ff4eea30",
                "16472687b24e83cbb72b626b04f37e880ff22701500ab276f7a553cd95315b06f39f8f21218aabc3367aeca0152322e8",
                "0a17e8006aa32586025a73fb9f5147067aeec10241a8eca8d8e2f121cf18080cfb0618c528d92a5ad538c7ffcf46d81f",
            ),
        ),
        (
            pad64_hex(FP_P_MINUS_1_HEX),
            pad64_hex(FP_P_MINUS_1_HEX),
            concat!(
                "09bf1b857d8c15f317f649accfa7023ef21cfc03059936b83b487db476ff9d2fe64c6147140a5f0a436b875f51ffdf07",
                "0bb10e09bdf236cb2951bd7bcc044e1b9a6bb5fd4b2019dcc20ffde851d52d4f0d1a32382af9d7da2c5ba27e0f1c69e6",
                "0dd416a927ab1c15490ab753c973fd377387b12efcbe6bed2bf768b9dc95a0ca04d1a8f0f30dbc078a2350a1f823cfd3",
                "171565ce4fcd047b35ea6bcee4ef6fdbfec8cc73b7acdb3a1ec97a776e13acdfeffc21ed6648e3f0eec53ddb6c20fb61",
            ),
        ),
    ];

    let r_be = decode_hex(FR_R_HEX);
    for &(c0, c1, want_hex) in vectors {
        let inp = concat_bytes(&[&c0, &c1]);
        let want = encode_g2_hex_concat(want_hex);
        assert_eq!(
            run_bls12_map_fp2_to_g2(&inp, BLS12_MAP_FP2_TO_G2_GAS),
            PrecompileResult::Ok { gas_used: BLS12_MAP_FP2_TO_G2_GAS, output: want.to_vec() }
        );
        // Every mapped point MUST pass G2MSM subgroup check AND satisfy r * Q == O.
        assert_eq!(
            run_bls12_g2_msm(&concat_bytes(&[&want, &r_be]), BLS12_G2_MUL_GAS),
            PrecompileResult::Ok { gas_used: BLS12_G2_MUL_GAS, output: vec![0u8; 256] }
        );
    }

    // Oddness on pure-imaginary input (0, 1) + (0, p - 1) == O (tests c0 == 0 sgn0 fallback!).
    let m01 = match run_bls12_map_fp2_to_g2(
        &concat_bytes(&[&pad64_u64(0), &pad64_u64(1)]),
        BLS12_MAP_FP2_TO_G2_GAS,
    ) {
        PrecompileResult::Ok { output, .. } => output,
        other => panic!("unexpected map(0, 1): {other:?}"),
    };
    let m0neg1 = match run_bls12_map_fp2_to_g2(
        &concat_bytes(&[&pad64_u64(0), &pad64_hex(FP_P_MINUS_1_HEX)]),
        BLS12_MAP_FP2_TO_G2_GAS,
    ) {
        PrecompileResult::Ok { output, .. } => output,
        other => panic!("unexpected map(0, -1): {other:?}"),
    };
    assert_eq!(
        run_bls12_g2_add(&concat_bytes(&[&m01, &m0neg1]), BLS12_G2_ADD_GAS),
        PrecompileResult::Ok { gas_used: BLS12_G2_ADD_GAS, output: vec![0u8; 256] }
    );

    // #115 `0x5c0f821..0x5c0f844`: gas (23_800) checked BEFORE length (128)!
    for bad_len in [0usize, 64, 127, 129] {
        let bad = vec![0u8; bad_len];
        assert_eq!(
            run_bls12_map_fp2_to_g2(&bad, BLS12_MAP_FP2_TO_G2_GAS - 1),
            PrecompileResult::OutOfGas
        );
        assert!(matches!(run_bls12_map_fp2_to_g2(&bad, BLS12_MAP_FP2_TO_G2_GAS), PrecompileResult::Failed(Some(_))));
    }

    // Reject non-zero top-16 pad or >= p on either c0 or c1.
    for limb in 0..2 {
        let mut bad_pad = vec![0u8; 128];
        bad_pad[limb * 64 + 15] = 0x80;
        assert!(matches!(run_bls12_map_fp2_to_g2(&bad_pad, BLS12_MAP_FP2_TO_G2_GAS), PrecompileResult::Failed(Some(_))));
        let mut eq_p = vec![0u8; 128];
        eq_p[limb * 64..(limb + 1) * 64].copy_from_slice(&pad64_hex(FP_P_HEX));
        assert!(matches!(run_bls12_map_fp2_to_g2(&eq_p, BLS12_MAP_FP2_TO_G2_GAS), PrecompileResult::Failed(Some(_))));
    }
}

#[test]
fn spec_gating_unscaled_dispatch_and_evm_staticcall_end_to_end() {
    let implemented_addrs: &[u8] = &[0x0b, 0x0c, 0x0d, 0x0e, 0x10, 0x11];

    // 1. Cancun: 0x0b..=0x11 are inactive (not precompiles, not pre-warmed).
    let cancun = HyperEvmPrecompiles { spec: HyperEvmSpecId::Cancun, read_provider: None };
    let cancun_warm = cancun.warm_addresses();
    for b in 0x0b..=0x11u8 {
        let a = precompile_addr(b);
        assert!(!cancun.is_precompile(&a), "0x{b:02x} must be inactive on Cancun");
        assert!(!cancun_warm.contains(&a));
    }

    // Direct tx to 0x0b on Cancun calls an empty EOA -> empty output, Success.
    let mut st_cancun = EvmStateAdapter::new();
    st_cancun.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    let g1_add_inp = concat_bytes(&[&g1_gen(), &g1_gen()]);
    let out_cancun = run_single_tx(
        &mut st_cancun,
        HyperEvmSpecId::Cancun,
        false,
        precompile_addr(0x0b),
        g1_add_inp.clone(),
        100_000,
    )
    .expect("Cancun tx to 0x0b succeeds as EOA call");
    assert_eq!(out_cancun.receipts[0].1.exit, ExitKind::Success);
    assert!(out_cancun.receipts[0].1.output.is_empty());

    // 2. Prague / Osaka / Amsterdam: active, pre-warmed, AND unscaled under ScaledHyperEvmPrecompiles!
    let sample_calls: &[(u8, Vec<u8>, u64, Vec<u8>)] = &[
        (0x0b, g1_add_inp, BLS12_G1_ADD_GAS, encode_g1_hex(G1_2X_HEX, G1_2Y_HEX).to_vec()),
        (
            0x0c,
            concat_bytes(&[&g1_gen(), &scalar_u64(3)]),
            BLS12_G1_MUL_GAS,
            encode_g1_hex(G1_3X_HEX, G1_3Y_HEX).to_vec(),
        ),
        (
            0x0d,
            concat_bytes(&[&g2_gen(), &g2_gen()]),
            BLS12_G2_ADD_GAS,
            encode_g2_hex_concat(G2_2_HEX).to_vec(),
        ),
        (
            0x0e,
            concat_bytes(&[&g2_gen(), &scalar_u64(3)]),
            BLS12_G2_MUL_GAS,
            encode_g2_hex_concat(G2_3_HEX).to_vec(),
        ),
        (
            0x10,
            pad64_u64(0).to_vec(),
            BLS12_MAP_FP_TO_G1_GAS,
            encode_g1_hex(
                "11a9a0372b8f332d5c30de9ad14e50372a73fa4c45d5f2fa5097f2d6fb93bcac592f2e1711ac43db0519870c7d0ea415",
                "092c0f994164a0719f51c24ba3788de240ff926b55f58c445116e8bc6a47cd63392fd4e8e22bdf9feaa96ee773222133",
            )
            .to_vec(),
        ),
        (
            0x11,
            vec![0u8; 128],
            BLS12_MAP_FP2_TO_G2_GAS,
            encode_g2_hex_concat(concat!(
                "018320896ec9eef9d5e619848dc29ce266f413d02dd31d9b9d44ec0c79cd61f18b075ddba6d7bd20b7ff27a4b324bfce",
                "0a67d12118b5a35bb02d2e86b3ebfa7e23410db93de39fb06d7025fa95e96ffa428a7a27c3ae4dd4b40bd251ac658892",
                "0260e03644d1a2c321256b3246bad2b895cad13890cbe6f85df55106a0d334604fb143c7a042d878006271865bc35941",
                "04c69777a43f0bda07679d5805e63f18cf4e0e7c6112ac7f70266d199b4f76ae27c6269a3ceebdae30806e9a76aadf5c",
            ))
            .to_vec(),
        ),
    ];

    for spec in [HyperEvmSpecId::Prague, HyperEvmSpecId::Osaka, HyperEvmSpecId::Amsterdam] {
        let mut unscaled = HyperEvmPrecompiles { spec, read_provider: None };
        let mut scaled = HyperEvmPrecompiles { spec, read_provider: None }.with_scaled(true);
        let warm = scaled.warm_addresses();
        for &b in implemented_addrs {
            assert!(warm.contains(&precompile_addr(b)));
        }
        for (b, inp, gas, want_out) in sample_calls {
            let a = precompile_addr(*b);
            assert_eq!(
                unscaled.run(&a, inp, *gas),
                Ok(PrecompileResult::Ok { gas_used: *gas, output: want_out.clone() })
            );
            // #115 `0x46a0eb0`: BLS12-381 is NOT scaled — scaled mode charges exact same gas!
            assert_eq!(
                scaled.run(&a, inp, *gas),
                Ok(PrecompileResult::Ok { gas_used: *gas, output: want_out.clone() })
            );
        }
    }

    // 3. End-to-end EVM STATICCALL proxy contract through build_evm_block_and_apply_l1_effects.
    // calldatacopy(0, 0, calldatasize); pop(staticcall(gas, target, 0, calldatasize, 0, 0));
    // returndatacopy(0, 0, returndatasize); return(0, returndatasize)
    for (b, inp, _gas, want_out) in sample_calls {
        let proxy: Vec<u8> = vec![
            0x36, 0x5f, 0x5f, 0x37, 0x5f, 0x5f, 0x36, 0x5f, 0x60, *b, 0x5a, 0xfa, 0x50, 0x3d,
            0x5f, 0x5f, 0x3e, 0x3d, 0x5f, 0xf3,
        ];
        let mut st_u = EvmStateAdapter::new();
        st_u.set_account(
            ALICE,
            EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
        );
        st_u.set_contract(CALLER_CONTRACT, keccak256(&proxy), proxy.clone());
        let out_u = run_single_tx(
            &mut st_u,
            HyperEvmSpecId::Prague,
            false,
            CALLER_CONTRACT,
            inp.clone(),
            200_000,
        )
        .expect("unscaled STATICCALL proxy must succeed");
        assert_eq!(out_u.receipts[0].1.exit, ExitKind::Success);
        assert_eq!(out_u.receipts[0].1.output, *want_out);

        let mut st_s = EvmStateAdapter::new();
        st_s.set_account(
            ALICE,
            EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
        );
        st_s.set_contract(CALLER_CONTRACT, keccak256(&proxy), proxy);
        let out_s = run_single_tx(
            &mut st_s,
            HyperEvmSpecId::Prague,
            true,
            CALLER_CONTRACT,
            inp.clone(),
            200_000,
        )
        .expect("scaled STATICCALL proxy must succeed");
        assert_eq!(out_s.receipts[0].1.exit, ExitKind::Success);
        assert_eq!(out_s.receipts[0].1.output, *want_out);
        assert_eq!(
            out_s.receipts[0].1.gas_used, out_u.receipts[0].1.gas_used,
            "0x{b:02x} must charge identical gas with scaled=true"
        );
    }

    // 4. Invalid BLS12-381 input halts frame with PrecompileFailure (not Fatal).
    let mut st_fail = EvmStateAdapter::new();
    st_fail.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    let out_fail = run_single_tx(
        &mut st_fail,
        HyperEvmSpecId::Prague,
        false,
        precompile_addr(0x0c),
        vec![0u8; 10],
        100_000,
    )
    .expect("bad G1MSM input halts frame instead of aborting block");
    assert_eq!(out_fail.receipts[0].1.exit, ExitKind::Halt(Halt::PrecompileFailure(Some(evm::PrecompileError::Bls12381G1MsmInputLength))));

    // 5. 0x0f (BLS12_PAIRING_CHECK) succeeds on a valid infinity pair and returns 32-byte 1.
    let mut st_pair = EvmStateAdapter::new();
    st_pair.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    let out_pair = run_single_tx(
        &mut st_pair,
        HyperEvmSpecId::Prague,
        false,
        precompile_addr(0x0f),
        vec![0u8; 384],
        200_000,
    )
    .expect("0x0f pairing check on infinity pair must succeed");
    assert_eq!(out_pair.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out_pair.receipts[0].1.output, U256::ONE.to_be_bytes());
}

#[test]
fn pippenger_full_256bit_multi_window_c6_and_c8_cancellation_g1_and_g2() {
    // Full 256-bit scalars (with MSB bit 255 set and carry-propagating +1 shifts across bytes)
    // paired as (G, s_i + 1) + (-G, s_i): each pair lands in distinct buckets across all windows
    // (including the partial top 4-bit window for c=6) and telescopes to exactly 1*G per pair!
    let make_256_pair = |seed: u8| -> ([u8; 32], [u8; 32]) {
        let mut s = [0u8; 32];
        for (j, byte) in s.iter_mut().enumerate() {
            *byte = seed.wrapping_mul(37).wrapping_add((j as u8).wrapping_mul(29)).wrapping_add(13);
        }
        s[0] |= 0x80; // force bit 255 = 1 (top window non-zero)
        s[31] = 0xff; // force byte-boundary carry on +1
        let mut s_plus_1 = s;
        for b in s_plus_1.iter_mut().rev() {
            let (next, overflow) = b.overflowing_add(1);
            *b = next;
            if !overflow {
                break;
            }
        }
        (s, s_plus_1)
    };

    let g1 = g1_gen();
    let neg_g1 = g1_neg_gen();
    let g1_52 = encode_g1_hex(G1_52X_HEX, G1_52Y_HEX);

    // G1MSM c=6 (k = 32 -> 16 pairs -> 16*G1) checked against single-scalar 16*G1,
    // and c=8 (k = 128 -> 52 telescoping pairs + 12 cancelling pairs -> 52*G1).
    let mut g1_c6 = Vec::with_capacity(32 * 160);
    for i in 0..16u8 {
        let (s, s1) = make_256_pair(i.wrapping_add(1));
        g1_c6.extend_from_slice(&g1);
        g1_c6.extend_from_slice(&s1);
        g1_c6.extend_from_slice(&neg_g1);
        g1_c6.extend_from_slice(&s);
    }
    let want_16g1 = match run_bls12_g1_msm(&concat_bytes(&[&g1, &scalar_u64(16)]), BLS12_G1_MUL_GAS) {
        PrecompileResult::Ok { output, .. } => output,
        other => panic!("16*G1 failed: {other:?}"),
    };
    let gas_g1_32 = msm_required_gas(32, BLS12_G1_MUL_GAS, &G1_MSM_DISCOUNTS).unwrap();
    assert_eq!(
        run_bls12_g1_msm(&g1_c6, gas_g1_32),
        PrecompileResult::Ok { gas_used: gas_g1_32, output: want_16g1 }
    );

    let mut g1_c8 = Vec::with_capacity(128 * 160);
    for i in 0..52u8 {
        let (s, s1) = make_256_pair(i.wrapping_add(100));
        g1_c8.extend_from_slice(&g1);
        g1_c8.extend_from_slice(&s1);
        g1_c8.extend_from_slice(&neg_g1);
        g1_c8.extend_from_slice(&s);
    }
    for i in 0..12u8 {
        let (s, _) = make_256_pair(i.wrapping_add(200));
        g1_c8.extend_from_slice(&g1);
        g1_c8.extend_from_slice(&s);
        g1_c8.extend_from_slice(&neg_g1);
        g1_c8.extend_from_slice(&s);
    }
    assert_eq!(g1_c8.len(), 128 * 160);
    let gas_g1_128 = msm_required_gas(128, BLS12_G1_MUL_GAS, &G1_MSM_DISCOUNTS).unwrap();
    assert_eq!(
        run_bls12_g1_msm(&g1_c8, gas_g1_128),
        PrecompileResult::Ok { gas_used: gas_g1_128, output: g1_52.to_vec() }
    );

    // G2MSM c=6 (k = 32 -> 16 telescoping full-256-bit pairs -> 16*G2)
    // and c=8 (k = 128 -> 3 telescoping pairs + 122 infinity pairs -> 3*G2, hitting all c=8 windows).
    let g2 = g2_gen();
    let neg_g2 = g2_neg_gen();
    let g2_3 = encode_g2_hex_concat(G2_3_HEX);
    let inf_g2 = [0u8; 256];

    let mut g2_c6 = Vec::with_capacity(32 * 288);
    for i in 0..16u8 {
        let (s, s1) = make_256_pair(i.wrapping_add(41));
        g2_c6.extend_from_slice(&g2);
        g2_c6.extend_from_slice(&s1);
        g2_c6.extend_from_slice(&neg_g2);
        g2_c6.extend_from_slice(&s);
    }
    let want_16g2 = match run_bls12_g2_msm(&concat_bytes(&[&g2, &scalar_u64(16)]), BLS12_G2_MUL_GAS) {
        PrecompileResult::Ok { output, .. } => output,
        other => panic!("16*G2 failed: {other:?}"),
    };
    let gas_g2_32 = msm_required_gas(32, BLS12_G2_MUL_GAS, &G2_MSM_DISCOUNTS).unwrap();
    assert_eq!(
        run_bls12_g2_msm(&g2_c6, gas_g2_32),
        PrecompileResult::Ok { gas_used: gas_g2_32, output: want_16g2 }
    );

    let mut g2_c8 = Vec::with_capacity(128 * 288);
    for i in 0..3u8 {
        let (s, s1) = make_256_pair(i.wrapping_add(73));
        g2_c8.extend_from_slice(&g2);
        g2_c8.extend_from_slice(&s1);
        g2_c8.extend_from_slice(&neg_g2);
        g2_c8.extend_from_slice(&s);
    }
    for _ in 0..122 {
        g2_c8.extend_from_slice(&inf_g2);
        g2_c8.extend_from_slice(&[0xffu8; 32]);
    }
    assert_eq!(g2_c8.len(), 128 * 288);
    let gas_g2_128 = msm_required_gas(128, BLS12_G2_MUL_GAS, &G2_MSM_DISCOUNTS).unwrap();
    assert_eq!(
        run_bls12_g2_msm(&g2_c8, gas_g2_128),
        PrecompileResult::Ok { gas_used: gas_g2_128, output: g2_3.to_vec() }
    );
}
