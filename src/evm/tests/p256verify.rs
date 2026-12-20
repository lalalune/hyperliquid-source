use evm::system::IntegerReadInput;
use evm::interpreter::PrecompileResult;
use evm::p256::{
    run_p256verify, verify_p256_sig, P256VERIFY_ADDRESS, P256VERIFY_GAS, P256VERIFY_INPUT_LEN,
};
use evm::{
    build_evm_block_and_apply_l1_effects, keccak256, Address, EvmAccountRecord, EvmBlockKind,
    EvmStateAdapter, ExecutorConfig, ExitKind, HyperEvmBlockEnv, HyperEvmPrecompiles,
    HyperEvmSpecId, Precompiles, ReadPrecompileProvider, Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const CALLER_CONTRACT: Address = [0xc9; 20];
const COINBASE: Address = [0xc0; 20];
const GWEI: u64 = 1_000_000_000;

// NIST P-256 base field prime p and group order n.
const P256_P_HEX: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
const P256_N_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P256_N_PLUS_1_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552";
const ZERO_32_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_32_HEX: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

// RFC 6979 A.2.5 ECDSA (P-256, SHA-256, message="sample") — natively HIGH-S (s > n/2).
const RFC6979_SAMPLE_HIGH_S: [&str; 5] = [
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf", // h = sha256("sample")
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716", // r
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8", // s (high-S)
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6", // qx
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299", // qy
];

// Low-S twin of RFC 6979 "sample" (s' = n - s < n/2).
const RFC6979_SAMPLE_LOW_S: [&str; 5] = [
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
    "0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9",
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
];

// RFC 6979 A.2.5 ECDSA (P-256, SHA-256, message="test") — low-S.
const RFC6979_TEST: [&str; 5] = [
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
    "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
];

// Valid signature with msg_hash = 2^256 - 1 >= n (tests hash reduction mod n).
const HASH_MAX_U256: [&str; 5] = [
    MAX_32_HEX,
    "e45054eb5b1abd976650f7f395bf51d0d8dd193e0174e7a14a1c8c127fbdf2db",
    "3238a4a44273ee0e6b79f9d08d86e3458b1d2a7fc68da4c9b7c2f56eb3e98362",
    "43ec3091b254ba400772bb6ccfb723ca8484e595600aa1ce694d6b6a0e5c07a0",
    "73fd34d82469680101d5a37d5a4900ce8fcf0754e2a28fbffa9f4e2e1f3a74ac",
];

// Valid signature with msg_hash == n (reduces to 0 mod n).
const HASH_EQ_N: [&str; 5] = [
    P256_N_HEX,
    "cb6d2861102c0c25ce39b7c17108c507782c452257884895c1fc7b74ab03ed83",
    "586b959cf87c0479c53daf7d29a4ea461b44e34bafc7a9d261c51d353ed0c542",
    "8e533b6fa0bf7b4625bb30667c01fb607ef9f8b8a80fef5b300628703187b2a3",
    "73eb1dbde03318366d069f83a6f5900053c73633cb041b21c55e1a86c1f400b4",
];

// Valid signature with msg_hash == 0 (u1 == 0 -> O + u2*Q).
const HASH_ZERO: [&str; 5] = [
    ZERO_32_HEX,
    "26efcebd0ee9e34a669187e18b3a9122b2f733945b649cc9f9f921e9f9dad812",
    "b510499ea1335edab02212d31f949a838aa187e0706196b91eb20a37810493bc",
    "ea68d7b6fedf0b71878938d51d71f8729e0acb8c2c6df8b3d79e8a4b90949ee0",
    "2a2744c972c9fce787014a964a8ea0c84d714feaa4de823fe85a224a4dd048fa",
];

// Valid signature where R = u1*G + u2*Q has n < R.x < p (R.x == n + 3, r == 3),
// verifying R.x mod n == r reduction (`#115` `0x5c3c207..0x5c3c2fb`).
const RX_GE_N_MOD_N_EQ_R: [&str; 5] = [
    "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef",
    "0000000000000000000000000000000000000000000000000000000000000003",
    "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
    "a7e8e7963f2d8ee205aa08182a5e27cdce0c1ba9351fa5217ef384da8b486f0d",
    "577ddb8059087c41011f79bf4fc40930a8c412f52615ac029584772bd1f69aa8",
];

// Valid signature where u1*G == u2*Q (exercises doubling branch in point addition).
const U1G_EQ_U2Q: [&str; 5] = [
    "368251f650761a845124e2b69673145edf22c81bedefdf3a04e9317da694b9d3",
    "6780c5fc70275e2c7061a0e7877bb174deadeb9887027f3fa83654158ba7f50c",
    "ea36f7b57dbc7b2bc6e96021135ad0350aded3f3c7149a0d56a702f359ff42fe",
    "5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c",
    "8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032",
];

// Valid signature with Q == G (Shamir G + Q == 2*G) and minimum valid s == 1.
const Q_EQ_G_S_ONE: [&str; 5] = [
    "94e82e0c1ed3bdb90743191a9c5bbf0d45e37d2c792c6ae3ff18917d23ca62bc",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "0000000000000000000000000000000000000000000000000000000000000001",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
];

// Valid signature with Q == G and maximum valid s == n - 1.
const Q_EQ_G_S_MAX: [&str; 5] = [
    "94e82e0c1ed3bdb90743191a9c5bbf0d45e37d2c792c6ae3ff18917d23ca62ba",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
];

// Valid signature with Q == -G (Shamir G + Q == O).
const Q_EQ_NEG_G: [&str; 5] = [
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    "cbe5d3942b92367c61b13dc6b96ed2297ec4c0f1dc499053cbea4c49f7660482",
    "37a2d4953bd04f84a744656183bf68126b4e228334789888a2942cae8138f447",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a",
];

// Invalid signature with valid scalars and on-curve Q where u1*G + u2*Q == O (must reject).
const R_IS_INFINITY: [&str; 5] = [
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63252e",
    "0000000000000000000000000000000000000000000000000000000000000007",
    "000000000000000000000000000000000000000000000000000000000000000b",
    "51590b7a515140d2d784c85608668fdfef8c82fd1f5be52421554a0dc3d033ed",
    "e0c17da8904a727d8ae1bf36bf8a79260d012f00d4d80888d1d0bb44fda16da4",
];

fn hex32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("valid hex");
    }
    out
}

fn encode_input(parts: [&str; 5]) -> Vec<u8> {
    let mut out = Vec::with_capacity(P256VERIFY_INPUT_LEN);
    for p in parts {
        out.extend_from_slice(&hex32(p));
    }
    out
}

fn ok_word_one() -> Vec<u8> {
    let mut w = vec![0u8; 32];
    w[31] = 1;
    w
}

struct DummyReadProvider;
impl ReadPrecompileProvider for DummyReadProvider {
    fn query_read_precompile(
        &self,
        _suffix: u16,
        _input: &[u8],
        _decoded: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        Err("dummy".to_string())
    }
}

fn setup_state_with_alice() -> EvmStateAdapter {
    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(20),
            code_hash: [0u8; 32],
        },
    );
    st
}

#[test]
fn valid_eip7951_rfc6979_and_boundary_vectors() {
    let cases = [
        ("RFC6979 sample (high-S)", RFC6979_SAMPLE_HIGH_S),
        ("RFC6979 sample (low-S twin)", RFC6979_SAMPLE_LOW_S),
        ("RFC6979 test (low-S)", RFC6979_TEST),
        ("hash = 2^256 - 1 >= n", HASH_MAX_U256),
        ("hash = n (mod n == 0)", HASH_EQ_N),
        ("hash = 0 (u1 == 0)", HASH_ZERO),
        ("R.x >= n (R.x mod n == r)", RX_GE_N_MOD_N_EQ_R),
        ("u1*G == u2*Q (doubling branch)", U1G_EQ_U2Q),
        ("Q == G, s == 1", Q_EQ_G_S_ONE),
        ("Q == G, s == n - 1", Q_EQ_G_S_MAX),
        ("Q == -G (Shamir G + Q == O)", Q_EQ_NEG_G),
    ];

    for (label, parts) in cases {
        let input = encode_input(parts);
        assert!(
            verify_p256_sig(
                &hex32(parts[0]),
                &hex32(parts[1]),
                &hex32(parts[2]),
                &hex32(parts[3]),
                &hex32(parts[4]),
            ),
            "{label}: verify_p256_sig must accept"
        );
        assert_eq!(
            run_p256verify(&input, P256VERIFY_GAS),
            PrecompileResult::Ok {
                gas_used: P256VERIFY_GAS,
                output: ok_word_one(),
            },
            "{label}: run_p256verify must return 32-byte 1 with 6900 gas"
        );
    }
}

#[test]
fn invalid_scalars_pubkeys_infinity_and_mutations_return_empty_consuming_6900_gas() {
    let base = RFC6979_SAMPLE_LOW_S;

    // 1. Scalar bounds: r/s == 0, == n, == n+1, == 2^256 - 1.
    for bad in [ZERO_32_HEX, P256_N_HEX, P256_N_PLUS_1_HEX, MAX_32_HEX] {
        let bad_r = [base[0], bad, base[2], base[3], base[4]];
        let bad_s = [base[0], base[1], bad, base[3], base[4]];
        for (kind, parts) in [("r", bad_r), ("s", bad_s)] {
            assert_eq!(
                run_p256verify(&encode_input(parts), P256VERIFY_GAS),
                PrecompileResult::Ok {
                    gas_used: P256VERIFY_GAS,
                    output: Vec::new(),
                },
                "invalid {kind}={bad} must return empty output consuming 6900 gas"
            );
        }
    }

    // 2. Pubkey bounds: qx/qy >= p, (0, 0) infinity, off-curve, negated y (wrong key).
    let off_curve_qy = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d446229a";
    let off_curve_qx = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb7";
    // p - qy is on-curve (-Q), valid point but wrong key for this signature.
    let neg_qy = "86fc01eff74743675be51616a9d7439b0d0e4df3d28160ae885c3d6b2bb9dd66";
    let invalid_cases = [
        ("qx == p", [base[0], base[1], base[2], P256_P_HEX, base[4]]),
        ("qy == p", [base[0], base[1], base[2], base[3], P256_P_HEX]),
        ("qx == max", [base[0], base[1], base[2], MAX_32_HEX, base[4]]),
        ("qy == max", [base[0], base[1], base[2], base[3], MAX_32_HEX]),
        ("(0, 0) infinity", [base[0], base[1], base[2], ZERO_32_HEX, ZERO_32_HEX]),
        ("off-curve qy+1", [base[0], base[1], base[2], base[3], off_curve_qy]),
        ("off-curve qx+1", [base[0], base[1], base[2], off_curve_qx, base[4]]),
        ("wrong key -Q", [base[0], base[1], base[2], base[3], neg_qy]),
        ("R == O (infinity)", R_IS_INFINITY),
    ];
    for (label, parts) in invalid_cases {
        assert_eq!(
            run_p256verify(&encode_input(parts), P256VERIFY_GAS),
            PrecompileResult::Ok {
                gas_used: P256VERIFY_GAS,
                output: Vec::new(),
            },
            "{label} must return empty output consuming 6900 gas"
        );
    }

    // 3. Single-bit flip in each 32-byte input field invalidates the signature.
    let valid_bytes = encode_input(RFC6979_SAMPLE_HIGH_S);
    for field_idx in 0..5 {
        let mut mutated = valid_bytes.clone();
        mutated[field_idx * 32 + 31] ^= 0x01;
        assert_eq!(
            run_p256verify(&mutated, P256VERIFY_GAS),
            PrecompileResult::Ok {
                gas_used: P256VERIFY_GAS,
                output: Vec::new(),
            },
            "mutating field {field_idx} must fail verification with empty output"
        );
    }
}

#[test]
fn gas_before_length_precedence_and_bad_lengths_match_node115() {
    let valid = encode_input(RFC6979_SAMPLE_HIGH_S);

    // `#115` `0x5c1edf8` (`cmp $0x1af4, %rcx`) runs BEFORE `0x5c1ee28` (`cmp $0xa0, %rdx`):
    // gas_limit < 6900 returns OutOfGas even when input length != 160!
    for len in [0usize, 1, 128, 159, 160, 161, 192] {
        let input = if len == 160 {
            valid.clone()
        } else {
            vec![0xaa; len]
        };
        assert_eq!(
            run_p256verify(&input, 0),
            PrecompileResult::OutOfGas,
            "len={len} gas=0 must OutOfGas"
        );
        assert_eq!(
            run_p256verify(&input, P256VERIFY_GAS - 1),
            PrecompileResult::OutOfGas,
            "len={len} gas=6899 must OutOfGas"
        );
        if len != P256VERIFY_INPUT_LEN {
            assert_eq!(
                run_p256verify(&input, P256VERIFY_GAS),
                PrecompileResult::Ok {
                    gas_used: P256VERIFY_GAS,
                    output: Vec::new(),
                },
                "len={len} gas=6900 must return Ok(6900, empty)"
            );
        }
    }
}

#[test]
fn spec_gating_prewarming_and_unscaled_dispatch_across_all_hardforks() {
    let valid = encode_input(RFC6979_SAMPLE_HIGH_S);
    let dummy_reads = DummyReadProvider;

    let expected = [
        (HyperEvmSpecId::Paris, false, 9usize),
        (HyperEvmSpecId::Cancun, false, 10),
        (HyperEvmSpecId::Prague, false, 17),
        (HyperEvmSpecId::Osaka, true, 18),
        (HyperEvmSpecId::Amsterdam, true, 18),
    ];

    for (spec, active, std_count) in expected {
        let pre = HyperEvmPrecompiles {
            spec,
            read_provider: None,
        };
        let warm = pre.warm_addresses();
        assert_eq!(warm.len(), std_count, "{spec:?} warm_addresses count");
        assert_eq!(
            warm.contains(&P256VERIFY_ADDRESS),
            active,
            "{spec:?} warm_addresses contains 0x0100"
        );
        assert_eq!(
            pre.is_precompile(&P256VERIFY_ADDRESS),
            active,
            "{spec:?} is_precompile(0x0100)"
        );

        let pre_with_reads = HyperEvmPrecompiles {
            spec,
            read_provider: Some(&dummy_reads),
        };
        assert_eq!(pre_with_reads.warm_addresses().len(), std_count + 21);

        // Scaled dispatch: 0x0100 is absent from `#115` `0x46a0eb0`, so even when
        // scaled_active == true, gas MUST remain unscaled 6900 on Osaka & Amsterdam!
        let mut scaled = pre.with_scaled(true);
        assert_eq!(scaled.is_precompile(&P256VERIFY_ADDRESS), active);
        if active {
            assert_eq!(
                scaled.run(&P256VERIFY_ADDRESS, &valid, P256VERIFY_GAS - 1),
                Ok(PrecompileResult::OutOfGas),
                "{spec:?} scaled_active=true gas=6899 must OutOfGas"
            );
            assert_eq!(
                scaled.run(&P256VERIFY_ADDRESS, &valid, P256VERIFY_GAS),
                Ok(PrecompileResult::Ok {
                    gas_used: P256VERIFY_GAS,
                    output: ok_word_one(),
                }),
                "{spec:?} scaled_active=true must remain unscaled (6900 gas)"
            );
        }
    }
}

#[test]
fn evm_block_execution_prague_inactive_vs_osaka_and_amsterdam_active_and_unscaled() {
    let valid = encode_input(RFC6979_SAMPLE_HIGH_S);

    for (spec, scaled_active, expect_active) in [
        (HyperEvmSpecId::Prague, false, false),
        (HyperEvmSpecId::Osaka, false, true),
        (HyperEvmSpecId::Osaka, true, true),
        (HyperEvmSpecId::Amsterdam, false, true),
        (HyperEvmSpecId::Amsterdam, true, true),
    ] {
        let mut st = setup_state_with_alice();
        let tx = Transaction::legacy(
            ALICE,
            TxKind::Call(P256VERIFY_ADDRESS),
            0,
            U256::ZERO,
            valid.clone(),
            100_000,
            U256::from_u64(GWEI),
        );
        let mut effects = Vec::new();
        let mut env = HyperEvmBlockEnv::build(
            200,
            1_700_000_000,
            EvmBlockKind::Small,
            0,
            spec,
            0,
            0,
            0,
        );
        env.scaled_precompiles_active = scaled_active;

        let out = build_evm_block_and_apply_l1_effects(
            &mut st,
            env,
            ExecutorConfig {
                coinbase: COINBASE,
                credit_priority_fee: true,
                ..ExecutorConfig::default()
            },
            &[tx],
            None,
            &|_, _| false,
            &mut effects,
        )
        .expect("block execution must succeed");

        assert_eq!(out.receipts.len(), 1);
        let receipt = &out.receipts[0].1;
        assert_eq!(receipt.exit, ExitKind::Success);
        if expect_active {
            assert_eq!(
                receipt.output,
                ok_word_one(),
                "{spec:?} scaled={scaled_active}: 0x0100 must return 32-byte 1"
            );
            // Intrinsic gas for 160-byte vector (all non-zero except 0 zero bytes -> check exact):
            let non_zero = valid.iter().filter(|&&b| b != 0).count() as u64;
            let zero = (valid.len() as u64) - non_zero;
            let intrinsic = 21_000 + non_zero * 16 + zero * 4;
            let floor = 21_000 + (non_zero * 4 + zero) * 10;
            let expected_gas = (intrinsic + P256VERIFY_GAS).max(floor);
            assert_eq!(
                receipt.gas_used, expected_gas,
                "{spec:?} scaled={scaled_active}: exact unscaled 6900 precompile gas"
            );
        } else {
            assert!(
                receipt.output.is_empty(),
                "{spec:?}: 0x0100 must be inactive empty account"
            );
            // Under Prague, 0x0100 is not a precompile so 0 precompile execution gas is charged.
            let non_zero = valid.iter().filter(|&&b| b != 0).count() as u64;
            let zero = (valid.len() as u64) - non_zero;
            let floor = 21_000 + (non_zero * 4 + zero) * 10;
            assert_eq!(receipt.gas_used, floor, "Prague must charge only floor/intrinsic gas");
        }
    }
}

#[test]
fn eip2929_warm_access_gas_and_staticcall_forwarding_for_0x0100() {
    // 1. Contract executing `PUSH2 0x0100; BALANCE; POP; STOP` with empty calldata:
    //    Prague treats 0x0100 as cold (2600 gas); Osaka & Amsterdam pre-warm it (100 gas),
    //    so Osaka/Amsterdam MUST be strictly 2500 gas cheaper!
    let balance_code = vec![
        0x61, 0x01, 0x00, // PUSH2 0x0100
        0x31, // BALANCE
        0x50, // POP
        0x00, // STOP
    ];
    let run_balance = |spec: HyperEvmSpecId| -> u64 {
        let mut st = setup_state_with_alice();
        st.set_contract(CALLER_CONTRACT, keccak256(&balance_code), balance_code.clone());
        let tx = Transaction::legacy(
            ALICE,
            TxKind::Call(CALLER_CONTRACT),
            0,
            U256::ZERO,
            Vec::new(),
            50_000,
            U256::from_u64(GWEI),
        );
        let mut effects = Vec::new();
        let out = build_evm_block_and_apply_l1_effects(
            &mut st,
            HyperEvmBlockEnv::build(201, 1_700_000_000, EvmBlockKind::Small, 0, spec, 0, 0, 0),
            ExecutorConfig {
                coinbase: COINBASE,
                credit_priority_fee: true,
                ..ExecutorConfig::default()
            },
            &[tx],
            None,
            &|_, _| false,
            &mut effects,
        )
        .expect("block must succeed");
        assert_eq!(out.receipts[0].1.exit, ExitKind::Success);
        out.receipts[0].1.gas_used
    };

    let prague_gas = run_balance(HyperEvmSpecId::Prague);
    let osaka_gas = run_balance(HyperEvmSpecId::Osaka);
    let amsterdam_gas = run_balance(HyperEvmSpecId::Amsterdam);
    assert_eq!(
        prague_gas - osaka_gas,
        2_500,
        "Osaka must pre-warm 0x0100 (100 warm vs 2600 cold under Prague)"
    );
    assert_eq!(
        osaka_gas, amsterdam_gas,
        "Amsterdam must also pre-warm 0x0100 identically to Osaka"
    );

    // 2. Contract calling STATICCALL(forwarded_gas, 0x0100, 0, calldatasize, 0, 32)
    //    and returning `(success_word || returndatasize_word || ret_word)` (96 bytes):
    //    forwarded_gas = 6899 -> success=0, returndatasize=0;
    //    forwarded_gas = 6900 -> success=1, returndatasize=32, ret_word=1.
    let make_staticcall_code = |fwd_gas: u16| -> Vec<u8> {
        vec![
            0x36, // CALLDATASIZE
            0x60, 0x00, // src = 0
            0x61, 0x01, 0x00, // dst = 0x100 (disjoint from mem[0..96] output buffer)
            0x37, // CALLDATACOPY
            0x60, 0x20, // retSize = 32
            0x60, 0x40, // retOffset = 64
            0x36, // argSize = calldatasize
            0x61, 0x01, 0x00, // argOffset = 0x100
            0x61, 0x01, 0x00, // addr = 0x0100
            0x61, (fwd_gas >> 8) as u8, (fwd_gas & 0xff) as u8, // gas = fwd_gas
            0xfa, // STATICCALL -> pushes success (0/1)
            0x60, 0x00, 0x52, // MSTORE success at mem[0..32]
            0x3d, // RETURNDATASIZE
            0x60, 0x20, 0x52, // MSTORE returndatasize at mem[32..64]
            0x60, 0x60, 0x60, 0x00, 0xf3, // RETURN mem[0..96]
        ]
    };

    let valid = encode_input(RFC6979_SAMPLE_LOW_S);
    for (fwd_gas, expect_ok) in [(6_899u16, false), (6_900u16, true)] {
        let code = make_staticcall_code(fwd_gas);
        let mut st = setup_state_with_alice();
        st.set_contract(CALLER_CONTRACT, keccak256(&code), code);
        let tx = Transaction::legacy(
            ALICE,
            TxKind::Call(CALLER_CONTRACT),
            0,
            U256::ZERO,
            valid.clone(),
            200_000,
            U256::from_u64(GWEI),
        );
        let mut effects = Vec::new();
        let out = build_evm_block_and_apply_l1_effects(
            &mut st,
            HyperEvmBlockEnv::build(
                202,
                1_700_000_000,
                EvmBlockKind::Small,
                0,
                HyperEvmSpecId::Osaka,
                0,
                0,
                0,
            ),
            ExecutorConfig {
                coinbase: COINBASE,
                credit_priority_fee: true,
                ..ExecutorConfig::default()
            },
            &[tx],
            None,
            &|_, _| false,
            &mut effects,
        )
        .expect("outer contract call must succeed");

        let receipt = &out.receipts[0].1;
        assert_eq!(receipt.exit, ExitKind::Success);
        assert_eq!(receipt.output.len(), 96);
        let mut expected_out = vec![0u8; 96];
        if expect_ok {
            expected_out[31] = 1; // success = 1
            expected_out[63] = 32; // returndatasize = 32
            expected_out[95] = 1; // returned word = 1
        }
        assert_eq!(
            receipt.output, expected_out,
            "STATICCALL(gas={fwd_gas}, 0x0100) mismatch"
        );
    }
}
