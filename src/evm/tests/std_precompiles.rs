use evm::blake2f::{run_blake2f, BLAKE2F_INPUT_LEN, BLAKE2F_OUTPUT_LEN};
use evm::interpreter::PrecompileResult;
use evm::modexp::{
    modexp_gas_berlin, modexp_gas_osaka, run_modexp, run_modexp_berlin, run_modexp_osaka,
    MODEXP_BERLIN_MIN_GAS, MODEXP_OSAKA_MAX_LEN, MODEXP_OSAKA_MIN_GAS,
};
use evm::ripemd160::{ripemd160, ripemd160_gas, run_ripemd160};
use evm::sha256::sha256;
use evm::{
    build_evm_block_and_apply_l1_effects, keccak256, Address, EvmAccountRecord, EvmBlockKind,
    EvmStateAdapter, ExecError, ExecutorConfig, ExitKind, Fatal, Halt, HyperEvmBlockEnv,
    HyperEvmPrecompiles, HyperEvmSpecId, Precompiles, Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const CALLER_CONTRACT: Address = [0xaa; 20];
const GWEI: u64 = 1_000_000_000;

fn precompile_addr(last: u8) -> Address {
    let mut a = [0u8; 20];
    a[19] = last;
    a
}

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

fn modexp_input(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + base.len() + exp.len() + modulus.len());
    out.extend_from_slice(&U256::from_u64(base.len() as u64).to_be_bytes());
    out.extend_from_slice(&U256::from_u64(exp.len() as u64).to_be_bytes());
    out.extend_from_slice(&U256::from_u64(modulus.len() as u64).to_be_bytes());
    out.extend_from_slice(base);
    out.extend_from_slice(exp);
    out.extend_from_slice(modulus);
    out
}

fn fund_and_install(st: &mut EvmStateAdapter, contract: Address, code: &[u8]) {
    st.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    st.set_contract(contract, keccak256(code), code.to_vec());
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
fn ripemd160_0x03_vectors_gas_and_unscaled_dispatch() {
    // Vectors verified against ISO/IEC 10118-3 and node #115 0x5bed950 + 0x5c3ce60.
    let vectors: &[(&[u8], &str, u64)] = &[
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31", 600),
        (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe", 720),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", 720),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36", 720),
        (b"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc", 720),
        (&[b'a'; 55], "0d8a8c9063a48576a7c97e9f95253a6e53ff6765", 840),
        (&[b'a'; 56], "e72334b46c83cc70bef979e15453706c95b888be", 840),
        (&[b'a'; 63], "e640041293fe663b9bf3f8c21ffecac03819e6b2", 840),
        (&[b'a'; 64], "9dfb7d374ad924f3f88de96291c33e9abed53e32", 840),
        (&[b'a'; 65], "99724bb11811e7166af38f671b6a082d8ab4960b", 960),
        (&[b'a'; 128], "8dfdfb32b2ed5cb41a73478b4fd60cc5b4648b15", 1080),
    ];

    let mut unscaled = HyperEvmPrecompiles { spec: HyperEvmSpecId::Osaka, read_provider: None };
    let mut scaled = HyperEvmPrecompiles { spec: HyperEvmSpecId::Osaka, read_provider: None }
        .with_scaled(true);
    let addr = precompile_addr(0x03);

    for &(input, expected_digest, expected_gas) in vectors {
        assert_eq!(ripemd160_gas(input.len()), Some(expected_gas));
        assert_eq!(run_ripemd160(input, expected_gas - 1), PrecompileResult::OutOfGas);

        let mut expected_out = vec![0u8; 32];
        expected_out[12..32].copy_from_slice(&decode_hex(expected_digest));

        // Unscaled dispatch.
        assert_eq!(
            unscaled.run(&addr, input, expected_gas),
            Ok(PrecompileResult::Ok { gas_used: expected_gas, output: expected_out.clone() })
        );
        // 0x03 is NOT in SCALED_PRECOMPILES (0x46a0eb0), so scaled mode charges the exact same gas.
        assert_eq!(
            scaled.run(&addr, input, expected_gas),
            Ok(PrecompileResult::Ok { gas_used: expected_gas, output: expected_out })
        );
    }
}

#[test]
fn modexp_0x05_gas_pins_match_node115_berlin_and_osaka() {
    // 28 boundary tuples directly verified against #115 0x5c0a9e0 (Berlin) and 0x5c0a7d0 (Osaka).
    let cases: &[(u64, u64, u64, U256, u64, u64)] = &[
        (0, 0, 0, U256([0x0, 0x0, 0x0, 0x0]), 200, 500),
        (1, 1, 1, U256([0x5, 0x0, 0x0, 0x0]), 200, 500),
        (32, 32, 32, U256([0x0, 0x0, 0x0, 0x0]), 200, 500),
        (32, 32, 32, U256([0x1, 0x0, 0x0, 0x0]), 200, 500),
        (32, 32, 32, U256([0x0, 0x0, 0x0, 0x8000_0000_0000_0000]), 1360, 4080),
        (32, 32, 32, U256::MAX, 1360, 4080),
        (32, 33, 32, U256::ZERO, 200, 500),
        (32, 33, 32, U256::ONE, 200, 500),
        (32, 33, 32, U256::from_u64(0xff), 200, 500),
        (32, 33, 32, U256([0x0, 0x0, 0x0, 0x0100_0000_0000_0000]), 1365, 4224),
        (33, 1, 32, U256::ONE, 200, 500),
        (33, 32, 33, U256([0x0, 0x0, 0x0, 0x8000_0000_0000_0000]), 2125, 12750),
        (33, 33, 33, U256([0x0, 0x0, 0x0, 0x8000_0000_0000_0000]), 2191, 13550),
        (64, 64, 64, U256([0x0, 0x0, 0x1, 0x0]), 8192, 81920),
        (128, 32, 128, U256::MAX, 21760, 130560),
        (1024, 0, 1, U256::ZERO, 5461, 32768),
        (1024, 1, 1024, U256::ONE, 5461, 32768),
        (1024, 32, 1024, U256::MAX, 1_392_640, 8_355_840),
        (1024, 33, 1024, U256::ZERO, 43_690, 524_288),
        (1024, 1024, 1024, U256::MAX, 44_733_781, 528_449_536),
        (1025, 0, 1, U256::ZERO, 5547, 33282),
        (0, u64::MAX, 0, U256::ZERO, 200, u64::MAX),
        (1, u64::MAX, 1, U256::MAX, 6_148_914_691_236_517_205, u64::MAX),
        (32, (1u64 << 61) + 32, 32, U256([0x0, 0x0, 0x0, 0x8000_0000_0000_0000]), u64::MAX, u64::MAX),
        (32, (1u64 << 60) + 32, 32, U256([0x0, 0x0, 0x0, 0x8000_0000_0000_0000]), u64::MAX, u64::MAX),
        (u64::MAX, 1, 1, U256::ONE, u64::MAX, u64::MAX),
        (7, 5, 8, U256::from_u64(3), 200, 500),
        (8, 5, 9, U256::from_u64(3), 200, 500),
    ];

    for &(b, e, m, ref eh, want_berlin, want_osaka) in cases {
        assert_eq!(
            modexp_gas_berlin(b, e, m, eh),
            want_berlin,
            "Berlin mismatch for ({b}, {e}, {m})"
        );
        assert_eq!(
            modexp_gas_osaka(b, e, m, eh),
            want_osaka,
            "Osaka mismatch for ({b}, {e}, {m})"
        );
    }
}

#[test]
fn modexp_0x05_multi_limb_vectors_and_spec_boundaries() {
    // 1. Fermat's Little Theorem on secp256k1 prime p = 2^256 - 2^32 - 977: 3^(p-1) mod p == 1.
    let base_fermat = decode_hex("0000000000000000000000000000000000000000000000000000000000000003");
    let exp_fermat = decode_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e");
    let mod_fermat = decode_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    let inp_fermat = modexp_input(&base_fermat, &exp_fermat, &mod_fermat);
    let mut one_32 = vec![0u8; 32];
    one_32[31] = 1;

    assert_eq!(run_modexp(HyperEvmSpecId::Prague, &inp_fermat, 1359), PrecompileResult::OutOfGas);
    assert_eq!(
        run_modexp(HyperEvmSpecId::Prague, &inp_fermat, 1360),
        PrecompileResult::Ok { gas_used: 1360, output: one_32.clone() }
    );
    assert_eq!(run_modexp(HyperEvmSpecId::Osaka, &inp_fermat, 4079), PrecompileResult::OutOfGas);
    assert_eq!(
        run_modexp(HyperEvmSpecId::Osaka, &inp_fermat, 4080),
        PrecompileResult::Ok { gas_used: 4080, output: one_32 }
    );

    // 2. 64B base, 40B exp (>32 to exercise *8 vs *16), 64B mod.
    let b2: Vec<u8> = (0..64).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
    let e2: Vec<u8> = (0..40).map(|i| ((i * 19 + 7) & 0xff) as u8).collect();
    let mut m2 = vec![0x80u8];
    m2.extend((0..62).map(|i| ((i * 53 + 29) & 0xff) as u8));
    m2.push(0xff);
    let inp2 = modexp_input(&b2, &e2, &m2);
    let want2 = decode_hex(
        "132cca936ee38a991a8c3356e60de496da1f9b687391a522cc5fd02afd612bc9\
         b2e86a9ceb7eb9538b1b04c0a18fafd705b43410c3b47977d035614f3b5fecec",
    );
    assert_eq!(run_modexp(HyperEvmSpecId::Cancun, &inp2, 6697), PrecompileResult::OutOfGas);
    assert_eq!(
        run_modexp(HyperEvmSpecId::Cancun, &inp2, 6698),
        PrecompileResult::Ok { gas_used: 6698, output: want2.clone() }
    );
    assert_eq!(run_modexp(HyperEvmSpecId::Osaka, &inp2, 48_383), PrecompileResult::OutOfGas);
    assert_eq!(
        run_modexp(HyperEvmSpecId::Osaka, &inp2, 48_384),
        PrecompileResult::Ok { gas_used: 48_384, output: want2 }
    );

    // 3. Full 1024-byte (8192-bit) Osaka EIP-7823 upper boundary (RSA e=65537).
    let b3: Vec<u8> = (0..1024).map(|i| ((i * 17 + 3) & 0xff) as u8).collect();
    let e3 = [0x01u8, 0x00, 0x01];
    let mut m3 = vec![0xc0u8];
    m3.extend((0..1022).map(|i| ((i * 23 + 1) & 0xff) as u8));
    m3.push(0x01);
    let inp3 = modexp_input(&b3, &e3, &m3);
    let want3_sha = "64b89010657b14fc773d596760797b8853a942e21b5d97e9faa0934dd299f8f1";
    match run_modexp(HyperEvmSpecId::Osaka, &inp3, 524_288) {
        PrecompileResult::Ok { gas_used, output } => {
            assert_eq!(gas_used, 524_288);
            assert_eq!(output.len(), 1024);
            assert_eq!(hex(&sha256(&output)), want3_sha);
        }
        other => panic!("unexpected 1024B Osaka result: {other:?}"),
    }
    assert_eq!(run_modexp(HyperEvmSpecId::Osaka, &inp3, 524_287), PrecompileResult::OutOfGas);
    match run_modexp(HyperEvmSpecId::Prague, &inp3, 87_381) {
        PrecompileResult::Ok { gas_used, output } => {
            assert_eq!(gas_used, 87_381);
            assert_eq!(hex(&sha256(&output)), want3_sha);
        }
        other => panic!("unexpected 1024B Prague result: {other:?}"),
    }

    // 4. Truncated body right-zero-padding: base=[3], exp=[5], mod_len=2 raw=[0x01] -> mod=0x0100=256.
    let mut trunc = Vec::new();
    trunc.extend_from_slice(&U256::from_u64(1).to_be_bytes());
    trunc.extend_from_slice(&U256::from_u64(1).to_be_bytes());
    trunc.extend_from_slice(&U256::from_u64(2).to_be_bytes());
    trunc.extend_from_slice(&[3, 5, 0x01]); // missing 2nd byte of mod => right-padded with 0x00!
    assert_eq!(
        run_modexp_berlin(&trunc, MODEXP_BERLIN_MIN_GAS),
        PrecompileResult::Ok { gas_used: 200, output: vec![0x00, 0xf3] }
    );

    // 5. Berlin exp_len > u64::MAX saturates (0x5c09bba): with base_len=0, mod_len=0 it still succeeds!
    let mut huge_exp = [0u8; 96];
    huge_exp[32..64].copy_from_slice(&U256([0, 1, 0, 0]).to_be_bytes()); // exp_len = 2^64
    assert_eq!(
        run_modexp_berlin(&huge_exp, MODEXP_BERLIN_MIN_GAS),
        PrecompileResult::Ok { gas_used: 200, output: Vec::new() }
    );
    // On Osaka, exp_len > 1024 fails with EIP-7823 limit (after < 500 OOG precheck).
    assert_eq!(run_modexp_osaka(&huge_exp, MODEXP_OSAKA_MIN_GAS - 1), PrecompileResult::OutOfGas);
    assert!(matches!(run_modexp_osaka(&huge_exp, MODEXP_OSAKA_MIN_GAS), PrecompileResult::Failed(Some(_))));

    // 6. Berlin base_len > u64::MAX or mod_len > u64::MAX -> Failed (0x5c09b5f).
    let mut huge_base = [0u8; 96];
    huge_base[0..32].copy_from_slice(&U256([0, 1, 0, 0]).to_be_bytes());
    assert_eq!(run_modexp_berlin(&huge_base, 199), PrecompileResult::OutOfGas);
    assert!(matches!(run_modexp_berlin(&huge_base, 200), PrecompileResult::Failed(Some(_))));

    // 7. EIP-7823 rejects 1025 on ANY of base_len, exp_len, mod_len on Osaka/Amsterdam.
    for field in 0..3 {
        let mut hdr = [0u8; 96];
        hdr[field * 32..(field + 1) * 32]
            .copy_from_slice(&U256::from_u64(MODEXP_OSAKA_MAX_LEN + 1).to_be_bytes());
        assert!(matches!(run_modexp(HyperEvmSpecId::Osaka, &hdr, 500), PrecompileResult::Failed(Some(_))));
        assert!(matches!(run_modexp(HyperEvmSpecId::Amsterdam, &hdr, 500), PrecompileResult::Failed(Some(_))));
    }
}

#[test]
fn blake2f_0x09_vectors_sigma_wraparound_and_precedence() {
    // 1. 24-round vector directly verified against node #115 0x5c38870 (exercises SIGMA[r % 10] wrap).
    let mut inp24 = Vec::with_capacity(BLAKE2F_INPUT_LEN);
    inp24.extend_from_slice(&24u32.to_be_bytes());
    inp24.extend((0..64).map(|i| ((i * 7 + 3) & 0xff) as u8));
    inp24.extend((0..128).map(|i| ((i * 13 + 5) & 0xff) as u8));
    inp24.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    inp24.extend_from_slice(&0xaabb_ccdd_eeff_0011u64.to_le_bytes());
    inp24.push(0);
    assert_eq!(inp24.len(), BLAKE2F_INPUT_LEN);
    let expected24 = "8919bc12b90de363c98bf917acb67422d43e0ec4b0ee824f74da4a45e7fe0202\
                      1a82f91d7f16532f20ecd5000b4c74adf8ae1dfa20d18e7595bcd714f2420fd3";

    assert_eq!(run_blake2f(&inp24, 23), PrecompileResult::OutOfGas);
    match run_blake2f(&inp24, 24) {
        PrecompileResult::Ok { gas_used, output } => {
            assert_eq!(gas_used, 24);
            assert_eq!(output.len(), BLAKE2F_OUTPUT_LEN);
            assert_eq!(hex(&output), expected24);
        }
        other => panic!("unexpected 24-round blake2f result: {other:?}"),
    }

    // 2. Multi-block f=0 -> f=1 chaining matches BLAKE2b-512 of a 131-byte message.
    // First block (128 bytes of 0x41 'A', t0=128, f=0) feeds into second block (3 bytes "abc", t0=131, f=1).
    let iv_b2b512 = decode_hex(
        "48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5\
         d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b",
    );
    let mut blk1 = Vec::with_capacity(213);
    blk1.extend_from_slice(&12u32.to_be_bytes());
    blk1.extend_from_slice(&iv_b2b512);
    blk1.extend_from_slice(&[b'A'; 128]);
    blk1.extend_from_slice(&128u64.to_le_bytes());
    blk1.extend_from_slice(&0u64.to_le_bytes());
    blk1.push(0);
    let mid_state = match run_blake2f(&blk1, 12) {
        PrecompileResult::Ok { gas_used: 12, output } => output,
        other => panic!("unexpected blk1 result: {other:?}"),
    };
    let mut blk2 = Vec::with_capacity(213);
    blk2.extend_from_slice(&12u32.to_be_bytes());
    blk2.extend_from_slice(&mid_state);
    blk2.extend_from_slice(b"abc");
    blk2.extend_from_slice(&[0u8; 125]);
    blk2.extend_from_slice(&131u64.to_le_bytes());
    blk2.extend_from_slice(&0u64.to_le_bytes());
    blk2.push(1);
    let final_hash = match run_blake2f(&blk2, 12) {
        PrecompileResult::Ok { gas_used: 12, output } => output,
        other => panic!("unexpected blk2 result: {other:?}"),
    };
    assert_eq!(
        hex(&final_hash),
        "676c723338d127b1da03e88f65260274509f63511059e91a05224b54e3c07dc8\
         a32e05cc215270d3c4c4c977421ba52f48fe65e63487d0f251e38b130fc26b5a"
    );

    // 3. Precedence check via HyperEvmPrecompiles::run: len != 213 -> Failed; gas < rounds -> OOG before flag.
    let mut pre = HyperEvmPrecompiles { spec: HyperEvmSpecId::Cancun, read_provider: None };
    let addr = precompile_addr(0x09);
    assert!(matches!(pre.run(&addr, &[0u8; 212], 0), Ok(PrecompileResult::Failed(Some(_)))));
    let mut bad = vec![0u8; 213];
    bad[3] = 10;
    bad[212] = 0xff;
    assert_eq!(pre.run(&addr, &bad, 9), Ok(PrecompileResult::OutOfGas));
    assert!(matches!(pre.run(&addr, &bad, 10), Ok(PrecompileResult::Failed(Some(_)))));
}

#[test]
fn scaled_precompile_dispatch_scales_0x05_and_0x09_by_10x_per_node115() {
    // 0x46a0eb0 routes 0x05 -> 0x5c0b080 (Osaka, div 10) and 0x09 -> 0x5c16650 (div 10).
    let mut scaled_prague = HyperEvmPrecompiles {
        spec: HyperEvmSpecId::Prague,
        read_provider: None,
    }
    .with_scaled(true);

    // 0x05 MODEXP scaled: even under Prague, 0x46a0eb0 calls 0x5c0b080 (Osaka min 500 * 10 = 5000).
    let mod_inp = modexp_input(&[3], &[5], &[7]);
    assert_eq!(
        scaled_prague.run(&precompile_addr(0x05), &mod_inp, 4999),
        Ok(PrecompileResult::OutOfGas)
    );
    assert_eq!(
        scaled_prague.run(&precompile_addr(0x05), &mod_inp, 5000),
        Ok(PrecompileResult::Ok { gas_used: 5000, output: vec![5] })
    );

    // Scaled 0x05 enforces Osaka EIP-7823 1024-byte cap AFTER the 5000-gas precheck.
    let mut over_cap = [0u8; 96];
    over_cap[..32].copy_from_slice(&U256::from_u64(1025).to_be_bytes());
    assert_eq!(
        scaled_prague.run(&precompile_addr(0x05), &over_cap, 4999),
        Ok(PrecompileResult::OutOfGas)
    );
    assert!(matches!(scaled_prague.run(&precompile_addr(0x05), &over_cap, 5000), Ok(PrecompileResult::Failed(None))));

    // 0x09 BLAKE2F scaled: rounds=12 needs 120 gas (119 / 10 = 11 -> OOG; 120 / 10 = 12 -> 120).
    let mut b2_inp = vec![0u8; 213];
    b2_inp[3] = 12;
    assert_eq!(
        scaled_prague.run(&precompile_addr(0x09), &b2_inp, 119),
        Ok(PrecompileResult::OutOfGas)
    );
    match scaled_prague.run(&precompile_addr(0x09), &b2_inp, 120) {
        Ok(PrecompileResult::Ok { gas_used, output }) => {
            assert_eq!(gas_used, 120);
            assert_eq!(output.len(), 64);
        }
        other => panic!("unexpected scaled blake2f result: {other:?}"),
    }
    // rounds = 0 with gas_limit = 0 still succeeds at 0 gas.
    let b2_zero = vec![0u8; 213];
    match scaled_prague.run(&precompile_addr(0x09), &b2_zero, 0) {
        Ok(PrecompileResult::Ok { gas_used, .. }) => assert_eq!(gas_used, 0),
        other => panic!("unexpected scaled blake2f 0-round result: {other:?}"),
    }
    // Invalid flag with gas_limit = 119 -> OOG (119 / 10 = 11 < 12); with 120 -> Failed.
    b2_inp[212] = 2;
    assert_eq!(
        scaled_prague.run(&precompile_addr(0x09), &b2_inp, 119),
        Ok(PrecompileResult::OutOfGas)
    );
    assert!(matches!(scaled_prague.run(&precompile_addr(0x09), &b2_inp, 120), Ok(PrecompileResult::Failed(None))));
}

#[test]
fn evm_bytecode_staticcall_executes_0x03_0x05_and_0x09_end_to_end() {
    // 1. Direct calls to 0x03, 0x05, 0x09 through build_evm_block_and_apply_l1_effects (unscaled vs scaled).
    let mod_inp = modexp_input(&[3], &[5], &[7]);
    let b2_abc = decode_hex(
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
    let b2_expected = decode_hex(
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
         7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
    );

    // 0x03 direct tx on Osaka.
    let mut st = EvmStateAdapter::new();
    st.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out03 = run_single_tx(&mut st, HyperEvmSpecId::Osaka, false, precompile_addr(0x03), b"abc".to_vec(), 100_000)
        .expect("0x03 tx must succeed");
    assert_eq!(out03.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(&out03.receipts[0].1.output[..12], &[0u8; 12]);
    assert_eq!(&out03.receipts[0].1.output[12..], &ripemd160(b"abc"));

    // 0x05 direct tx on Osaka unscaled (500 precompile gas) vs scaled (5000 precompile gas).
    let mut st_unscaled = EvmStateAdapter::new();
    st_unscaled.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out05_u = run_single_tx(&mut st_unscaled, HyperEvmSpecId::Osaka, false, precompile_addr(0x05), mod_inp.clone(), 100_000)
        .expect("unscaled 0x05 must succeed");
    assert_eq!(out05_u.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out05_u.receipts[0].1.output, vec![5]);

    let mut st_scaled = EvmStateAdapter::new();
    st_scaled.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out05_s = run_single_tx(&mut st_scaled, HyperEvmSpecId::Osaka, true, precompile_addr(0x05), mod_inp, 100_000)
        .expect("scaled 0x05 must succeed");
    assert_eq!(out05_s.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out05_s.receipts[0].1.output, vec![5]);
    // 99-byte calldata (93 zero + 6 nonzero => 117 tokens): initial = 21_468, EIP-7623 floor = 22_170.
    // Unscaled: 21_468 + 500 = 21_968 -> lifted to floor 22_170.
    // Scaled:   21_468 + 5_000 = 26_468 (above floor).
    assert_eq!(out05_u.receipts[0].1.gas_used, 22_170);
    assert_eq!(out05_s.receipts[0].1.gas_used, 26_468);

    // Larger MODEXP input (secp256k1 Fermat: 4080 unscaled vs 40800 scaled, both above floor).
    let fermat_inp = modexp_input(
        &decode_hex("0000000000000000000000000000000000000000000000000000000000000003"),
        &decode_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"),
        &decode_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
    );
    let mut st_fu = EvmStateAdapter::new();
    st_fu.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out_fu = run_single_tx(&mut st_fu, HyperEvmSpecId::Osaka, false, precompile_addr(0x05), fermat_inp.clone(), 200_000)
        .expect("unscaled fermat 0x05 must succeed");
    let mut st_fs = EvmStateAdapter::new();
    st_fs.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out_fs = run_single_tx(&mut st_fs, HyperEvmSpecId::Osaka, true, precompile_addr(0x05), fermat_inp, 200_000)
        .expect("scaled fermat 0x05 must succeed");
    assert_eq!(out_fs.receipts[0].1.gas_used - out_fu.receipts[0].1.gas_used, 40_800 - 4_080);

    // 0x09 direct tx on Osaka unscaled vs scaled.
    let mut st_b2_u = EvmStateAdapter::new();
    st_b2_u.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out09_u = run_single_tx(&mut st_b2_u, HyperEvmSpecId::Osaka, false, precompile_addr(0x09), b2_abc.clone(), 100_000)
        .expect("unscaled 0x09 must succeed");
    assert_eq!(out09_u.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out09_u.receipts[0].1.output, b2_expected);

    let mut st_b2_s = EvmStateAdapter::new();
    st_b2_s.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let b2_abc_copy = b2_abc.clone();
    let out09_s = run_single_tx(&mut st_b2_s, HyperEvmSpecId::Osaka, true, precompile_addr(0x09), b2_abc, 100_000)
        .expect("scaled 0x09 must succeed");
    assert_eq!(out09_s.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out09_s.receipts[0].1.output, b2_expected);

    // High-round 0x09 input (2000 rounds: 2000 unscaled vs 20000 scaled, both above EIP-7623 floor).
    let mut b2_2000 = vec![0u8; BLAKE2F_INPUT_LEN];
    b2_2000[..4].copy_from_slice(&2_000u32.to_be_bytes());
    let mut st_b2_hi_u = EvmStateAdapter::new();
    st_b2_hi_u.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out09_hi_u = run_single_tx(&mut st_b2_hi_u, HyperEvmSpecId::Osaka, false, precompile_addr(0x09), b2_2000.clone(), 100_000)
        .expect("unscaled 2000-round 0x09 must succeed");
    let mut st_b2_hi_s = EvmStateAdapter::new();
    st_b2_hi_s.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out09_hi_s = run_single_tx(&mut st_b2_hi_s, HyperEvmSpecId::Osaka, true, precompile_addr(0x09), b2_2000, 100_000)
        .expect("scaled 2000-round 0x09 must succeed");
    assert_eq!(out09_hi_u.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out09_hi_s.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out09_hi_s.receipts[0].1.output, out09_hi_u.receipts[0].1.output);
    assert_eq!(out09_hi_s.receipts[0].1.gas_used - out09_hi_u.receipts[0].1.gas_used, 20_000 - 2_000);

    // 2. Contract calling 0x03 via STATICCALL and storing the 32-byte result in slot 0.
    // mem[0..32] = 0x2a; STATICCALL(gas, 0x03, in=0..32, out=32..64); slot[0] = mload(32); stop
    let code = decode_hex("602a 6000 52 6020 6020 6020 6000 6003 5a fa 50 6020 51 6000 55 00");
    let mut st_c = EvmStateAdapter::new();
    fund_and_install(&mut st_c, CALLER_CONTRACT, &code);
    let out_c = run_single_tx(&mut st_c, HyperEvmSpecId::Osaka, false, CALLER_CONTRACT, vec![], 200_000)
        .expect("STATICCALL 0x03 contract must succeed");
    assert_eq!(out_c.receipts[0].1.exit, ExitKind::Success);
    let mut word = [0u8; 32];
    word[31] = 0x2a;
    let mut expected_slot = [0u8; 32];
    expected_slot[12..32].copy_from_slice(&ripemd160(&word));
    assert_eq!(st_c.storage_peek(&CALLER_CONTRACT, &[0u8; 32]), expected_slot);

    // 2b. Contract forwarding calldata via STATICCALL to precompile 0x05 and returning output.
    // calldatacopy(0, 0, calldatasize); pop(staticcall(gas, 0x05, 0, calldatasize, 0, 0));
    // returndatacopy(0, 0, returndatasize); return(0, returndatasize)
    let proxy05 = decode_hex("36 5f 5f 37 5f 5f 36 5f 6005 5a fa 50 3d 5f 5f 3e 3d 5f f3");
    let mut st_p5 = EvmStateAdapter::new();
    fund_and_install(&mut st_p5, CALLER_CONTRACT, &proxy05);
    let out_p5 = run_single_tx(
        &mut st_p5,
        HyperEvmSpecId::Osaka,
        false,
        CALLER_CONTRACT,
        modexp_input(&[2], &[10], &1000u16.to_be_bytes()),
        200_000,
    )
    .expect("STATICCALL 0x05 proxy must succeed");
    assert_eq!(out_p5.receipts[0].1.exit, ExitKind::Success);
    // 2^10 mod 1000 = 1024 mod 1000 = 24 = 0x0018 (mod_len = 2).
    assert_eq!(out_p5.receipts[0].1.output, vec![0x00, 0x18]);

    // 2c. Contract forwarding calldata via STATICCALL to precompile 0x09 and returning 64-byte output.
    let proxy09 = decode_hex("36 5f 5f 37 5f 5f 36 5f 6009 5a fa 50 3d 5f 5f 3e 3d 5f f3");
    let mut st_p9 = EvmStateAdapter::new();
    fund_and_install(&mut st_p9, CALLER_CONTRACT, &proxy09);
    let out_p9 = run_single_tx(
        &mut st_p9,
        HyperEvmSpecId::Osaka,
        false,
        CALLER_CONTRACT,
        b2_abc_copy,
        200_000,
    )
    .expect("STATICCALL 0x09 proxy must succeed");
    assert_eq!(out_p9.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out_p9.receipts[0].1.output, b2_expected);

    // 3. Failed precompile (e.g. bad 0x09 input length) halts frame with PrecompileFailure (not Fatal!).
    let mut st_fail = EvmStateAdapter::new();
    st_fail.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] });
    let out_fail = run_single_tx(&mut st_fail, HyperEvmSpecId::Osaka, false, precompile_addr(0x09), vec![0u8; 10], 100_000)
        .expect("invalid blake2f input halts frame instead of aborting block");
    assert_eq!(out_fail.receipts[0].1.exit, ExitKind::Halt(Halt::PrecompileFailure(Some(evm::PrecompileError::Blake2WrongLength))));
}

#[test]
fn all_18_standard_precompiles_are_implemented_and_never_return_fatal() {
    let mut all_addrs: Vec<Address> = (0x01..=0x11u8).map(precompile_addr).collect();
    all_addrs.push(evm::p256::P256VERIFY_ADDRESS);
    assert_eq!(all_addrs.len(), 18);

    for scaled_active in [false, true] {
        let mut pre = HyperEvmPrecompiles {
            spec: HyperEvmSpecId::Osaka,
            read_provider: None,
        }
        .with_scaled(scaled_active);

        for addr in &all_addrs {
            assert!(pre.is_precompile(addr), "{addr:02x?} must be registered on Osaka");
            let res = pre.run(addr, &[], 3_000_000);
            assert!(
                !matches!(res, Err(Fatal::UnimplementedPrecompile(_))),
                "{addr:02x?} (scaled={scaled_active}) must be implemented inline, got {res:?}"
            );
        }
    }
}
