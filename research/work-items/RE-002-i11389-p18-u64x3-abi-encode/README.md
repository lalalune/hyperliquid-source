# RE-002 (11389): ethers-core <(u64, u64, u64) as AbiEncode>::encode at 0x44e6af0

Target: Linux x86-64 node 115 (artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301). Static analysis only; no captured binary ran.

## Result

One new window, 0x44e6af0..0x44e6c34 (324 B, one complete .text FDE). The rebuilt symbol has the same length and
equal bytes outside its 11 RELA fields (280 B raw-equal, 44 B of relocation fields: the GOT slots for
_rjem_malloc, ethabi encode, _rjem_sdallocx, handle_alloc_error and panic_in_cleanup, plus three direct calls).
The two direct callees (drop_in_place::<Token> at 0x3d8fae0 and drop_in_place::<Vec<Token>> at 0x44e3500) are
also equal outside relocations to the harness bodies. Every number is in offline.log.

Registered as dependency vendored-crates (vendored-crates:ethers-core) under component foundation: the code is
published ethers-core 2.0.14 generic code, not first-party credit. The one direct caller 0x421dc00 (call at
0x421dd15) is not attributed yet (owners table: listed by the vaults and l1-shared inventories), so no
first-party component is claimed for it.

## Observations

- The function allocates 0x78 bytes (three 40-byte ethabi Token values), writes tag 4 (Token::Uint) and one
  u64 limb per token with the upper limbs zeroed, calls ethabi encode through its GOT slot with length 3, then
  drops the tokens and frees the buffer. The argument is a pointer to three u64 values, the result is a Vec<u8>.
- harness/ takes the address of <(u64, u64, u64) as AbiEncode>::encode (ethers-core 2.0.14, ethabi 18.0.0,
  rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, codegen-units 3, tikv-jemallocator 0.6.0).
- The census (RE-002-i3929-pair-store-json-seq framework) compares the symbol against every uncompared node
  115 FDE of the same length; exactly one matches.
- Negative control: the same harness at codegen-units 1 differs in 66 bytes outside relocation fields (the
  upper-limb zero stores are scheduled differently). codegen-units 2 also matches.

## Inferences and unknowns

- The source type is inferred as a (u64, u64, u64) tuple encoded with AbiEncode. A struct whose Tokenize gives
  the same three Uint tokens would compile alike; the label names the tuple form that was built.
- What 0x421dc00 hashes or derives from the encoding is not established here.

## Reproduce

    sha256sum -c MANIFEST.sha256   (from this directory)
    python3 -B research/work-items/RE-002-i11389-p18-u64x3-abi-encode/census.py --verify
    CARGO_TARGET_DIR=<dir> python3 -B research/work-items/RE-002-i11389-p18-u64x3-abi-encode/census.py --verify --rebuild
    python3 tools/run_tests.py --only tests/test_i11389_u64x3_abi_115.py
