# RE-011 i3929 p12: alloy TxLegacy JSON writer (1 window matches outside relocations)

Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue 11389 (vendored crates, part p12).

## Observations

- 0x2961fa0..0x29620da (314 B, one .eh_frame entry) writes the keys chainId, nonce, gasPrice, gas, to, value and
  input through serde's FlatMapSerializeStruct::serialize_field / SerializeMap::serialize_entry instances of the
  Ethereum RPC JSON writer (0x250e570, 0x250e2a0 twice, 0x250e8f0, 0x250ebe0, 0x25b3530, 0x25a2fc0; registered by
  RE-011-i3924-eth-rpc-json-writers).
- Its two callers, 0x298a000 (322 B) and 0x2988400 (704 B), are Signed<T> writers: 0x298a000 then writes r and s
  (0x25b3530), yParity and v (0x250efb0) and hash (0x2595d80), the field order of alloy-consensus' Signed serde
  helper with alloy-primitives' human-readable Signature.

## Result

crate/ is the crate of RE-011-i3924-eth-rpc-json-writers, unchanged (Block, Transaction, receipts and logs served
through jsonrpsee; versions in crate/Cargo.lock; codegen-units 11). Built with Rust 1.95.0 and
-Cllvm-args=-import-instr-limit=400, its Serialize for Cow<TxLegacy> equals 0x2961fa0 outside the relocation
fields (258 of 314 bytes raw-equal). Every call lands on the registered #115 function of the same kind
(census.json). The harness's nonce and gas calls go to two serialize_field symbols whose bodies and relocations
are identical; #115 calls one function for both.

Controls (offline.log): at 11 codegen units the body appears with import limits 250, 400, 1000 and 3000, and not at
the default limit; at 4, 8 or 16 units it is inlined into its caller.

## Attribution

Upstream code (serde_core Cow impl over alloy-consensus 2.1.1 TxLegacy), registered under component foundation with
dependency vendored-crates; no first-party credit.

## Not established

The callers 0x298a000, 0x2988400 and the other Signed<T> writers (0x2989610, 0x2989880, 0x2989ad0, 0x298a150) do
not match: in #115 they inline the inner transaction writer, in this build (all settings above) they do not
(Signed bodies of 354 to 555 B).

## Replay (repository root, Linux x86-64, Rust 1.95.0, Python 3 with capstone and pyelftools)

    p=research/work-items/RE-011-i3929-p12-legacy-tx-json
    (cd $p && sha256sum -c MANIFEST.sha256)
    T=$(mktemp -d)
    (cd $p/crate && CARGO_TARGET_DIR=$T CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Awarnings -Cllvm-args=-import-instr-limit=400" cargo +1.95.0 build --release --locked)
    python3 $p/record.py --check $T
    python3 $p/record.py --verify --rebuild $T
    python3 tools/run_tests.py --only tests/test_p12_legacy_tx_json_115.py
