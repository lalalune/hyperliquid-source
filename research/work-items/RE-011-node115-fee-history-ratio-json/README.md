# Fee-history gas ratios on the JSON wire

RE-011, EVM-RPC. Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. Addresses are ELF virtual addresses; Capstone 5.0.7 decodes from indexed unwind starts.

The [earlier fee-history packet](../RE-011-evm-fee-history-115/README.md) establishes the result fields. At base, the Rust formatter emitted `1e-5` for a gas ratio of 0.00001. This value occurs in ordinary ratios such as 10 gas units per million. For the same value the target formatter's fixed-decimal window yields `0.00001`.

- The gas and blob ratio arrays converge on `0x25a0a10` at `0x22e0915` and `0x22e0a64`. The first element masks the sign and tests against the largest finite magnitude. Later elements test against the infinity exponent. Each finite path calls through `0x64e13d0`. The relocation targets `0x5d0e4c0`. Nonfinite values emit the four bytes `null`.
- This formatter preserves the sign bit even for zero. The zero stores at `0x5d0e7be` and `0x5d0e7c3` produce `0.0`. For the final decimal exponent, `0x5d0e647..0x5d0e651` takes the plain-decimal route if unsigned (exponent + 5) < 21. Thus −5 through 15 use fixed notation. Scientific notation uses the table at static-data base + 0x870. The pointer adjustment reads each entry's length at bit 48.
- The verifier resolves both indirect calls and compares all 633 eight-byte exponent records from −324 through +308, including the explicit positive sign. A shifted relocation slot fails. The package already vendored under `src/node-runtime/vendor/zmij-1.0.23` has the same f64 fixed-exponent window, signed exponent table encoding, negative zero handling and shortest-decimal interface. Its use here is a behavior reconstruction. The comparison does not establish the precise dependency revision of the original executable or byte identity of all significand calculations.

Both ratio fields now use the same finite-number formatter. The focused regression checks the fixed/exponential boundaries, signs, smallest subnormal and largest finite value on the complete serialized result. The pre-existing field-gate and nonfinite tests still apply.

From the repository root:

```sh
python3 -B research/work-items/RE-011-node115-fee-history-ratio-json/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
cargo +1.95.0 check --locked --offline --manifest-path src/hl-node/Cargo.toml
```

Only source-built Rust runs. [Redacted offline output](offline-log.txt).
