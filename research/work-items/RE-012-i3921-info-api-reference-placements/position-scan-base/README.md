# RE-012 #3921 position scan base

Info API, Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. Previously scan required a precombined base. The new independent Rust scan_base in src/node115-risk-candidate-scan/base.rs supplies that argument.

## Evidence

Change types: non-ui
Test results: 4 scan tests and 13 Info API tests passed. Both Rust optimization levels agreed on 729/729 signed triples with the ADD overflow flag model.
Proof of change: In the linked ELF, caller VA 0x2c80135 resolves via 0x64e7f28 to 0x2f063f0. Entry saves R8 in R12. RBP holds the 0x38b54b0 result at 0x2f065f3. At 0x2f06645 the 0x3beb700 result adds R12. Overflow takes 0x2f06a3f, calls through 0x64e4ea8, and selects MIN xor the wrapped sign mask on repeated overflow. Both paths test RBP before the second add. A negative value reaches 0x2f06a72 and UD2 after the call if it returns. Otherwise the second addition uses the same saturation rule at 0x2f06a99 and stores the base at stack +0x20 before testing row count. This explains why MIN,-1,1 gives MIN+1. A single final clamp disagreed 40 times.
Runtime logs: [offline.log](offline.log) includes the four VA ranges and one rejected byte mutation per range. File offset equals text VA minus 0x1000. Diagnostic calls are assumed to return normally on overflow.

## Reproduce

From the repository root on Linux x86-64 with work/ present. The offline log records tool versions, target bytes, hashes, FDEs and relative relocations. Only locally compiled Rust runs.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
python3 research/work-items/RE-012-i3921-info-api-reference-placements/position-scan-base/replay.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --manifest-path src/$crate/Cargo.toml
done
make verify catalogue-check
```

## Results and limitations

Static instruction model only. No captured execution, compiled identity claim, normalization, registration or gate request. The incoming helper values, diagnostics and allocation effects are outside this projection. Existing Cargo locks and dependencies are unchanged.
Next resolve the deferred asset check and exponent load for scan.
