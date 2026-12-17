# RE-012 #3921 Info API position scan scale table

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 053892b4386addebffa9fdd7dd5755eede988c23. Independent Rust in src/node115-risk-candidate-scan/lib.rs and the consumer regression in src/info-api/tests/integration.rs.

## Evidence

Change types: non-ui
Test results: [17 focused tests](tests.log) passed. With identical inputs at rustc opt levels 0 and 3, 3744/4096 baseline mismatches fell to zero. The old Decimals variant remains for source compatibility.
Proof of change: Inside FDE 0x2f063f0..0x2f06b22 the nonzero quantity path at VA 0x2f0678b checks the asset flag, zero extends byte +0x1d and divides by the entry at 0x6426a0 + 8*index. No exponent cutoff intervenes. All 256 little-endian doubles match the Rust const recurrence bit for bit. Converting exact integer powers directly differs at 195 indices. The separate position display projection is outside this finding.
Runtime logs: [offline.log](offline.log) includes the instruction windows, data hashes, two instruction mutations and a table mutation. The static oracle uses the target table and constants at the candidate division and comparisons in 0x2f06810..0x2f06863. It compares returned bits or rejection for every exponent across four quantities and four bases with a single unconstrained row. This tests possible byte inputs without asserting all occur in live records.

## Reproduce

From the repository root on Linux x86-64. Run at this packet's commit with work/ present. The replay imports the sibling position-scan-base/replay.py for digest, FDE, relocation and disassembly checks. Text VA minus 0x1000 gives the file offset. Read-only data uses VA as offset. Only locally compiled independent Rust runs.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_position-scan-exponents=$PWD/work/info-target
python3 -B research/work-items/RE-012-i3921-info-api-reference-placements/DIR/replay.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --manifest-path src/$crate/Cargo.toml
done
make verify catalogue-check
```

Existing Cargo locks unchanged. No masks, whole function comparison, registry or gate request. Static branch models do not establish runtime agreement or helper closure.
Next resolve the group and record checks preceding the load.
