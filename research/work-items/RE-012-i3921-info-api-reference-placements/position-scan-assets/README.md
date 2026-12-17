# RE-012 #3921 Info API deferred asset lookup

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fb95c98949356900669c52a512115328fa5b45d3. The position API previously required preselected decimals and a precombined base. Independent Rust in src/info-api/src/position/asset.rs exported by position.rs now connects scan_base, asset selection and scan.

## Evidence

Change types: non-ui
Test results: [18 focused tests](tests.log) passed. Both Rust builds matched all 1600 static cases, including 40 returned values compared as binary64 bits. Checking the asset eagerly disagreed 360 times.
Proof of change: In FDE 0x2f063f0..0x2f06b22 incoming RSI becomes R14, RCX becomes R15, and [RDI+0x10] supplies the quantity. At VA 0x2f06685 empty input jumps to 0x2f0699d. From 0x2f066ae the unsigned high multiply and shift compute floor(key/10000). The multiplier times 10000 equals 2^75 + 432. For any u64 key, the extra term key*432/2^75 is less than one, so adding it to the integer remainder cannot cross 10000. R14 then contains the remainder. The unsigned comparison with context +0x10 sets a flag. A quotient mismatch with +0x50 forces the same flag at 0x2f06acf.
Runtime logs: [offline.log](offline.log) includes the target bytes and four rejected window mutations. At 0x2f06772 a tag of two exits before checking quantity. Zero quantity skips the flag test and proceeds to the signed row word check. Otherwise failure at 0x2f069ab calls through 0x64df830 to 0x1680c10. Success loads byte +0x1d from the 32-byte record addressed via context +8. The replay compares high multiply arithmetic with Rust division, using ten keys through u64::MAX, matching and mismatched groups, lengths at and above the index, five quantities, four row modes and two adjustment signs.

## Reproduce

From the repository root on Linux x86-64. Run at this packet's commit with work/ present. The replay imports the sibling position-scan-base/replay.py for digest, FDE, relocation and disassembly checks. Text VA minus 0x1000 gives the file offset. Read-only data uses VA as offset. Only locally compiled independent Rust runs.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_position-scan-assets=$PWD/work/info-target
python3 -B research/work-items/RE-012-i3921-info-api-reference-placements/DIR/replay.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --manifest-path src/$crate/Cargo.toml
done
make verify catalogue-check
```

Existing Cargo locks unchanged. No masks, whole function comparison, registry or gate request. Static branch models do not establish runtime agreement or helper closure.
Python 3.11 or later is required. Asset and group are inferred labels. The slice models valid memory, with helper results already supplied. Diagnostics are represented by stops. Prior sibling packets cover base saturation and scale data. No request-level equivalence is claimed.
Next trace the 40-byte input records and wrapped spans at 0x2f06475 through the collector into the 32-byte scan rows.
