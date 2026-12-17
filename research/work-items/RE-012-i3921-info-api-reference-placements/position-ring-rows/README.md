# RE-012 #3921 Info API ring candidate rows

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 593b0f0eb84d180e4c1f5194af94517d2edc3015. Previously the scan required manual Row inputs. Independent src/node115-risk-candidate-scan/rows.rs (SHA-256 7aa96cb92bdc67e28c07e7cf315ce154a6eebff70c1b1674d6ccb59fa2fd27fb) now projects the resolved ring to scan inputs via ring_rows.

## Evidence

Change types: non-ui
Test results: [19 focused tests](tests.log) passed including a wrapped scan reaching the final interval. Both builds matched 3877/3877 cases for capacities 0 through 17. Omitting the skip disagreed on all 3570 nonempty inputs.
Runtime logs: [raw static windows, FDEs, relocations and ten rejected bit flips](offline.log).
Proof of change: In 0x2f063f0..0x2f06b22, negation without overflow selects 0x2f06475. Length zero bypasses head loading. Otherwise the unsigned compare subtracts capacity once if needed. Two 40-byte spans split at capacity, duplicated into iterators at stack +0xb0 and +0xf8 with tag 2. The call at 0x2f065d1 enters 0x2ee49a0..0x2ee54e3. The second cursor skips one via 0x2f12bf0..0x2f12d0d and supplies tag 1 and next key, then the zeroed fallback at stack +0x148 supplies tag 0 once. The first row stores at 0x2ee4cc3 and subsequent stores at 0x2ee4d17 have stride 32. The first cursor supplies the pointer to record+8 and lower key. The consumer at 0x2f06772 reads signed word and byte at pointer +16 and +24. Rust flattens these fields and zeroes the unused upper payload.

Valid initialized spans assumed. Local rejection of invalid sizes is defensive. The overflow alternative uses a separate tree layout. Next recover its iterator at 0x2f07550.

## Reproduce

Run at this packet's commit from the repository root on Linux x86-64 with work/ present. The replay uses position-scan-base/replay.py for digest checks, disassembly and rustc --edition=2021 at opt levels 0 and 3. Text VA minus 4096 gives file offsets. Tool versions and window hashes are in the log. Cargo locks unchanged. Only independent Rust runs.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
python3 -B research/work-items/RE-012-i3921-info-api-reference-placements/position-ring-rows/replay.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
make verify catalogue-check
```

Static comparison only. No masks, compiled identity, allocation or diagnostic equivalence, runtime comparison, registry or gate request.
