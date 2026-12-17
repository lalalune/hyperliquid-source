# RE-012 #3921 position candidate handoff

Info API, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base d31c5e1463b5e3a16d1983e18c33f7db701b5867.
Independent MIT src/node115-position-integer/candidate.rs connects selection,
integer prefix and existing node115-risk-candidate-scan base and row logic.
Before this change those Rust projections took separate inputs. The static
scan and caller observations in RE-001-node115-position-risk-candidate-scan
are prior work.

## Reproduce

From root run `python3 research/work-items/RE-012-position-integer-115/candidate/check.py`
and compare stdout with offline.log. Direct rustc --extern using the existing
local Rust files, no new packages. Versions, source hashes, readelf -rW
slots, objdump -dw -Mintel VA slices and raw data are in the log.
Additional checks passed with 2 prefix tests and 4 scan tests.

    rustc --edition 2021 --test src/node115-position-integer/lib.rs -o work/prefix3921 && work/prefix3921
    cargo test --locked --offline --manifest-path src/node115-risk-candidate-scan/Cargo.toml --target-dir work/scan3921-tests

## Evidence

See ../margin/offline.log for FDEs [0x2c7fd80,0x2c80666) and
[0x2f063f0,0x2f06b22), ../selection for the two incoming view paths.
Present quotient checks asset decimals against 7 before the common
division. Absent price bypasses that check. Both margin arms test RSI
after division. Zero writes only the presence slot at 0x2c801cc.
On the other branch R8 carries the selected lookup word, including zero
for nonzero tags. Even the margin overflow diagnostic saves and restores
R8. R9 gets signed RBP at 0x2c80132, distinct from the absolute value
in stack +0x90. RDI points back to the position.

Call 0x2c80135 via RELATIVE 0x64e7f28 enters 0x2f063f0. R8 becomes
R12 and enters the first addition at 0x2f06645. R9 goes to +0x38
for subtraction at 0x2f06805. Quantity comes from RDI+16. The helper
repeats group and remainder selection with RSI and RCX, loading the
same asset byte +0x1d on stable valid inputs. Empty and terminated scans
clear EBP at 0x2f0699d or 0x2f0695b. Acceptance sets it to one. XMM4
survives the conditional cleanup call through stack +0x40. RAX/XMM0
are saved to caller +0x20/+0x50 then copied at 0x2c803fd..0x2c80413
to output +0x10/+0x18. Empty rows need never assign XMM4 and a miss
can retain a rejected candidate. Bypass also lacks a guaranteed payload.
The Rust words projection therefore exposes payload bits only on success.

## Results and limitations

4323/4323 agreements each at opt levels 0 and 3 against the static path
relations using target binary64 constants (read-only data VA equals file
offset here). Includes 132 hits, 444 misses and 480 bypasses. Six compiled
mutations differ on 66, 38, 480, 924, 132 and 480 observations respectively.
The absence control checks the projection contract, not native padding.
Stable layout, already resolved helper inputs, normal diagnostics and valid
later stores are premises. The scan retains its documented power-table
domain. No captured execution, full function comparison, normalization,
registration or gate. Next trace the post-scan range query to output +0x88.
