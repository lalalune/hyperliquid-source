# RE-012 #3921 Info API zero-token deduction

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 745b8354f89fc246f8e52fe8c7215b1a91dc4baa. Independent src/info-api/src/position/{account,isolated,cache}.rs. Existing locked crates unchanged.

## Evidence

Change types: non-ui
Proof of change: [base](before.log) stopped at GroupModeTwo. First [projection](offline.log) now returns product 2000000, balance 666666, margin 500000, price bits 4622424694112865893.
Runtime logs: [static target and Rust](offline.log), [focused tests](tests.log).
Test results: 437/437 per rustc build at opt 0 and 3. 401 prices or absent prices, 32 invalid indexes, two null rows, one negative adjustment and one deferred nonempty account. All eight address hits bypass a negative adjustment. 160 individual byte mutations require the deduction. Includes two independently seeded indexes, default and missing rows, finite limits, conversion above 2^53, signed saturation and FDE bit corruption.

ELF VAs, text file offsets VA minus 4096, constants at identity offsets. Seven complete FDEs, instruction bytes, slot resolutions and hashes in offline.log. With zero tokens matching, 0x2a8870f passes base +0x509 and mode 4 through 0x64e7178 to 0x447c3b0. First lookup uses base +96, 152-byte rows and the existing initialized fallback. Empty 0x3beb980 fold leaves account +72 and zero required. 0x447c453 tests the eight constants via 0x421a520 (already registered under l1-shared). Replay extracts both SIMD operands per address, including zero tail padding. On false, +168 selects 112-byte rows with key +88 via 0x47171f0 and 0x3ee6af0. Negative +72 takes the exceptional branch at 0x447c47b. Finite nonnegative i64 converted to binary64 times the 0x4590b8 constant cannot reach infinity. Truncating saturated conversion covers the upper clamp. Signed saturating subtraction returns RAX. Caller discards DL, floors at zero and applies selected group limit unless sentinel. Names inferred. See sibling position-token-ring for caller, position-accounts for hash and position-cross-ring for scan oracle.

## Reproduce

At this increment from repository root with work/ present. Linux x86-64 tool versions and source digests in offline.log. Only independent Rust executes. Earlier miss-flags and miss-index packets retain historical stop expectations at their own revisions.

```sh
export RUSTUP_TOOLCHAIN=1.95.0
d=research/work-items/RE-012-i3921-info-api-reference-placements
p=$d/position-zero-adjustment
bash "$p/before.sh" | diff - "$p/before.log"
python3 -B "$p/replay.py" | diff - "$p/offline.log"
bash "$d/position-accounts/tests.sh" position-token-tree/replay position-token-ring/replay position-cross-ring/replay
make verify catalogue-check
```

Static normal-return projection only. Assumes valid snapshots and successful insertion. No diagnostics, writes, compiled identity, masks, registration or gate claimed. Next recover mode-four nonempty account requirements at 0x448b800.
