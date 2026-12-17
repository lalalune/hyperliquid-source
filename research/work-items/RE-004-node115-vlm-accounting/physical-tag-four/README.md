# RE-004 #3913 physical account valuation through the tag-four decision

Fees and volume, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base eae2b90c95d2308c6ec9040ce787b56745f78dd7. Independent MIT Rust in
src/node115-fees/src/spot_balance.rs and tests/spot_balance.rs.

## Evidence

Change types: non-ui

Proof of change: check_with_dex formerly required an externally supplied
base, scales, batch resolver and floors. TagFourTables::check_physical
now consumes a shared physical snapshot, reuses the leading user's spot
map for both folds and resolves the selected DEX allocation lazily. The
DEX summary remains an explicit signed input per user and record.

Runtime logs: offline.log records tool versions, source hashes, ELF VAs,
FDE bounds, raw excerpts and both RELATIVE records. Each G row gives
storage, route mode, name length, HYPE flag, amount, DEX count, unsigned
and signed floors, Rust status and independent expectation. Zero denotes
passing the gate. tests.log retains focused offline check summaries.

Test results: 88 Rust tests per profile and five Python tests passed.
make verify catalogue-check passed. The frozen 192 trace lines in
spot-collection/offline.log are identical to base. Across five floor/count
cases each, both builds matched all 960 decisions including 304 rejections.
Ignoring both scales changed 16 results. Replacing signed GE with GT
changed 32. Two live source hashes were refreshed after replay in spot-balance
and spot-collection, plus the latter's prior-log digest. No earlier
comparisons changed.

## Reproduce

Run at repository root on Linux x86-64 with Python assertions enabled.

```sh
r=research/work-items/RE-004-node115-vlm-accounting
for d in spot-balance spot-collection physical-tag-four; do
  python3 "$r/$d/replay.py" >"/tmp/$d.log" && cmp "/tmp/$d.log" "$r/$d/offline.log"
  (cd "$r/$d" && sha256sum -c MANIFEST.sha256)
done
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml
cargo test --offline --locked --release --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
make verify catalogue-check
```

## Interpretation and limits

0x560f238 forwards the leading 20-byte key to 0x3bf4cb0. JS precedes
the count at +0x7d0. On a nonempty list the +0x7c8 allocation advances
by 0x510. The first signed summary word is multiplied by row +0x4e0.
The fixture truncates -2.5 and 7.5 separately, yielding +5. The third
backing record lies beyond count. Zero count leaves storage untouched.
Unsigned JAE at 0x560f4be and signed JGE at 0x560f4cb both skip 0x187.
The fixture has scaled spot volume seven, empty perp maps and no batch.
For the paired 199 case base 131 plus five reaches 136 exactly.

The spot-collection pricing projections and dex-adjustments exceptional
path limits still apply. Coherent mapped tables and allocations are
required. No captured execution, full ABI, compiler comparison, masks,
registration or gate claimed. Next resolve 0x4716be0's selected user row
and default as input to the summary call at 0x560f2de.
