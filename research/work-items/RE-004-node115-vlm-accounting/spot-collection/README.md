# RE-004 #3913 fees | Physical balance storage to account total

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3856902781026c403b634eed50026ba3df3ec983. Independent MIT Rust
src/node115-fees/src/{spot_balance,vlm/table_fold}.rs and tests/spot_balance.rs.

## Evidence

Change types: non-ui

Proof of change: The account base previously needed ring and ordered
callbacks. SpotValuation::physical_account_base uses the physical book
resolver for both forms and streams the ordered entries through the same
VolumeMap fold as supplied slices. A missing user makes no backing reads.

Runtime logs: offline.log includes tools, hashes and raw iterator FDE.
The pinned spot-balance replay supplies full caller bytes. From repo root

```sh
p=research/work-items/RE-004-node115-vlm-accounting
for d in spot-base spot-valuation spot-ordered spot-balance spot-collection; do
  python3 "$p/$d/replay.py" >"/tmp/$d.log" && cmp "/tmp/$d.log" "$p/$d/offline.log"
  (cd "$p/$d" && sha256sum -c MANIFEST.sha256)
done
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
make verify catalogue-check
```

Test results: 192/192 totals in debug and release, 73 Rust and five Python
tests passed. Trace columns give storage (7 wrapped ring, 9 leaf), mode
(paired, excluded, ambiguous), name length, HYPE flag, amount, total,
name loads and iterator calls. P rows end in actual and expected totals.
Moving the second value from +120 to +104 changes 48/96 tree totals.
Earlier 1,008 spot-base and 96 spot-balance results retained exactly.
Only source hashes changed in those logs. Previous table_fold, spot_balance
and balance test hashes respectively were
64f1aae9ebe010adfee708f5d4d8e849e99deeefcf55104e10b887977e262721,
2d028d065fc7a3bea5ffea3e491394ed2e324dd43d91f75200447ef77f79cbe7,
c46b860876c1a7132b7434038c79ca719760027d38c55ae677af2aa6c2b4d182.

Static interpretation begins after lookup at ELF VA 0x3bf4cec and ends
at 0x3bf4f3a. NEG overflow selects ordered input. 0x3bf4d6e builds the
cursor at rsp+8. 0x3bf4e15 reaches [0x37c4880,0x37c4a94) three times
including exhaustion. Both forms return (0,299) then (2,amount).
The percent call is interpreted. 0x3bf4e3b uses the earlier paired/local
price projections as detailed in spot-balance. Internal trees separately
tested in spot-ordered. No captured execution, corrupted pointer behavior,
compiler comparison, masks, new registration or gate. Next connect the
signed base check in the tag-four caller at 0x560f20d.
