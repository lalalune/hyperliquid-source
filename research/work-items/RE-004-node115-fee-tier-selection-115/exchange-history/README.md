# RE-004 #3913 — daily exchange maker volume from packed history

Fees, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `75356089624d41c6da195c97389acc6002801cd1`. Python 3.12.3,
rustc 1.95.0 (59807616e), cargo 1.95.0, locked offline.

## Reproduce

From the root, static analysis only

```sh
d=research/work-items/RE-004-node115-fee-tier-selection-115/exchange-history
python3 "$d/replay.py" | diff - "$d/cases.txt"
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test exchange_history --test tier_selection --test packed_year_rollover
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml
```

## Evidence

Change types: non-ui

Test results: 21 focused tests and 177 full fees tests passed.
Runtime logs: offline.log and cases.txt (ELF VA, bytes, fixture rows,
reporter call sites, output and count). Build cache under work/fee/build.

Proof of change: selection.rs previously took pre-summed exchange windows.
exchange_volume_from_history now consumes daily_lanes::DailyVolumes
directly, using signed packed keys. The first venue is spot. Later venues
are in DEX order. Each venue is word:storage:day/maker/taker,... in the log.
Rows outside days 1 through 14 contribute nothing. Saturating both lanes
would introduce false reports even in the first case. Reading the other
lane instead by mutating displacement 8 to 16 at 0x5b014d1 in interpreter
memory changes 18 and zero reports to u64::MAX and one report.

## Implementation and comparison

The replay checks five FDEs and starts at 0x54c7cce with r15 pointing to
synthetic exchange state and ebp holding the date. It stops at 0x54c7e07
after the rcx store to rsp+0x98. The two direct calls take exchange+0x80
and each included DEX (stride 0x510), respectively. The histories are at
+0x4d0 and +0x2f8 relative to these arguments. The wrapped deque loads
+8 of a 24-byte row. The height-one tree loads the first word of a
16-byte pair. These observations support the maker denominator inference
from the parent packet. The January cases include Dec 31 2019, Dec 18
and the excluded Dec 17. The minimum-date case panics even on empty storage.

tools/x86_115.py interprets the reached paths including 0x16290d0 and
0x57f8750. The fixture constructors come from the volume writer shapes
packet. The replay implements register BT at 0x54c7d58 locally after
checking the bytes and consuming branch. Only carry is needed there.
The overflow hook checks kind zero and 0x6493948, logs the call and
returns. The panic hook terminates the trace. Rust returns DateOverflow.
The test compares the result and event kinds/counts across eight cases.
Mode 2 skips the overflowing DEX before reading it. Allowing all DEXes
yields three carries. The repeated tree carry case yields 25.

## Results and limitations

No full driver, scheduling, reporter side effects, tree mutation, native
execution, compiled identity, relocation masks, registration or gate
claimed. Next trace the stored denominator through the parallel dispatch
into the account MM threshold comparison.
