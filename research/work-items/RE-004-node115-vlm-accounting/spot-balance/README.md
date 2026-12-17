# RE-004 #3913 fees | Physical book reads through the account cap

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1cf71f84b2df0528498ade0ca20570a7ec842654. Independent MIT Rust in
src/node115-fees/src/{lib,spot_books,spot_members,spot_balance}.rs and
tests/spot_balance.rs.

## Evidence

Change types: non-ui

Proof of change: previously MemberBooks required resolved signed keys and
VolumeMap::spot_base required separate pricing and name callbacks.
SpotValuation::account_base now selects books from physical records through
the shared token index and member group, resolves levels on demand and
uses the same snapshot to obtain names. Pre-resolved slices still work.
A wrapped account holding 299 units of key zero and 199 of token two
returns 131 when paired and 155 when excluded or the peer list is ambiguous.

ELF VA 0x3bf4d9f loads the metadata base. 0x3bf4db2 and 0x3bf4e56
use slots 0x64e78d0 and 0x64e71b8 for pricing and percent conversion
(RELA bytes in spot-base). After conversion failure the amount becomes
zero but the metadata check remains reachable. 0x3bf4e77 scales by 344,
0x3bf4e82 compares all eight length bytes at +64 before loading +56.
0x3bf4e92 compares four bytes. A match skips the 10^16 cap. The
0x3c11856 local stride and 0x469f487 paired stride are both 288
(spot-members). See spot-levels for both side representations.

Runtime logs: offline.log includes versions, hashes, raw FDE disassembly
and mode, length, name flag, amount, actual total and read count followed
by expected total and count. Run at repository root with assertions on

```sh
p=research/work-items/RE-004-node115-vlm-accounting
for d in spot-books spot-members spot-exclusion spot-balance; do
  python3 "$p/$d/replay.py" >/tmp/"$d".log && cmp /tmp/"$d".log "$p/$d/offline.log"
  (cd "$p/$d" && sha256sum -c MANIFEST.sha256)
done
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: tests.log records 70 Rust and five Python passes. Both
profiles matched 96/96 cases. Modes 0/1/2 pair, exclude and reject
non-singleton respectively. Changing the fourth name byte changes 3/12
totals. Length 2^32+4 skips the pointer. Missing record and missing level
errors retain their indices or addresses. Initial interpreter rejected
the percent call until routed through the shared static evaluator.
Filtering physical_account avoids interleaved test progress in the log.
Prior 52,768 pricing and 320 member comparisons reproduced in both builds
with only source hash changes. Previous hashes were
acca4ae5642d0a196845e08a558dbccac2913043cd94535a18123198e4e48b54
and 84aa70b9564b603922719d52cf655609d453349cc811e450ed9731b53b9296f7
respectively. The exclusion log reproduced exactly.

The replay interprets 0x3bf4cec through 0x3bf4f3a after row selection,
including 0x434f790. At 0x3bf4e3b it supplies the RE-011 paired price
or local fallback projection using magnitudes from 0x46df360. It forces
a rejected peer for the fallback oracle. Book read counts are modeled
from selected sides, name reads counted from the trace. Immutable valid
records assumed. No claim about exact access order, repeated probes,
panic behavior, compiled bytes, normalization, registration or gates.
No captured execution. Next resolve the remaining ordered balance input
using the iterator at 0x37c4880.
