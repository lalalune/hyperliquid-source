# RE-008 #3926 consensus vote batch availability across ancestors

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 7679206001d93b85f2e933d6545699ce329eaca5. Independent MIT Rust.

Set d=research/work-items/RE-008-node115-hotstuff-vote-and-qc/ancestor-batch-availability

## Reproduce

From repository root on Linux x86-64 with the locked consensus crate.
Tool versions appear in trace.log and after.log.

```sh
python3 "$d/trace.py" | diff - "$d/trace.log"
python3 "$d/../verify.py"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

For before.log run the same tests with the base voting.rs and append
--test vote_batches. Logs retain test stdout without trailing blank lines.
Build stderr includes existing vendored cfg warnings. Static analysis only.

## Evidence

Change types: non-ui
Test results: 46 passed after fixture correction. 12 single-bit mutations detected.
Proof of change: on the base a missing ancestor batch still yielded a vote.
An ancestor missing two batches with a bad timestamp reported the timestamp
first. Both now report the first missing key.
Runtime logs: before.log, fixture-failure.log, after.log and trace.log.

## Implementation and comparison

trace.log includes ELF VAs, three FDEs, raw caller spans and the full
lookup body. The parent transition at 0x2e07f51 returns to the round
check at 0x2e07d1c. Above the committed round, rbp+8 and +16 supply a
pointer and count. Each 32-byte item reaches 0x2e1f740 at 0x2e07db3.
Only exhaustion enters the parent check at 0x2e07dc6. Nonzero rax
continues. Zero reaches 0x2e20050 with r8d=3. Both return paths from
that call leave voting, one after appending a record.

The same lookup at 0x2e08156 serves candidate accounting. Relative to
state+0xb8 the lookup checks +0x1c8 then +0x1e8 on miss. Tree paths
use 32-byte comparisons through memcmp at slot 0x64dfb50. Ring paths
call 0x24c87d0 and 0x24c4f90 and index 0x78 and 0x68 byte rows.
The Rust local_tx_sizes keys model combined availability. Moving the
check into the timestamp walk in src/node115-consensus/src/voting.rs
keeps byte charging separate. See sibling ancestor-time-order for round
assumptions and ancestor-batch-exclusion for candidate accounting.

## Results and limitations

tests/vote_batches.rs covers two ancestor depths, missing committed
batches, order across and within headers, unchanged vote state and a
large available ancestor. The initial fix exposed an older duplicate
test with unavailable keys. For after.log each one-bit variant is now
local so all 256 comparisons reach the intended predicate. For before.log
and fixture-failure.log omit that added insertion, using base and updated
voting.rs respectively.

Lookup population, ring search internals, request scheduling and native
error representation remain open. No compiled comparison, masks, two-build
result, registration or gate requested. Next resolve the active stake lookup
and rejection branches following 0x2e0840d.

## Shared checks

At 7679206001d93b85f2e933d6545699ce329eaca5 make verify passed
6795 manifests and 48590 entries. make catalogue-check reported
"Stale catalogue: README.md; run make catalogue". The shared inventory
changed since 69fbe71eb, including src/node115-bole-entry-prefix/Cargo.toml.
This nested packet and edits to existing Rust files change none of the
inventory counts in tools/catalogue.py. After syncing to
a34c6b31e16fa5fe6396423c98206008c53a3963 all 46 tests still passed.
make verify catalogue-check stopped at
"verify_packets: Packet file digest mismatch: src/node115-risk-candidate-scan/lib.rs".
Both unrelated paths are left to their owners.
