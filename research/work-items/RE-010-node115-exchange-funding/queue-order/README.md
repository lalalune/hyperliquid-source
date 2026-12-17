# RE-010 #3919 exchange funding order under signed saturation

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base d1df1e339f50fc66457ea48bebcaeac20421617f, Rust source
ed8ccd93bd64d4327bb4b40fe4b8294aca878fc9 as in local-join. MIT probes.

## Reproduce

At repository root with cached crates and tool versions in offline.log.

    d=research/work-items/RE-010-node115-exchange-funding/queue-order
    bash "$d/run.sh" >work/order.log
    diff -u "$d/offline.log" work/order.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path work/i3919/snapshot/src/exchange/Cargo.toml --target-dir work/i3919/build --test funding_settlement

Use the same offline metadata resolution in an ignored snapshot as
local-join because of the two missing path packages in the original lock.
Both hashes are logged. No changes to tracked dependencies.

## Evidence

Change types: non-ui

Proof of change: local-join supplied a pop contract and ascending
accounts. Here interpret the call at ELF VA 0x3b8bac9 to 0x432bd30
with queue mode byte one, capacity 32 and both counters initially 31.
Observe the masked job slots 0,31,0 and match both returned words to
the pending function and stack job. The inner first pop takes the
non-last path. Two last-item compare-exchanges advance both counters
to 33. Physical account permutations also remap hash table indices.
Check each 104-byte copy's nested record before the sort at 0x3c6da5c.
Read the 80-byte rows at 0x4477240 and compare their payment sequence
with the final 72-byte records and full user addresses.

Test results: 24 physical permutations times four size vectors match
FundingLedger in debug and release. Six focused tests passed. Replace
the occupied key 20000 via 0x2dc13a0 (return 1, verified lookup) with
synthetic rate -0.75 to force overflow without overflowing notional.
Two payments of 6e18 then two of -6e18 yield -2776627963145224193
after saturation. Reversing signs yields 2776627963145224192. The
first address wins equal magnitudes even in reverse physical order.
Raising the sort threshold from two to five on reversed input changes
the first total to the second and puts user 4 first. Redirecting
the queue job data load to its function word fails the identity check.

Runtime logs: [offline.log](offline.log) includes FDEs, target bytes,
hashes, physical IDs, queue slots and unsigned word results. Numeric
lines start with four physical IDs and four sizes in user order. Rust
receives only this prefix. Following the separator are sum, row count,
size total, touched count and first ID, user/payment pairs and cross
balances by ID. Static single-worker interleaving only. TLS, wake state,
allocation, memory helpers and diagnostics remain contracts. No claim
on reachable production rates, concurrency, compiled identity, masks,
registration or gates. Next trace the stolen right task at 0x371d950
and compare result handoff with this local path.
