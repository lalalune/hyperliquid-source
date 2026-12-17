# RE-010 · #3919 · Exchange closure and upper bracketed FDEs

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Snapshot and reference commit `62fe650d5511418f728c99268d5384e4e148f543`.
Addresses are ELF VAs. Only FDE starts at or above 0x3800000 are included.

## Evidence

Change types: non-ui

Proof of change: The [original closure](../RE-010-node115-exchange-closure/records.json)
and the [mapped inventory](../RE-010-node115-exchange-mapped-inventory/inventory.tsv)
do not identify which outstanding bracketed ranges have direct calls from
the upper closure functions. Seven closure functions reach **15 open bracketed
FDEs (55,042 bytes)** at 26 sites. Eight of the 15 also call back into the
closure set at 12 sites. [ranges.json](ranges.json) preserves the source and
destination of every cross-group E8 with its instruction bytes. Each row
also records its full FDE digest, exchange Location references and any
exact-range registry entry from the snapshot.

| Input | Whole ranges | Exchange registrations | Other registrations | Without exact registration |
| --- | ---: | ---: | ---: | ---: |
| 54 Location users and 5 business FDEs | 59 / 360,334 B | 16 / 13,198 B | 6 / 4,129 B | 37 / 343,007 B |
| Strictly bracketed leads in the mapped inventory | 53 / 126,875 B | 6 / 3,932 B | 1 / 250 B | 46 / 122,693 B |

The two rows are disjoint. The six other closure registrations are assets
(3), action-dispatch (2) and risk (1). The 250-byte bracketed adapter
0x50f90b0 is rust-core. Its [existing probe](../RE-010-i3919-exchange-spot-collect/README.md)
runs twice from clean target directories during replay. It demonstrates
why neighboring exchange windows cannot establish ownership.
Registration means identical start, end and target digest. It does not
certify any older packet's byte comparison, placements or attribution.

## Observations

- 0x55cfe90 and 0x55d1ff0 reference impl_outcome_deploy.rs lines 221
  and 303. Each calls eight times into the outstanding bracket group.
  At 0x55d1d07 the first calls 0x55d5540, which calls registered
  0x55d4150 at 0x55d6047. At 0x55d3e67 the second calls 0x55d46f0,
  which calls registered 0x55d4420 at 0x55d51f7. Both paths also
  reach 0x55da010 directly.
- 0x55d7010, 0x55d8810, 0x5af2180 and 0x5af3990 reference
  impl_outcome.rs line 355. Together they contribute six sites.
- 0x55e3770 references simulate_portfolio_margin.rs and calls
  0x55debb0 twice and 0x55e16d0 twice.

These are call relationships. The possible ownership of the 15 bodies,
indirect dispatch and whether the two deployment paths implement equivalent
operations remain open. A useful next comparison is the pair of 3,658-byte
callees at 0x55d5540 and 0x55d46f0. No new windows, masks, denominator
claim or progress gate change.

## Replay

Test results: The verifier decodes all 112 ranges with Capstone x86-64
after checking the .eh_frame extents. It verifies 92 RIP-relative LEAs
to 32 distinct exchange Location records against their relocated source
paths, lines and columns. It detects all 26 one-site redirects to other
valid callee FDEs, even with image and body hash checks bypassed for the
mutation. Both Rust spot collection tests passed.

Runtime logs: [offline.log](offline.log) includes the static range audit
and the two-build dependency control. Replay needs the base commit in
local Git history for the inline registry and every shard. No network or
target execution is used.

```sh
r=research/work-items/RE-010-i3919-exchange-upper-closure
python3 "$r/verify.py" | diff -u "$r/offline.log" -
(cd "$r" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-010-i3919-exchange-spot-collect/Cargo.toml --target-dir work/collect-tests
```
