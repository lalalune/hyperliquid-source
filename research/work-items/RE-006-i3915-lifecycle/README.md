# RE-006 #3915 order lifecycle at the Book and Exchange boundaries

Component `orderbook`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. This is a bounded
behavior comparison. It changes no progress gate and establishes no compiled
identity.

## Result

18 synthetic sequences cover both sides. 222 operations include 200 interpreted
calls (138 placements, 28 modifications, 22 cancellations, 12 activation
lookups), 16 cash changes, 4 deliberate position changes and 2 clock changes.
The final Book and Exchange comparisons agree on every projected record. The
baseline Book diverges at least once in each sequence. The comparison stops at
the first difference in each baseline sequence. The count of 18 refers to sequences.

| Probe | Observation from the target | Change or check |
| --- | --- | --- |
| `compatible` | An owned order with changed side or reduce-only flag returns `0x3c` before cancellation. Wrong owner and missing OID return `0x3b`. | Reject incompatible amendments in `Book::modify_order`. Verify that a compatible same-price replacement moves behind its peer and takes the new timestamp. |
| `replace_rejection` | Post-only crossing, noncrossing IOC and failed reservation after a permitted cancellation return `0x3d`. The old order stays gone. | Verify cancellation, tracker contents and next free slots even on failure. |
| `both_lists` | For makers A100 B101 A102 C103 D104, A crosses 1,250 lots and fills 200 from C and 500 from D. Unlinks in order are 101/5, 103/5, 104/1, 100/9, 102/9 (OID/status). | Defer both lists. Rest A105 for 550 in slot 2, then reuse 0, 4, 3, 1. The previous single list rested in slot 4. |
| `limits` and `reserve` | Strict taker rejection with no fill precedes unlinking. Reservation failure follows unlinking. Six failed reservations have no prior fill, two have one and close only the excess. | Check maker and taker limits in order. Add the optional perpetual remainder callback, a no-fill error and an accepted partial-fill status. |
| `reduce` | A 1,000-lot position followed by two noncrossing reduce-only orders for 500 and 800 leaves 200 then 800. A third for 900 removes the oldest and leaves 100 then 900. | Reconcile the FIFO on an admitted new reduce-only rest even with no fills. Check stale IDs, client tracker and per-order caps. |
| `owner` | A first fully filled taker acquires an owner entry. Before the trade a missing stored order lookup gives `2^63+2`, afterwards `2^63+3`. An unused address and an unsuccessful IOC stay at +2. | Materialize the owner in both Book and Exchange affected-user passes. |
| `growth` | Ten same-level orders cross capacities 4 and 8 into 16. Interior and head removals precede two reuses, a five-maker sweep and a replacement. | Check OID mapping, both link directions, L2 size/count, actual slots, vacant chain and extent after each call. |
| `stale` | Two previously admitted reduce-only makers are now flat and ±200 respectively. A third maker has capacity 150. A 1,000-lot sweep fills 200 and 150, closes the margin-limited maker first, then the two reduce-only makers, and rests 650. | This is the synthetic integration fixture scaled by 50 lots to meet entry notional. The position edits create synthetic boundary inputs. Reachability is unproven. |

## Evidence and interpretation

`records.json` records the digest, exact FDE spans and hashes, virtual addresses,
file offsets, instruction bytes, disassembly, relative call slots and observed
entry set. Main entries are placement `0x58fc770`, engine `0x5901dd0`, step
`0x5911dd0`, cancellation `0x58e0280`, modify `0x555d440` and stored lookup
`0x58f1c20`. The bounded interpreter ran 2,659,213 instructions and visited
24,940 distinct PCs. `observations.json` preserves each target reply head,
unlinks, slab capacity/extent, free chain, map layouts and raw nonempty map
headers, owner rows, OID arrays and 77-byte level-change prefixes.

- The modify lookup at `0x58f9900` checks owner at `0x58f9c6e`, reduce-only at
  `0x58f9c95`, then side at `0x58f9efb`. The last two failures converge at
  `0x58f9f0e` before the `always` test and the caller's cancellation.
- The engine processes 32-byte status rows at `0x5903a47` with direct unlink
  `0x58e2a80` and 40-byte cancellation rows at `0x5903b50` via `0x58e0280`.
  The dispatch stores margin, reduce-only and self-trade tags at `0x5903462`,
  `0x59034e9` and `0x5903562`. Spot has the same two-loop order at
  `0x5907cdf` and `0x5907dcd`. This spot observation is static only.
- `0x59120c8` and `0x59121aa` call `0x447fe90`. The 0x278-byte step result at
  `0x5903118` gives an ordered settlement receipt. `0x5903d7b` calls
  `0x44875a0` via slot `0x64e5ad8` with remaining size, original size,
  price, owner, side and reduce-only at RCX +0/+8/+16/+24/+44/+45.
  Observed result heads are `2^63+27` for success and `2^63+3` for refusal.
  After refusal, `0x59042ed` reads the prior fill count at RSP+0x600 and
  `0x59042f6` branches on zero. Flipping the earlier branch at `0x5904282`
  did not affect this sample.
- The affected-user pass at `0x590463b` calls `0x4dc5eb0` then `0x4da81b0`
  at `0x5904899` and `0x59048a1`. A 0x70-byte owner row persists at book
  +0xe8 even for an empty queue. The missing-lookup result independently
  distinguishes that row from an absent owner.
- On ordinary successful placements the previously inferred self-trade flag
  at tag 10 payload +24 is a ring length. Payload offsets 0, 8, 16, 24
  contain capacity, pointer, head and length. Each 0x30-byte row holds a
  20-byte address and a vector of OIDs at +0x18. `both_lists` yields
  `B:101 C:103 A:100,102` in address order. The engine result at +0x18
  has capacity/head/length 4/1/3 and the event copy has 3/0/3. The same
  length occurs in `stale` without a self-trade. This extends the earlier
  activation map evidence to ordinary placement and margin/position
  cancellations. All 128 placement events here match their engine maps.
  The old decoder rejects a three-owner map and the old boolean printer
  disagrees in eight operations. Existing historical fixtures remain intact.

## Comparison boundary

`replay_lifecycle.py` uses the existing trigger-activation, trigger-modify,
modify-whole-call and whole-match-call fixtures through `tools/x86_115.py`.
Each scenario begins with empty target book state and five synthetic accounts.
Allocator/free/reallocation, memory primitives and deterministic random input
are simulated. Risk, matching, fees and accounting run through the target
instructions. No captured executable runs, no public network is accessed and
no historical fixture is modified.

`book.tsv` contains inputs, 124 limit observations, 56 settlement receipts,
122 reservations, replies, fills, cancellations and per-call state.
`src/node115-orderbook/tests/lifecycle_115.rs` drives the public Book API.
Only the risk returns and external inputs are supplied. The test checks query
arguments, their order relative to fills, positions, true FIFO links, levels,
IDs, client and reduction tracking, terms, owners, totals and free-list reuse.
Probes run only on Book clones. The number of vacancy probes comes from the
target, their slot values come from the Rust links. The placement caller owns
OID allocation. Book receives the resolved TIF and admitted sizes. Missing
activation lookups here project `has_owner` and are independently exercised
through Exchange.

`exchange.tsv` has 3,068 lines including balances, fee and house totals,
statuses and event fields. `compare_exchange.py` copies the existing
`whole_call_115.rs` harness, adding just the cash/position inputs, the
decoded event printer and a test. It uses the production Exchange and Book
sources. Exchange already models reservations, removals and reduce-only
finalization separately. Its only production change is owner creation.
The inherited event projection displays inactive tag-2 fields with dots
(record offsets 16..24 on append and remove, also 24..32 on remove).
Stale tails, padding and raw pointers are outside the semantic comparison.
No machine-code or relocation masks are used.

## Offline reproduction

From repository root with the pinned ELF, Python 3.12.3, Capstone 5.0.7,
Rust/Cargo 1.95.0 (LLVM 22.1.2), GNU binutils 2.42 on x86-64 Linux, and a
populated offline Cargo cache. The two existing crate locks are used. The
baseline check additionally needs the base commit in local Git history.

```sh
set -eu
p=research/work-items/RE-006-i3915-lifecycle
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="$PWD/work/lifecycle/target-verified"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay_lifecycle.py"
python3 -B "$p/controls.py"
python3 -B "$p/before.py"
python3 -B "$p/rust_controls.py"
cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
cargo test --offline --locked --release --manifest-path src/node115-orderbook/Cargo.toml
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
python3 -B "$p/compare_exchange.py"
```

`--save` on the target replay regenerates the four recorded files. The normal
run compares them exactly. Run the following negative controls separately.
Both must fail the test (Cargo exit 101) with eight and two differences
respectively. Temporary builds use private target directories because a
shared Cargo target previously reused the deliberately changed Exchange.

```sh
python3 -B "$p/compare_exchange.py" --old-projection
python3 -B "$p/compare_exchange.py" --without-owner
```

`offline.log` records 82 Book tests each in debug and release, 11 base
Exchange whole-call tests and the isolated comparison. Of 16 single-operation
in-memory branch inversions, 12 changed output, three stopped on assertions
and one left this sample unchanged. The two reservation inversions gave
different outputs in the earlier run recorded in `recheck.log`. The added
prior-fill consistency assertion catches both before the output comparison.
The controls additionally
reject four malformed maps, ten changed Book records and eight compiled
Book mutants. `divergences.log` retains the baseline comparison with the new
API arms and reservation inputs omitted, the old integration expectation,
the original 16-case printer comparisons, the shared-cache failure and the
isolated controls. Setup and vendor warning streams are omitted.

The matching source hash changed in four existing manifests. The original
proofs were replayed before and after changing that one line in each.
`recheck.log` contains both runs. These commands repeat the current checks from the root.

```sh
a=research/work-items/RE-006-i3915-activation-model
c=research/work-items/RE-006-node115-cloid-tracker-restore
t=research/work-items/RE-006-i3915-trigger-modify
m=research/work-items/RE-006-i3915-perp-match-emulation-115
for d in "$a" "$c" "$t" "$m"; do (cd "$d" && sha256sum --quiet -c MANIFEST.sha256); done
python3 -B "$a/verify.py"
python3 -B "$c/probe.py" --check
python3 -B -m unittest tests.test_cloid_tracker_restore_115 -v
python3 -B "$t/verify.py"
python3 -B "$m/verify.py" --check > work/lifecycle/perp.log
diff -u "$m/offline.log" work/lifecycle/perp.log
```

## Integration replay

At `ef5ffa40241e14c19befcf8ce8341621b1c19689`, the locked Exchange test
command stopped before compilation. The existing local dependency of
`node115-action-enum-variant-matchers` on `node115-msgpack-number-identifier`
was absent from `src/exchange/Cargo.lock`. Offline Cargo metadata added
the path package and its dependency edge. No version or source changed.
This unblocked the Exchange comparison on the newer order placement tests.

The [integration log](integration.log) retains the initial failure, the
resolved lockfile digest, Book and Exchange summaries, the historical
replays and the repository checks. The 55 Exchange tests included the
new growth, malformed rows, ordering, removal and rehash cases. An
additional isolated comparison matched all 222 operations.

## Remaining limits

The standalone oracle defaults to permissive reservation. It does not re-create
the Exchange risk calculation, pre-admission reduction of oversize orders,
all rejection subcodes or complete event/account state. The no-fill FIFO pass
requires overlapping admitted reduce-only orders and a compatible position.
An isolated admitted order already fits. Callers supplying no position can
perform their own reconciliation. Builder, isolated margin, linked/trigger
amendments, non-default priority, exhaustion, exact allocation layout, unwinding
and other engine copies remain outside this comparison. No two-build byte
identity or component denominator is claimed. A next check is to isolate the
extra work guarded by `0x5904282` with a linked remainder and a failed reservation.
