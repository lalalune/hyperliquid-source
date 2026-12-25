# RE-010 #3919 A — replacing linked perpetual orders

The question for exchange is which links survive a modification after a TP/SL batch,
including rejection after the original has been removed. The target is the Linux
x86-64 node #115 ELF `artifacts/node/115/hl-node` with SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base source is `979e2fa219541d989738686f494d3d5c00d0d557`. [Source
hashes](source-hashes.json) identify the four updated Rust files, base inputs
and package lock. No external source was used. All addresses below are ELF VAs.

## Reproduce

Run from the repository root after applying the source changes and installing this
packet. The target is read as data. No native execution, live state or network is
involved. Python 3.12.14, GNU objdump 2.47.20260726, macOS 26.6.2 arm64 and
Rust 1.95.0 (`59807616e`, LLVM 22.1.2) were used. The Rust comparison is a host
test under the ordinary Cargo test profile with debug information disabled and
the platform default linker. The isolated run used a copy of src/exchange with
the original sibling dependencies and repository fixtures.

```sh
P=research/work-items/RE-010-i3919-pair23-A-exchange
python3 -B "$P/replay.py" | diff -u "$P/offline.log" -
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml \
  --test order_batch_emulation_115 --test whole_call_115 --test modify_target_trigger_always
objdump -d -Mintel --start-address=0x58f9ed5 --stop-address=0x58f9f75 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x555df7a --stop-address=0x555e29d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x58ed7a0 --stop-address=0x58ed8be artifacts/node/115/hl-node
```

The optional `--write` flag regenerates [vectors.jsonl](vectors.jsonl) and
[trace.json](trace.json). Normal replay checks both byte for byte. The standard
library interpreter in `tools/x86_115.py` uses the
[batch world](../RE-008-i3919-order-batch-emulation-115/verify.py), including
its synthetic accounts, main DEX, one asset ABC, clock and allocator, libc,
random, logging and profiling stubs. No order, risk, matching or link helper
is replaced. Each scenario starts fresh. Within one scenario only setup
operations `set_cash` and `set_opened` explicitly change input state between
whole calls. The other operations take their state from the prior call.

## Evidence

[Offline log](offline.log) records 13 checked direct E8 edges and their bytes.
The verifier checks the batch world's 23 FDEs and grouping table plus five
additional FDEs from .eh_frame. The entries used here are batch
`0x5561980..0x55650a3`, modify `0x555d440..0x555f0c1`, lookup
`0x58f9900..0x58f9f88` and recursive cancel `0x58e0280..0x58e06e0`.
The replay taps calls and fields without skipping the original instructions.

* At `0x58f9efd` the lookup loads the new kind at +0x19. The sequence
  `3c 02 0f 94 c1 22 4e 10 80 f9 01 75 23` tests the limit tag 2 together
  with the old parent flag at +0x10. A match reaches the `0x3c` store at
  `0x58f9f0e` before the `always` test at `0x58f9f31`. A parented child
  cannot become a limit order. A peer with no parent can attempt it.
* The old order is removed through `0x58e2a80..0x58e36c0`. Its journal is
  consumed at `0x555dd26` before placement at `0x555df7a`. The tap reads
  RDI as a Vec descriptor, pointer +8 and count +16, stride 0x2b8. The
  selected level fields are tag 2, kind at +8 and OID +48. For tag 3
  with +8 equal to 1 << 63, the status byte and OID are +0x100 and +0x70
  relative to the description at +16. The Rust observer compares these
  event projections in order, including the second journal at `0x555e226`.
* On success, `f6 84 24 39 03 00 00 01` at `0x555e076` tests bit 0 before
  the call at `0x555e0d9`. A trigger or a resting remainder reaches
  `0x58f87f0..0x58f8d2e`. A full fill skips it and leaves the two trigger
  children paired without a parent. The filter calls `0x58ec190..0x58ec477`
  and drops DL=2. The `flat` scenario observes 2 at both `0x58f8898` and
  `0x58f88f6`. In `rest` both children return 1. The parent vector appends
  a replacement child after its surviving sibling. The peer and child links
  in the saved state are repaired on both ends. See also the
  [static handoff analysis](../RE-010-i3919-exchange-ownership-link-filter/README.md).
* On failure, `0x555e1f0` calls `0x58ed7a0..0x58ed8be`. The instruction
  `41 b9 02 00 00 00` at `0x58ed7f5` passes reason 2 to the recursive cancel.
  In `risk`, replacing 100 after lowering available cash returns `0x3d`
  reason 3. The trace shows removal of 100 before placement, followed by
  cancellations 101 and 102 in that order. A rejected child replacement
  at the order cap leaves its parent and unpaired sibling live.
* In `flat`, a 500-lot bid closes a short of 300 and rests 200. The two
  detached children disappear before relinking. Neither client ID remains
  in the two target indexes. In `flat_reuse` order 106 takes the client ID
  formerly held by 103. That mapping survives the removal of 103 and 104.
  This distinguishes a conditional tracker deletion from clearing by key.

The names for the fields and orders are interpretations supported by the
batch and [whole-call](../RE-006-node115-whole-match-call/README.md) layouts.
No claim is made about unread padding, other layouts, or the full status payload.

## Implementation and comparison

`perp_modify.rs` handles links in the full exchange path, retains the
lookup-only refusal for the node ledger without trigger storage and exposes
ordered removal records on success and failure. `perp_batch.rs` shares the
single-row removal and link operations. The stored-order pass untracks a
cancelled order only while its client ID still names that order. The tested
copy did this in `perp_remainder.rs`. The merged tree does the same inside
`OpenOrderState::reconcile_stored_orders` in `perp_trigger_cleanup.rs` (#18551).
`order_batch_emulation_115.rs` checks the new scenarios after each operation.

[Test log](rust.log) retains two counterexamples. With the initial test,
the base implementation returned an unsupported error with no status.
The first linked implementation then disagreed in `flat` on the two stale
client-ID mappings. After tracker cleanup all 20 selected tests passed.
The log omits build paths, dependency warnings and compiler progress.

19 scenarios contain 30 batches, 27 modifications and 11 cancellations
plus 3 setup changes. The original paths use 1,334,344 interpreter steps.
All 68 replies or cancel results and all 68 post-call snapshots match.
Snapshots cover levels, orders, stored triggers, links, client-ID maps,
open counts, cash and positions, leverage aggregates, priority totals,
staking balances and order counters. Modification replies include 16
successes, four lookup refusals and seven placement failures. The ordered
removal comparisons cover 13 level events and 31 statuses. The journal
projection excludes the placement stream inside matching. Fee accounts
are included in balance snapshots. Full fee histories are outside the comparison.

All eight one-byte interpreter changes alter the output. Changing only
the recursive reason from 2 to 3 alters the journal with identical state
and reply. A Rust negative test also changes one status without changing
state. No target bytes are installed in Rust or in the original ELF.

## Results and limitations

This is a bounded behavior result for #3919. It does not establish the other
code copies, arbitrary nested links, trailing or builder replacements, full
event payloads, multi-DEX behavior, block hooks or replay through a restart.
There is no two-build or raw or normalized code comparison here and no
relocation masks, whole-function identity claim or gate change. A next
check is to replay the second modify copy on its own layout and compare
the placement journals alongside these two removal journals.
