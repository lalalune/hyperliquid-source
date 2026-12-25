# RE-011 #3917 · Deposit decisions through delayed member statistics

What makes a finished deposit stop accepting duplicate votes, and which of
two conflicting reports contributes to the member statistics?

Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base main `bf0aa906413e5f939677e90712503e713629347f`. MIT adapter and
tests in this packet only. No captured executable was launched.

## Why this remains relevant

The supplied lalalune/hyperliquid-source #3917 checklist predates the
joint-sequence and real-recovery packets. Main lists 342 bridge windows
and 3/4 gates. The joint sequence discards `_events` in Joint.state.
The deposit-votes packet reads the queue length. The stats-emulation-115
packet hooks both pop and signer extraction. The fde-wave8 pop probe
already establishes the delayed comparison in isolation. On this base
`src/bridge/src/machine.rs` finishes deposits without updating `dvp`,
and `stats.rs` takes callbacks for both operations. This packet connects
those paths and compares their effects on one persistent image per case
and twin, including a repeat vote after statistics processing.

## Replay from repository root

```sh
p=research/work-items/RE-011-node115-i3917-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh" > work/i3917-a.log && diff -u "$p/offline.log" work/i3917-a.log
```

Python 3.12.3, repo tools/x86_115.py and the deposit-votes verify.py
guest, rustc 1.95.0 (59807616e), cargo 1.95.0 (f2d3ce0bd), path-only
dependencies including vendored chrono 0.4.38. replay.sh gives the
locked offline build and comparison commands. Cargo warns about
chrono's bench cfg. Ran `make doctor` (Ghidra unavailable) and
`make verify` (capture signatures and imports passed, verify_packets
stopped on the existing tools/elf_index.py digest mismatch).

## Observations

The #115 seed catalogue is empty. Checked work/index/node-115-fde.tsv
and reparse the ELF unwind records on replay. The vote guest passes
the decision from [0x44d6400,0x44d667c) to [0x44d6680,0x44d69e7).
The latter increments +0x78 at 0x44d68c3, wraps head plus old length
at capacity and copies 80 bytes at 0x44d68ed..0x44d6918 before the
5,000,000 comparison at 0x44d692e. Start with an empty capacity-three
queue at head two so even two successive deposits straddle the end.

Both statistics FDEs [0x5afedf0,0x5aff7bd) and [0x5aff7c0,0x5b0018d)
run with the actual helpers. Calls at 0x5afee51/0x5afef08 and
0x5aff821/0x5aff8d8 reach [0x57f2610,0x57f2826). At 0x57f27a8 a
strictly later deadline leaves the head intact. Calls at 0x5afef73
and 0x5aff943 reach [0x53758a0,0x5375f9c). The interpreter also
visits duration conversion 0x15ed960 and time addition 0x162a9a0.

In offline.log the 4,999,999 decision queues once without credit.
Member 34 voted for 5,000,000 on that event and gets a miss. Member
33 voted for the decided amount and gets a hit. One nanosecond before
maturity both reports remain under the active event. At equality the
event disappears from the vote map, its finished record persists and
the same member report now returns 0x2e. The next event credits exactly
5,000,000 and counts a member joining after decision but before expiry.
The out-of-time-order case blocks two earlier timestamps behind a later
head. Additional cases cross midnight, saturate at the maximum date
and exercise a negative delay.

25 steps per twin compare result, balance, finished count, active log
indices (unique per case), ordered event fields and times, last time,
and member vote counts, event counts and missing-since times. The log
prints the shared row once. Three in-memory instruction mutations
change equality at maturity, equality at credit and the queue length
increment. Each must diverge from the clean trace. No binary edits or
normalization masks.

## Interpretation and limits

main.rs uses the existing Rust vote and stats APIs. It appends on every
new decision, consumes only the mature prefix, removes the whole event
and returns the winning report's member set. These rules explain the
observed statistics and replay rejection for a fixed electorate.
The trace does not establish filtering for members leaving the set,
orphaned queue entries, threshold rechecks, tree promotion, or nonempty
context counters. The guest supplies call arguments, membership checks,
allocation, memory and logging hooks as in the deposit packet. The
outer scheduler and exchange ledger are excluded. Only the projection
above is compared. No byte identity, registerable windows, production
crate edits or acceptance changes.
