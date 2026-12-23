# RE-008 #3926 | Permit handoff in the consensus outbound worker

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Replay baseline 38e8d57f39b82ebf12b82f223dddc714f4fbc3de. MIT.

What does the worker at 0x5a7f6f0 do with a bounded permit between
receiving a frame and saving its timestamp, including lock contention
and an already queued waiter?

The supplied lalalune #3926 checklist remains valid in this scope.
The mapped inventory binds the caller to consensus/network.rs.
The catalogue has no comparison starting at this 2,907-byte FDE,
seed candidates are empty and consensus remains at 3/4 gates.
[Channels](../RE-012-node115-channels/README.md) identified both
releases. [Outbound replay](../RE-012-i3911-outbound-worker-replay/README.md)
scripted release. [Semaphore](../RE-002-node115-tokio-semaphore-link/README.md)
compared the library body. This packet follows both calls through its
waiter branches and checks operation order across the return, including
the two slow acquisition edges and the shared slow unlock. No new
registerable body or progress change.

## Observations

ELF VAs and exclusive FDE ends appear in [offline.log](offline.log).
The replay checks the target body digest of each linked catalogue
implementation and decodes direct calls and R_X86_64_RELATIVE slots.
On the first pop at 0x5a7f905 the word at rsp+0x18 distinguishes
1,000,000,000 (closed) and 1,000,000,001 (register at channel+0x100,
retry at 0x5a7f94c). Only the item branches enter this comparison.

* First item at 0x5a7f9b3 and retry item at 0x5a7f969 both attempt
  byte CAS 0 to 1 at channel+0x1c0. Failure goes respectively through
  0x5a8005d or 0x5a800f0 via 0x64e01f8 to 0x5bb59d0. EDX equals
  1,000,000,000, so the setne at 0x5bb5a25 clears the flag. This
  fits an absent deadline. Both rejoin before argument setup.
* 0x5a7f9f0 and 0x5a7f9a6 pass RDI = RDX = channel+0x1c0 and
  ESI = 1 to 0x5ce5310 (Tokio add_permits_locked). The non-null
  guard skips reacquisition at 0x5ce5364. An empty list credits
  twice the remainder by locked xadd at channel+0x1e0, preserving
  bit zero. This is the same word shifted by one in the second-empty
  closure check at 0x5a7ff1d against channel+0x1e8.
* A tail at semaphore+0x10 receives min(remaining, need) by CAS on
  waiter+0x20. Strict unsigned JA at 0x5ce5416 leaves a partially
  satisfied waiter linked. Equality unlinks it, repairs the next
  tail's +0x18 or clears the head, clears both links and takes the
  optional callback pair. Even with zero left the loop can attempt
  another assignment. Queue 11 in the log shows this second CAS.
* Both unlock sites converge on 0x5ce553d on failure. Slot 0x64e0f38
  resolves to parking_lot unlock_slow with ESI zero. Buffered pairs
  are read in ascending 16-byte steps after unlock and called via
  vtable+8 before returning to the worker's store at 0x5a7fa18.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.32, rustc 1.95.0 (59807616e), GNU objdump 2.42 for inspection.
From the repository root with work/index/node-115-fde.tsv present:

```sh
set -e
p=research/work-items/RE-008-node115-i3926-b
python3 "$p/replay.py" > work/i3926-b.log
diff -u "$p/offline.log" work/i3926-b.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Replay builds only permit.rs with rustc +1.95.0 --edition=2021 -O
in a temporary work directory. make doctor passed. make verify initially
stopped on tools/elf_index.py at bf0aa9064 and passed after main synced
to fb70a31a1 (14,220 manifests). No local repair. Full integration
checks remain centralized.

Proof of change: 232 static event comparisons against independent Rust.
Tuple fields are retry, acquisition contention, unlock contention,
tail-first demand digits and callback presence mask (low bit first).
Zero demand is a structural boundary probe with unknown reachability.
Ten in-memory operand corruptions fail local checks. Changing JA to JAE
loses the exact-demand wake, retained as a counterexample.

Runtime logs: [Raw comparison and controls](offline.log). No captured
code executed. The CFG walker follows decoded successors using explicit
branch relations under successful waiter CAS, small lists, no overflow
and normal helper returns. It compares event order, not register values
through arbitrary instructions. Callback targets, parking behavior,
concurrent races, panic cleanup, batch saturation and the rest of the
worker remain outside this result. No whole-function equivalence claim.
