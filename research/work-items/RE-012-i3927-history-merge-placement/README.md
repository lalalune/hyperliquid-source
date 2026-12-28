# RE-012 #3927 · Validator history merges

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference snapshot `f8074b42a8b43cd96b195c0a25d15393f9deb451`.
All code addresses are ELF virtual addresses before load bias.

The [earlier Rust model](../RE-012-i3927-history-merge-model/) agreed with
108 schedules. Could both functions be reproduced with the same Rust entry
and trim policy, including where they release the copy of a duplicate?
Both complete bodies and their normalized unwind records now agree.

| History | FDE start | Earlier length | Raw equal | Outside RELA | After placement |
| --- | --- | ---: | ---: | ---: | ---: |
| Jailed validators | 0x5acfd40 | 953 | 911 | 905 / 905 | 969 / 969 |
| Stake snapshots | 0x5ad0110 | 1,259 | 1,204 | 1,186 / 1,186 | 1,302 / 1,302 |

## Observations and ownership

[verify.py](verify.py) checks the call opcode, signed displacement and
enclosing FDE for each of the following direct sites.

| Caller | Jail merge | Stake merge |
| --- | --- | --- |
| Runtime startup 0x2cbfd10 | 0x2cbff8b | 0x2cbffa5 |
| Consensus 0x2e098e0 | 0x2e09cab | 0x2e09cca |
| NV execution 0x5a820d0 | 0x5a823da | 0x5a823ed |

For a vacant entry the merge clones the incoming row. For an occupied
entry it clones the stored snapshot and releases the copy. Neither merge
overwrites the original. Both trim after the full input slice, testing
against 31 on entry to the loop and 30 after a removal. The affected
rows are 32 and 64 bytes respectively.

The [owners table](../RE-001-node115-function-owners/) gives a Foundation
lead. The [review](../RE-001-node115-open-lead-rulings/rulings.tsv)
leaves both undecided. The two Foundation panic locations come from
L1Map entry accessors, which also inline into our independent build.
We assign each merge once to node-runtime because both runtime callers
use this pair and the [runtime implementation](../../../src/node-runtime/src/peer_sync/execution.rs)
owns this specific duplicate and 30-round retention policy. Consensus
shares both bodies. Original crate ownership is still an inference.

## Compiler comparison

[model.rs](model.rs) uses the previous MIT probe and the unchanged
[base map](../../../src/node115-base/src/l1_map.rs). It delays moving the
vacant entry until the borrowed row has been cloned. The exact input and
output IR digests, rustc and llc arguments, raw bodies, differing offsets,
bindings, replay coverage and unwind records are in [records.json](records.json).
The original negative comparisons remain in the previous packet.

[compiler.py](compiler.py) emits LLVM IR with Rust 1.95.0, then uses LLVM
23.1.5 to lower two checked functions. It takes no target bytes. These are
explicit code generation choices, with no claim about the original flags.

* Keep the large entry as a single 40-byte move. Load the compact
  fields only in the compact arm. The entry is unchanged between these
  reads and the branch.
* On the occupied jail arm the three necessary fields are already in SSA
  values. End the entry lifetime before cloning. Preserve the zero length
  initialization on the empty clone even when its destructor needs only
  the root pointer.
* Forward the vacant stake clone directly to insertion. Join the ring
  capacity or tree sentinel with the remaining 24-byte payload before
  cloning the validator set. This keeps the weight map available for
  cleanup on failure. On a duplicate, pass its first word separately
  through the set clone, then combine it with both 24-byte payloads for
  the destructor.

The previous comparison binds helper symbols and checks the two clone
roles, three GOT slots, bounds literal and panic locations. This run
also requires the exact order and offsets of 45 disjoint four-byte RELA
fields, checks the resume import through its PLT jump and compares
the CIE, CFA, range, personality, LSDA and types with the captured FDEs.
Every input field is zero with addend -4. Placement uses S + A - P
at each original address, with S the slot for GOTPCREL. No masks.
[placed.bin](placed.bin) concatenates the results in the order above.
The two base source locations still use the reconstructed file and line
numbers in the object. Their target bindings do not establish data
identity or independently linked equivalence.

## Reproduction

Run `python3 -B research/work-items/RE-012-i3927-history-merge-placement/verify.py`
from the root. Add `--write` to regenerate the two local records and the
[registration shard](../../byte-windows/node-runtime-nv-history-merges.json).
The build is offline. The former packet's interpreter also compares the
independently placed bodies at 0x8000000 and 0x8001000 to #115 on 90
worker inputs, 12 nested-tree schedules and six empty cases. Allocations,
releases, helpers and retained rows must agree before comparing the
earlier event digests. This reaches 825 and 1,086 bytes respectively.
Exceptional paths outside those schedules remain static comparisons.
Neither native binary was executed.

The [inventory](../RE-012-node115-node-runtime-function-inventory/history-merges.log)
counts 867 equal bodies in 897 functions. The [two decoders](../RE-012-node115-node-runtime-call-target-closure/history-merges.log)
leave direct targets 0x2e1b6b0 and 0x55ea030 open. The [relocation audit](../RE-012-i3927-relocation-audit/history-merges.log)
includes indirect destinations and leaves seven function gaps. The
next compared caller to follow is the ABCI copy reaching 0x55ea030.
No acceptance gate changes.

## Evidence

Change types: non-ui

Proof of change: Both previously unequal merge bodies now match all
2,271 bytes after placement. Controls change trim limits, each relocation
field, the insertion target, input IR and cleanup tables.

Test results: 32 focused tests, inventory reproduction and the catalogue
check passed. See the exact commands, tested revisions, versions and
results in the offline log. Packet verification stops on the pre-existing
digest mismatch in `src/evm-rpc/src/handlers.rs` before the full test suite.

Runtime logs: [Redacted offline comparison and checks](offline.log).
