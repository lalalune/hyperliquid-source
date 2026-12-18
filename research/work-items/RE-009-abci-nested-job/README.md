# RE-009 #3923 · Nested action check jobs

ABCI on Linux x86-64 node #115. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which queued executors belong to the two 2552-byte workers from
[group identity](../RE-009-node115-abci-group-identity/README.md)?
Two vendored dependency windows. No acceptance gate changes.

## Static observations

ELF VAs and half-open FDEs. [census.json](census.json) records the
decoded paths, original instruction bytes, object fields, CFI, LSDA
and comparison results. The nested collectors are reached via the
[two group callbacks](../RE-009-abci-batch-driver/README.md).

| Collector | Driver → producer | Bridge → action check | Lookup → join | Job |
|---|---|---|---|---|
| 0x564bc00 | 0x5b5c380 → 0x57c3bc0 | 0x5b3c230 → 0x5921e20 | 0x59ee070 → 0x59e3180 | 0x565d890..0x565dc08 |
| 0x564b740 | 0x5b5c2d0 → 0x57c3a60 | 0x5b35f80 → 0x5921480 | 0x59eeb70 → 0x59e0300 | 0x56608b0..0x5660c28 |

Each bridge calls its lookup via operand +0x704. Both LEAs in
the parent join (+0x126 and +0x2a5 operands) take the same job
address. The join and the job call their common bridge via +0x215
and +0xe2 respectively. The joins already have dependency entries.

The job clears the word at +32 before testing its old value and
branches to +0x234 on null. The subtraction at +0x82 branches to
+0x246 on borrow. The old result tag lives at +0, ahead of the
closure. Zero skips disposal. For tag one the count at +24 can be
zero. Otherwise the normal and cleanup loops advance by 144, test
the 16-bit tag 32 bytes into the row against 0x1a2 and skip the
call to 0x5b1b250 on equality. Other nonzero result tags use a
dynamic drop function if present.

## Reference and controls

[rows.rs](rows.rs) uses the input layout from the MIT group probe
and the repository's CheckedAction preparation code. It zips borrowed
360-byte actions with owned 112-byte optional statuses and enumerates
them. Two extern checks keep the entry paths separate. No check
runs. Callback semantics, the full Status type and context remain
unknown. The prior status and its 0x1a2 absence tag explain the
cleanup branches. Lowering the highest modeled discriminant by one
keeps both object bodies at 888 bytes but reduces agreement outside
the fields to 798/800 in each.

Two builds give identical [unplaced bodies](bodies.bin) and reports.
Each compiled entry reaches a separate 1181-byte join matching
outside its fields. Both job references agree. Each job calls the
same symbol as its parent and reaches only its own external check.
The two execute STT_FUNCs differ in references solely at +0xe2
and have identical unplaced bytes. Their native association follows
from the two routes. Scanning all 888-byte FDEs finds just this pair.

The first job matches 820/888 raw, the second 821/888. Both match
800/800 outside 22 actual four-byte RELA fields. PC32, PLT32 and
GOTPCREL have addend -4. The generic TPOFF32 check rejects the
intervening saves of RAX and RDX. The packet separately checks all
26 bytes at +0x2e2, two fields naming LOCAL_PANIC_COUNT, addends
0 and 8 and FS displacements -1120 and -1112. Replay uses the
observed native addresses and those displacements. Swapping the
bridge passes masking and fails placement. Each one-byte mutation
passes masking exactly within the 88 field bytes. All fail placement.

## Remaining gaps

CFI and LSDA match after personality binding to 0x5cad7b0. Wake and
drain cleanup qualify separately. Bridge code is 733 versus 2552,
Status cleanup 205 versus 488. GOT bindings, normalized Location
suffixes and route checks leave transitive helper identity, dynamic
panic vtables, path prefixes and final linker placement open. No
first-party, runtime or complete ELF claim. Next isolate the 488-byte
cleanup dispatch using the existing group probe's tag partition.

## Reproduce

Use Linux x86-64 and Python 3.12 with repository dependencies. The
verifier wraps src/node115-abci/src/actions/prepare.rs as module row
and appends rows.rs. It uses the locked offline dependencies and
build options from batch-driver (rustc 1.95.0, LLVM 22.1.2,
Rayon 1.10.0, rayon-core 1.12.1, tikv-jemallocator, edition 2024,
opt-level 3, checked overflow, PIE, ThinLTO, four CGUs, staticlib
and saved objects). Static only. From the repository root compare
with [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-nested-job
rustfmt +1.95.0 --edition 2024 --check "$d/rows.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/nestedjob28fresh.log
cmp "$d/offline.log" work/nestedjob28fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x565d890 --stop-address=0x565dc08 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x56608b0 --stop-address=0x5660c28 artifacts/node/115/hl-node
```

Register once on a base without these windows with
`bash "$d/register.sh"`, stage the packet and run `make catalogue`.
