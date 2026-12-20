# RE-008 #3926 | What does the end-of-step size report count?

The size report samples six collections. Its last field lists only
proposable transactions, oldest arrival first. The primary map's
iteration order breaks ties. The request count includes entries that
the sweep can remove later in the same step.

Target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `450e7ab4cffe3e6a1358232f2acb28d0fc756d6d`. All addresses are ELF VAs.
The [public consensus method](../../../src/node115-consensus/src/voting/size_stats.rs)
projects the record. This is partial evidence for the 0x2e098e0 step.
No change to a component gate.

## Two timers in one state

[size_paths.py](size_paths.py) checks the first 60-second timer in
the constructor at 0x2e1b6b0. The copies place it at state +0x390.
Its neighbor at +0x3a8 controls the [request sweep](../RE-001-node115-rpc-throttle-expiry/).
Both call 0x154ce40 through slot 0x64e0008. The missing-date path
permits a first report. Thereafter a timestamp equal to the deadline
is still early. The [timing checks](../RE-001-node115-rpc-throttle-expiry/cadence.py)
cover the signed date, unsigned subday fields and overflow fallback.

The check at 0x2e0f4c2 can jump past reporting to 0x2e0f94e. The
reporting path writes the record at 0x2e0f8e8, releases any list
allocation and joins the other path before the separate decision at
0x2e0f986. The [saved comparison](records.json) includes a digest of
one 88-instruction path through the line call and the next timer.
The caller supplies both the current state time and the saved time of
the last report. It should retain a different saved time for pruning.
The UTC read at 0x2e0f73c provides the diagnostic timestamp.

## Data flow

The clocked record at RSP+0x1d0 points to a 184-byte tuple at RSP+0x50.
The string `Size stats` occupies its first 16 bytes. Six label/word
pairs occupy 144 bytes. The final 24 bytes contain the vector header.
The labels below are literals. Field names in the model are inferred
from these loads and the existing consensus projections.

| Label | Count at state | Relative word offset | Logical collection |
| --- | --- | ---: | --- |
| committed_tx_hashes | +0xf0 | 32 | excluded_batches |
| proposable_txs | +0x298 | 56 | local_tx_sizes |
| unproposable_txs | +0x2b8 | 80 | fallback_tx_sizes |
| blocks | +0x2d8 | 104 | pending_blocks |
| certified_hashes | +0x190 | 128 | certified_blocks |
| rpc_requests | +0x2f8 | 152 | request book |

The [collector](reports.rs) at 0x2346b80 accepts a 72-byte iterator.
The ring form uses two disjoint ranges with a 120-byte stride. Each
entry has a 32-byte key followed by a value whose first 12 bytes hold
the clock. The tree form calls 0x238f540. Both yield the same two
references. Each output element occupies 16 bytes. The release at
0x2e0f93a scales capacity by that width.

The step skips sorting at lengths 0 and 1. At 2 through 20 it calls
0x26d4280 with a prefix length of one. The key at +8 points to a
signed date, unsigned seconds and unsigned nanoseconds. At 21 and
above it calls 0x4f440e0 through slot 0x64e8778. The [small sort](../RE-008-node115-consensus-identity-batch-30/)
and [large sort entry](../RE-002-node115-hashbrown-collections-drift-link/)
are already registered. The [core sorting comparison](../RE-002-i3929-core-sort-layouts/)
covers the deeper drift sort. The new replay checks ordering across
both paths, including ties in reverse hash order.

## Model boundary and replay

The native map has a clock prefix in each primary entry. The public
model separates sizes and metadata, so an offline caller may have
only a size. If the timer fires and the corresponding arrival is
missing, the method returns `MissingArrival` with the hash and leaves
the caller's timer alone. This is a diagnostic for incomplete modeled
input. There is no observed native missing-arrival error branch.
Skipped steps need no metadata. The [state tests](../../../src/node115-consensus/tests/size_stats.rs)
also exercise zero dates, end-of-day and leap-second carry, the maximum
date, all six counts and independent report and prune clocks.

[observe.py](observe.py) inserts a [read-only hook](observe.rs)
into a temporary copy of the [321-step consensus test](../../../src/node115-consensus/tests/multistep_trace.rs).
Every original assertion still runs. At each checkpoint the hook
requests a first report with a fresh timer and empty request book.
The [trace](../RE-008-node115-consensus-multistep-trace/trace.tsv) has
no persistent request book. Each snapshot is synthetic. The trace does
not establish the native report frequency.

A separate Python projection reads the trace's batch views, admission
times, pending and certified maps and the [previously observed keys](../RE-008-i3926-mempool-event-reports/observed.tsv).
It checks [every row](observed.tsv) before forming compact JSON. There
are 254 empty lists and 28 checkpoints containing tied arrivals.
H05 has counts (0, 5, 1, 1, 0, 0) and order x1, x3, x2, t1, t2. H16
has counts (4, 2, 0, 2, 3, 0). I10 has four equal arrivals in the
underlying key order. The public method's six-request test separately
shows six in the snapshot, zero after removal and five pending ranges.

The [writer tests](check.rs) compare a standard tuple build with a
specialization of the [serializer](trait.rs) and [formatter](tagged.rs)
in temporary crate copies. The 321 checkpoint records use 70,890
bytes. Forty-two boundary records use 369,384 bytes. They cover both
storage layouts, wrapped rings, lengths up to 1,024 and reference
identity for each pair. Compact output limits are checked at 799
positions as well as pretty output and escaping.

The four older report packets pin the voting module. Their complete
ordinary and specialized replays, retained links and controls passed
with the new module declared. Only their input lists and manifest
digests change. Their observations and byte evidence remain intact.

## Code comparison

The [verifier](verify_sizes.py) checks 19 functions across 21 linked
definitions. The independently compiled [collector](bodies.bin)
matches all 760 fixed bytes, eight external operands and three
exception sites. Its 792 bytes include the two-storage dispatch,
conversion to key/arrival references and size hint. The separate
552-byte tree iterator and the two sorting entries also match. Only
the collector adds aligned coverage.

The [whole writer](writer.bin) at 0x25f51f0 remains different.
It has 5,204 bytes against 5,102 in the target and 1,229 instructions
against 1,202. The compiler carries the new length past each numeric
append, while the target reloads it. The comparison checks six absent
length reads, 33 additional moves, six capacity checks, 240 register
differences and loop padding. It checks all 100 external fields, 157
branches and 20 exception ranges by instruction index. One branch
on an empty list lands two reloads earlier in the local image.
The registry keeps this full extent mismatch separate and awards
no aligned bytes for it.

The external callee lengths at 0x14c3950, 0x1533e80 and 0x4f75e70
are 301/354, 325/346 and 1,590/1,955 bytes for this link. The exact
writer build, the complete state machine and whole-node identity
remain open.

## Reproduce

Use Linux x86-64 with Rust 1.95.0, LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and a populated offline Cargo cache.
Only independent Rust programs run. The captured image is read
statically. Scratch builds and synthetic output stay under `work/`.

```sh
p=research/work-items/RE-008-i3926-mempool-size-record
export CARGO_NET_OFFLINE=true GIT_CONFIG_GLOBAL=/dev/null
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline --manifest-path src/node115-consensus/Cargo.toml --lib --tests --target-dir work/size-state
python3 -B -u "$p/build.py" --repeat --controls
python3 -B tools/run_tests.py tests --only test_mempool_size_record_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

[offline.log](offline.log) records the compiler, lengths, controls and
digests. Use `--write` only to regenerate the comparisons. The
[tests](../../../tests/test_mempool_size_record_115.py) perturb all
six counts, tied ordering, lengths, each matched byte, relocation
metadata and the writer mapping.
