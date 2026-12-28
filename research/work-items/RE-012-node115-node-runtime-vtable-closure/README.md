# RE-012 #3927 runtime vtable boundaries and slot targets

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The seed includes tables holding a first-party node-runtime window or a
function counted in sets B or C of the [inventory](../RE-012-node115-node-runtime-function-inventory/).
It reads the captured ELF as data.

## Boundary correction

The previous parser blocked verification of the two NodeError tables.
It assigned each formatter to the drop slot of a supposed zero-sized type.
Five questionable starts were already recorded. The same problem at
0x64aaeb8 passed the earlier size-zero, alignment-one check.

[RIP-relative loads and compiler data](../RE-012-i3927-formatter-boundaries/)
show two adjacent tables in each case. The method, null drop word of the
next table, and its size can resemble a new header. The verifier uses the
[foundation rule](../RE-001-node115-foundation-vtable-closure/) when headers
exist 24 bytes before and eight bytes after the suspect word. Each row below
has independent references to both bases.

| Correct base | Misread start | Next base | Recovered drop | Method |
| --- | --- | --- | --- | --- |
| 0x642fc80 | 0x642fc98 | 0x642fca0 | none | 0x2453910 |
| 0x64332e0 | 0x64332f8 | 0x6433300 | none | 0x2c7c740 |
| 0x64aad80 | 0x64aad98 | 0x64aada0 | none | 0x56569c0 |
| 0x64aaea0 | 0x64aaeb8 | 0x64aaec0 | 0x56309c0 | 0x564a710 |
| 0x64ab590 | 0x64ab5a8 | 0x64ab5b0 | 0x5643c60 | 0x5431a50 |
| 0x64b83f8 | 0x64b8410 | 0x64b8418 | 0x5a4b050 | 0x5a8a880 |

## Current scope

| Measure | Result |
| --- | ---: |
| Tables re-derived | 125 |
| Relocated slots | 190 (17 drop, 173 method) |
| Distinct targets | 109 |
| Targets missing a function window | 4 |
| Tables with exact registered data extents and target hashes | 125 of 125 (4,384 of 4,384 bytes) |
| First-party runtime targets referenced from .data.rel.ro | 90, all inside the listed tables |
| Inventory targets without a window in .data.rel.ro | 6, including two Tokio task entries |

The [supervised threads](../RE-012-i3927-thread-closure-tables/offline.log) account for four more tables.
The client and forwarder tables fall outside this inventory. Their methods
have dependency or transport owners in the function registry.
The [delayed channels and disable task](../RE-012-i3927-scheduled-task-tables/offline.log) account for another three tables.
The [two boxed listeners](../RE-012-i3927-connection-admission/offline.log) add 64 bytes. Both [poll methods](../RE-012-i3927-connection-polls/README.md) now match after placement.
The [worker tables](../RE-012-i3927-runtime-worker-tables/offline.log) cover the last six data extents. Their method comparisons retain two poll size gaps, a forwarder drop size gap and a forwarder poll unwind mismatch.

With the same registry the previous rule finds 187 slots. The corrected
rule recovers three drops. The older snapshot had 133 tables and 195
slots. Eight one-method tables now have action-wire owners. The three
targets are 0x292c8b0 (0x6424c30, 0x6428508, 0x643c258), 0x46de3b0
(0x6470898, 0x647f8e0, 0x6490310) and 0x53d6630 (0x64a4d20, 0x64ad050).
These transfers do not count as new matches.

Of the 190 slots, 171 are node-runtime, eight node-runtime/rust-core,
six foundation/rust-core, one consensus/rust-core and four unregistered.
The 79 zero-sized single-method tables and 24 three-method validator
tables are counted separately. The most frequent targets are 0x564e0f0
(28 slots), 0x561fb30 (14) and 0x56544b0 (8).

## Four open methods

The table shape alone cannot distinguish a future from a thread closure.
The [thread launch census](../RE-012-i3927-thread-forever-census/) identifies
0x64b87e0 as the time lock alerter and 0x64b8a00 as the slow ABCI state
driver. The [gossip dispatch trace](../RE-012-i3927-gossip-dispatch/) follows
the two 832-byte cases. The [slot replay](connection-polls.log) now finds
windows for 0x2ad6560 at 0x64478b8 and 0x2ad5980 at 0x64478d8. All nonzero drop slots here are registered.

| Table | Size | Alignment | Drop | Method without a window |
| --- | ---: | ---: | --- | --- |
| 0x64b8500 | 2,640 | 8 | 0x5a5c3f0 | 0x5a5e290 |
| 0x64b87e0 | 24 | 8 | none | 0x5a35f50 |
| 0x64b8a00 | 184 | 8 | 0x5a579d0 | 0x5a34440 |
| 0x64b91a8 | 11,648 | 8 | 0x5a5c610 | 0x5a82670 |

## Tokio task vtables

`0x2b1df60` and `0x2b20040` (inventory functions) are slot 0 of seven consecutive relocated words followed by three
plain words. That is the layout of tokio 1.53.1 `runtime::task::raw::Vtable` (`poll`, `schedule`, `dealloc`,
`try_read_output`, `drop_join_handle_slow`, `drop_abort_handle`, `shutdown`, then `trailer_offset`,
`scheduler_offset`, `id_offset`). The plain words, read from the ELF:

| Slot 0 | target | word 7 (trailer_offset) | word 8 (scheduler_offset) | word 9 (id_offset) |
| --- | --- | ---: | ---: | ---: |
| `0x6449fb0` | `0x2b1df60` | 0x390 | 0x20 | 0x30 |
| `0x6449650` | `0x2b20040` | 0x88 | 0x20 | 0x30 |

Inference: these two functions are task `poll` entries (tokio `raw::poll::<T, S>` with the harness and, by their
node/src Locations, the node-runtime future inlined). The trailer offset bounds the task cell of each.

## Evidence

Change types: non-ui

Test results: Linux x86-64, 64d7a717b9a with the formatter comparisons.
The verifier re-derived all listed tables. The negative control supplies
all six misleading headers and one shifted start. The current seed checks
first-party membership against the registry. Later ownership moves may
change that population.

Proof of change: [The old and corrected scans](boundary.log) use the same
registry. The slot list records addresses and window membership. The
data check requires the exact table extent and digest separately. Neither
establishes equivalence of the full component. Other table shapes, such as
Tokio task entries, remain outside the Rust trait table count.

Runtime logs: [Boundary comparison and remaining gaps](boundary.log).
[Earlier scans](offline.log) retain the original results, including the
node-artifact ownership refresh after 13d4fcee0a.

```sh
P=research/work-items/RE-012-node115-node-runtime-vtable-closure
out=$(mktemp -d)
python3 -B "$P/verify.py" --seed --list "$out/vtables.tsv" --out "$out"
python3 -B "$P/tables.py"
python3 -B -m unittest tests.test_node_runtime_vtable_closure_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
