# RE-008 #3926 | What does the step report before registering a batch?

At 0x2e0bdcd the step reports an ordered list of pairs. Each pair
contains one block identifier and its ordered list of transaction
identifiers. Repeated identifiers survive, and a block with no items
still has an empty list. The collection precedes the checks that decide
whether a block will enter the pending map.

Target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2d4d848c7e2fdf196e8499435c28296bc6df76e7`. Addresses are ELF VAs.
This is partial evidence for the state step at 0x2e098e0. The registry
uses the foundation allocation of the other clocked rows and attributes
the collection to Rust alloc. No gate change.

## Static evidence

[block_paths.py](block_paths.py) decodes the 30,816-byte step. It checks
a 45-instruction direct path from the batch header through the collecting
call at 0x2e0bc0d, the UTC slot at 0x2e0bc1a, rollover at 0x2e0bc8a and
the line call. The record at RSP+0x220 contains the timestamp, a string
at +16 and a pointer at +32 to the new vector header at RSP+0x918.
The 21-byte label is `handle_blocks_and_txs`.

| Object | Stride | Fields read for this report |
| --- | ---: | --- |
| Input entry | 432 | List at +0 and final 32 bytes at +400 |
| Input item | 40 | First 32 bytes |
| Collected pair | 32 | Input key reference at +0 and vector at +8 |
| Collected item | 8 | Input item key reference |

The first two arguments following the output pointer delimit a slice.
The collector at 0x23800b0 derives the count from the 432-byte stride.
It stores the address of the final 32 bytes of each entry. The inner
vector is filled four references at a time, then by a scalar remainder.
The constant pairs at 0x4553b0, 0x4504b0, 0x455ab0 and 0x451f30 encode
(40, 40), (80, 80), (4, 4) and (0, 1). The empty path at 0x2380120
stores a zero length. No key bytes are copied into these vectors.

Separate checks on later branches corroborate the interpretation.
At 0x2e0c757 the step takes the two halves at +400 and +416.
Their address after copying is RSP+0x8e0, passed in RDX at 0x2e0c86b
to [block registration](../../../src/node115-consensus/src/voting/register.rs).
The item consumer at 0x2e0cb2b advances by 40, inspects the adjacent
word at +32 and can read the key at +0. The diagnostic has already
collected the key at this point. The disposal walk at 0x2e0dd00
releases the inner arrays and outer storage using widths eight and 32.

The [Rust model](reports.rs) treats the 376 intervening bytes of the
outer entry and the eight bytes after each item key as opaque. It needs
valid live slices while collecting and writing. It does not reconstruct
the full block representation, allocation failure handling or the
separate partial-response warning.

## Replay and controls

[observe.py](observe.py) inserts a [read-only observer](observe.rs)
into a temporary copy of the [321-step consensus test](../../../src/node115-consensus/tests/multistep_trace.rs).
All original assertions run. It records the 47 headers passed to
`register_block`, including inputs that will be refused. An independent
reader uses the [trace](../RE-008-node115-consensus-multistep-trace/trace.tsv)
and the [earlier local identifiers](../RE-008-i3926-mempool-event-reports/observed.tsv)
to check every row of [observed.tsv](observed.tsv).

There is no batch boundary in that trace. The replay treats each
header as a singleton, then groups the headers by scenario and finally
into one list. These extra six batches and the report timestamp are
synthetic. The first two headers E02 and E03 have identical keys and
empty lists. H05 carries t1 then t3, H06 carries t2 then u1. In I10,
t1 refers to a prior admission and has different bytes from H05's t1.

The [test program](check.rs) checks object sizes, offsets, sequence
order and pointer identity for every collected reference. It alters
the opaque fields and each kind of key independently. The ordinary
and specialized programs agree on all 53 replay records (16,064 bytes)
and 24 boundary records (371,936 bytes). The latter exercise zero
through nine items, both sides of larger vector boundaries, 1,024
items, reversed blocks and 129 groups. The short sink checks all 1,065
compact output limits across four cases. Pretty rendering, escaping
and the compact tuples are compared with the ordinary serializer.

## Compiled boundaries

[build.py](build.py) uses the [query model](../RE-008-i3926-query-writers/query.rs)
for time and fixed-width identifiers. The [serializer extension](trait.rs)
and [formatter](tagged.rs) operate only on disposable copies. The label
and list opening share a borrow. The nested sequence uses its known
length. The compiler's own inline remarks select the opening and line
wrapper calls before the reference image is inspected.

[verify_groups.py](verify_groups.py) checks 16 functions over 18 linked
definitions, including the 124-byte release helper at 0x22f9d20.
The [collector](bodies.bin) is a full 522-byte specialization of
`SpecFromIterNested`. All 482 fixed bytes, ten relocation fields and
two exception ranges match. The original and linked tables agree on
all four vector constants. Only the collector adds aligned coverage.

The [writer](writer.bin) at 0x25ee1d0 is still an unequal comparison.
The local build is 2,363 bytes (537 instructions) and the reference
2,353 (538). The [comparison](records.json) keeps the 40 actual external
operands, 71 branch destinations and nine exception ranges. Three edges
reach different instructions along the corresponding reload paths.

- On an empty batch the local branch reloads the writer and length.
  The reference goes straight to the capacity check.
- At the loop head the reference loads the writer before the first
  element test. The local back edge reaches the test directly, then
  the first pair branch reaches a separate writer load.
- The local comparison uses the saved end pointer as a memory operand.
  The target first loads it into r12. The model also checks the exchange
  of r12 and r15, the two instruction reorderings and loop padding.

The registry preserves both complete extents. The writer gets no
aligned-byte credit. Default and high-threshold builds yield 2,023
and 8,693 bytes. Two external callee lengths differ at 0x14c3950
(301/354) and 0x1533e80 (328/346). Exact writer code generation, the
remaining state dispatch and whole-node identity stay open.

## Reproduce

On Linux x86-64 use Rust 1.95.0, LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and the offline Cargo cache.
Only independent local programs run. The captured node is read
statically. The synthetic outputs and scratch builds stay under
`work/`.

```sh
p=research/work-items/RE-008-i3926-block-transaction-report
export GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -u "$p/build.py" --repeat --controls
python3 -B tools/run_tests.py tests --only test_block_transaction_report_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

[offline.log](offline.log) records the compiler, replay, controls and
hashes. Use `--write` only to regenerate the recorded comparisons.
The [tests](../../../tests/test_block_transaction_report_115.py) also change
every aligned byte, relocation metadata, observations, branch targets
and exception ranges. Existing configuration warnings in the vendored
chrono and secp256k1 crates remain.
