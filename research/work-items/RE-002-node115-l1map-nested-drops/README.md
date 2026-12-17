# RE-002 · Nested map destruction behind L1Map

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [recursive insertion comparison](../RE-002-node115-l1map-recursion/README.md)
identified 14 paths that drop a value on its own or after a 20-byte
key. Can the same Rust layout account for both these calls and the
outer caller's copy of the value destructor?

## Observations

Each path has three edges into matching cleanup code. The 42 edges
reach 40 distinct functions because two caller pairs share
`0x51ba0c0` and `0x51b9ea0`. All 40 match in full (7,705 bytes).
The same six layouts yield the following wider comparison of complete
.text FDEs. This is a search for compiler output with a shared layout.
Only the original paths have the specific caller evidence above.

| Rust drop glue | FDEs | Equal before placement | Equal after placement |
| --- | ---: | ---: | ---: |
| Value | 276 | 42,702 | 44,952 |
| Tuple with map at +24 | 81 | 14,010 | 14,894 |
| Callback pair, slice, iterator and unwind guard | 22 | 3,155 | 3,412 |
| Total | 379 | 59,867 | 63,258 |

Relative to `9126dc9b2`, 230 new dependency intervals cover 39,715
bytes. For 45 existing intervals covering 7,343 bytes the compiler
bytes before placement agree with the original Wave 20 archive.
The registry retains those earlier candidates and replaces the 90
masked fields with predictions. Another 104 intervals were already
exact and receive no additional credit. The 17 iterator witnesses
(15,946 bytes) are also existing matches.

## Layout and placement

1. [The probe](probe.rs) uses the active Rust L1Map, the locked
   jemallocator and Rust 1.95.0. The five plain element strides are
   16, 32, 48, 96 and 112 bytes. For example, `0x1c56670` multiplies
   capacity by 96 and calls `0x2442070`. The tuple at `0x1c57060` reads
   the same fields shifted by 24 bytes and calls the same iterator.
   These layouts do not establish the original type names.
2. The remaining deque arm walks 88-byte elements. Its slice helper
   at `0x24abca0` calls through table offset +32 with a pointer to
   element +24 and the words at +8 and +16. If the word at +40 is zero
   it also releases the second payload. The iterator at `0x2483990`
   addresses separate 40- and 48-byte arrays. The probe models these
   offsets and unwind behavior with two safe Rust drop implementations.
   The actual callbacks, application types and table ownership remain
   open. No callback is executed.
3. Taking just the address of the standalone callback map drop alongside
   its tuple produced a 9-byte forwarding function for the tuple.
   Retaining the actual vacant insert path instead emits both full
   functions (297 and 298 bytes). Duplicate compiler definitions must
   agree on all instructions, relocations and unwind programs.
4. [The replay](rebuild.py) follows the six pairs of map definitions
   through their object references. For each of 22 symbols, compare
   every .text FDE of the same size, omitting only the four-byte
   compiler relocation fields during candidate discovery. The 564
   candidates each match exactly one definition in this set. Match
   `dying_next` using the two source locations per specialization from
   the [independent witnesses](../RE-002-node115-wave20-mono-link/README.md).
   Check the path, line, column, target pointers and source digest.
   Resolve allocator and panic slots through the GOT and
   `_Unwind_Resume` through its PLT import.
5. Predict a direct child by the closest matching definition of the
   referenced symbol. The three copies of the callback iterator and
   the three copies of the slice function also have a common order.
   Selecting the slice independently by distance failed at
   `0x34a46b0`, `0x34a6460`, `0x4c2a900` and `0x4c2c520`.
   [The report](comparison.json) preserves those four initial trials.
   Using the iterator's rank for both arms predicts all 23 wrappers.
   This rule was inferred from this sample. The other 19 wrappers
   agree under either rule.
6. Encode each displacement as destination minus four minus the field
   address. The 379 accepted comparisons have **no masks**. They cover
   489 PLT32 fields, 431 GOTPCREL fields, all CFI programs and 45
   exact exception tables. The report distinguishes raw FDE/CIE records,
   their address fields and personality bindings. Changing each destination
   by one byte, changing the first opcode or shifting the start fails.

The [unlinked](unlinked.bin) and [placed](placed.bin) compiler archives
also retain the 168 failed predictions (27,048 bytes). Their common
instructions alone could not identify the iterator specialization.
They receive no credit from this replay. A failure here does not
invalidate a match from a different source definition. The nine
ambiguous tuple call sites in the original recursion comparison stay
unresolved. Identical drop bodies cannot distinguish two copies of the
same callee. These are Rust core dependency results. No component gate
changes.

## Offline replay

Use Python 3.14 with Capstone 5.0.7, Rust 1.95.0 for x86_64-unknown-linux-gnu
and the cached locked crates from the lock-name comparison. Use a fresh
output directory. [The replay log](replay.txt) records the clean build.
No captured or generated executable is run.

```sh
p=research/work-items/RE-002-node115-l1map-nested-drops
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" work/nested-drops-replay
python3 -B -m pytest -q tests/test_first_party_byte_census_115.py -k nested_map
```

## Wave 20 verification

The first registry run failed two Wave 20 checks. The placement list
still stopped at 3,274 earlier entries. Its replay rejected the new
source bindings with `registered Wave-20 windows differ from the merge
plan`. The original merge excludes records with no remaining relocation
fields from additional placement. The added packet entry supplies the 45
remaining matching Wave 20 rows to that same replay, checking the old
compiler digest, new archive digest and the target bytes. The prior
source and relocation records remain available. The [original
plan](../RE-001-node115-wave20-consolidation/records.json) and its
8,489 included and 839 skipped windows are unchanged.
