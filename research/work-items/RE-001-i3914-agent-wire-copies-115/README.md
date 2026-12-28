# RE-001 #3914 · Agent MessagePack writers and buffer layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3fbf9e2bd91. Static ELF reading and offline interpreter only.

## Which layouts produce the same bytes?

| Agent | Buffer | First start | Second start | Bytes | Map flag |
| --- | --- | --- | --- | ---: | --- |
| Main | owned | 0x3be8dd0 | 0x2896630 | 544 | +27 |
| Main | borrowed | 0x3be8ff0 | 0x28964b0 | 369 | +11 |
| Extra | owned | 0x3be94c0 | 0x2896dc0 | 771 | +27 |
| Extra | borrowed | 0x3be97d0 | 0x2896be0 | 474 | +11 |

The owned serializer stores capacity, pointer and length at +0/+8/+16.
The borrowed one holds a pointer to those words at +0. Each MainAgent
function compares the mode byte at instruction +0x2c. Each ExtraAgent
function does so at +0x39. The comparison controls the map or array header.
Changing its immediate from zero to one in interpreter memory changed
the first array header into a map header at all eight entries.

The first 12 bytes of MainAgent hold the optional timestamp, followed
by the address. ExtraAgent has a 24-byte name prefix. The shared Rust
encoder now exposes MainAgent too. It omits the absent expiration in
both modes. A present timestamp precedes the 42-byte address string.
The extra name, when nonempty, precedes both. Existing ExtraAgent
vectors and the original [mutation log](../RE-010-i3914-agent-wire-emulation-115/offline.log)
reproduce unchanged.

[216 cases](vectors.tsv) cover empty and nonempty prefixes, capacity
growth, absent dates, leap seconds, extended years, fractional precision,
UTF-8, NUL, and both sides of the 32, 256 and 65,536 byte name boundaries.
The two output columns surround the exact name payload reconstructed from
the hex pattern and repeat count. The interpreter first compares every
byte and the result tag against the independent model, then saves a
lossless representation of the common result. The Rust test checks fresh
and appended output. [864 traces](execution.tsv) are summarized by entry.
Allocator, byte-copy and reserve hooks use synthetic memory. The borrowed
paths interpret the fallible growth routine through its allocator calls.
Allocation failures and invalid input layouts are outside this comparison.

## Compiler evidence

Two independent [builds](build.sh) reuse the locked MIT harnesses for
[Main](../RE-010-node115-main-agent-serialize-identity/),
[borrowed](../RE-010-node115-agent-serialize-borrowed-identity/) and
[Extra](../RE-001-node115-l1shared-low-extra-agent-map/). Both reproduce
the archived object records. [All eight frames](fields.tsv) match with
3,981 raw bytes equal of 4,316 and all 3,948 outside compiler fields equal.
The 18 previously unrecorded data references resolve to the key and Time
literals. The 16-unit Extra build adds four trailing CFA zero bytes.
Eight units reproduce the target frame. Both borrowed Main compiler
alternatives are retained.

[74 first-hop operands](calls.tsv) include 20 matching references to
two reserve functions. Eleven have fixed differences and 43 have unequal
extents. Emulation exercises node instructions independently of those
compiler discrepancies. No gate or ownership changes.

## Offline reproduction

Run from the repository root with rustc 1.95.0. The integration test
requires the checked-in vectors. Only static replay requires the node.

```sh
p=research/work-items/RE-001-i3914-agent-wire-copies-115
d=$(mktemp -d "$PWD/work/agent-copies.XXXXXX")
bash "$p/build.sh" "$d"
python3 -B "$p/verify.py" "$d" | diff -u "$p/offline.log" -
cargo +1.95.0 test --locked --offline --manifest-path src/l1-shared/Cargo.toml --target-dir "$d/test"
old=research/work-items/RE-010-i3914-agent-wire-emulation-115
python3 -B "$old/verify.py" --check | diff -u "$old/offline.log" -
```

Change type is non-UI. See the [comparison log](offline.log) and the
[Rust test](../../../src/l1-shared/tests/agent_wire_copies_115.rs).

## Complete AgentTracker snapshots

Follow-up to 890fa24b308 for the same #115 digest. Both pretty JSON
entries (0x3be9d50 and 0x4d6f9c0) and both MessagePack entries
(0x2897160 and 0x4d6fce0) serialize all five fields. Even an empty
tracker has five empty sequences. Field names in order are
`user_to_main_agent`, `user_to_extra_agents`, `agent_to_user`,
`address_to_nonce_set` and `user_to_pending_agent_removals`. The
MessagePack map flag also selects the format of the nested agent
records. Each collection still emits ordered pairs in an array.

[The interpreter replay](tracker.py) uses synthetic 72-byte map headers
and the tracker harness's allocator and runtime hooks. It follows
relocated slots and calls into #115 FDEs in the static interpreter.
The [112 visited ranges](tracker-fdes.tsv) cover the writes only.
Each pair of entry points starts with different stack and heap fill
bytes. Input storage is checked for changes after each write.

[Inputs](tracker-input.tsv) vary the populated inner collections and
reverse map over 0, 1, 2, 15 and 16 items. They include out-of-order
owners, empty subcollections, escaped and non-ASCII names, leap seconds,
and a wrapped deque with unsorted values up to u64::MAX. The deque
preserves logical order. Pending removals use address order, breaking
ties by timestamp. These are writer fixtures, including states that
approval rules could reject. The Rust integration test reconstructs
the five maps and checks all [15 byte strings](tracker-output.tsv)
from [30 writes](tracker-paths.tsv).

Direct calls to 0x25e7940 and 0x57ceba0 check [six header lengths](tracker-lengths.tsv)
through u32::MAX without allocating those collections. Replacing each
MessagePack field count at +0x2f or +0x61 with four in interpreter
memory changes only the record header. Rust rejects larger sequence
lengths locally. No equivalence claim for error paths, allocator
failures, approval policy, or complete function coverage.

Run the crate test above and reproduce the [offline log](tracker.log)
from the root with Python 3.14.10.

```sh
p=research/work-items/RE-001-i3914-agent-wire-copies-115
python3 -B "$p/tracker.py" | diff -u "$p/tracker.log" -
```

## Agent writers in the third address range and JSON source locations

Follow-up to e12e25f8ff9. [Thirteen #115 functions](writers.tsv) have
7,153 equal fixed bytes of 7,993 after separating 210 four-byte object
relocations. 7,242 bytes agree before placement. All thirteen have equal
recorded frame descriptions. The [59 data operands](writer-data.tsv)
include 40 strings and 19 source locations. The original inventory had
16 equal, 40 unrecorded within its audit and three more outside the audit
at 0x4d6f4d0. All 59 now compare at their actual destinations. None of
these data comparisons masks filenames, line numbers or columns.

The 709- and 773-byte JSON encoders each use the same three locations in
`serde_json/src/ser.rs` at 664:42, 2022:9 and 2032:9. The 365-byte tracker
at 0x3be9d50 also refers to 2022:9. Its call at +243 reaches 0x3d2b1c0,
which materializes 30 bytes at 0x7bad4b and tail-calls 0x46591c0. That
explains the fifth field name in the tracker snapshots. The library
helper's ownership remains unchanged. The wave5 inputs are layout probes
with stand-in field types. The full snapshot behavior comes from the
separate interpreter replay.

The six-codegen-unit trading-state build reproduces 0x4d6eb40,
0x4d6ecc0, 0x4d6f4d0 and 0x4d6f6c0. The [four traces](writer-execution.tsv)
cover 432 writes including reallocations using the tracker runtime hooks.
Each output agrees with the Rust test's exact vector, including prefix
and long names. Flipping the compared flag immediate changes the initial
record marker from 0x91 to 0x81 in each first case.

The initial comparison stopped at the six JSON references to memcpy.
The existing checker accepted only FF 15 calls through the import slot.
These six use 48 8B 2D to load the same import into rbp at relocation
offset 353 or 422. The checker now recognizes that specific load and
checks the import and slot 0x64df508. Of [151 references](writer-calls.tsv),
100 compare equal at 25 destinations, six load the import and 45 have
different helper extents. The fifth-key helper is among those 45.
No component gate changes.

Run from the root. The optional directory argument repeats the complete
compiler comparison. The JSON probes use cached serde_json 1.0.152
with the original vendor source prefix remapped in the scratch build.
This establishes consistency with those locations only. It does not
identify a unique dependency version. See the [offline log](writers.log).

```sh
p=research/work-items/RE-001-i3914-agent-wire-copies-115
d=$(mktemp -d "$PWD/work/agent-writers.XXXXXX")
bash "$p/writers.sh" "$d"
python3 -B "$p/writers.py" "$d" | diff -u "$p/writers.log" -
python3 -B -m unittest discover -s tests -p test_l1_shared_reader_fields_115.py
```
