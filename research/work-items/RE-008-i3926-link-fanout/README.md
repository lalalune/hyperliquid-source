# RE-008 #3926 · One frame, multiple outgoing links

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Base `5d2ae759a9`. The [consensus inventory](../RE-008-node115-consensus-binary-inventory/inventory.tsv)
assigns probable ownership. Names and private types are inferred.

The [node-state reader](../RE-012-node115-node-state-reads/harness/src/model.rs)
has a seven-word placeholder for the protected links and a placeholder broadcast.
What does the callee do when one link cannot take the message? Does the
second key set select recipients?

## Observations

Both calls at `0x4fc2ad2` and `0x4fc2be2` in `0x4fc2970` pass the table at
`rbx+0x6b0` and the frame in `r15`. The [instruction model](routes.py)
checks those argument setups, both callees' direct edges, slot bindings and FDE
extents before comparing deliveries.

* Broadcast spans `0x57e7b00..0x57e7f1a`. It reads monotonic time once, even
  with an empty table. The ring walks both spans of 40-byte rows. The tree
  uses `0x5133b60`. Each row increments the same strong count at `0x57e7cc0`.
* The other set starts at table offset 32. Searches include matches and
  misses. With six links and set indices 1 and 4 there are ten comparisons.
  With an empty set there are none. Both runs deliver to indices 1, 3 and 5.
* A sender with the low bit set at +0x1e0 is closed. Zero means full. On
  either refusal the new reference is dropped and iteration continues.
  On success the count there falls by two. The queue push at `0x581aab0`
  stores the shared pointer, seconds and nanoseconds, advances the tail and
  publishes the slot. The refusal path leaves the slot empty.
* Addressed send at `0x57e77f0` looks up the link first. A miss releases the
  frame without reading the clock. Sending separately to every key yields the
  same set of recipients as one broadcast in each fixture. Neither path uses
  the second set as an allowlist.

The model follows the actual ring lookup, tree step and queue push instructions.
Only the clock, memcmp and final Arc release are supplied as hooks. It checks
the number and order of address comparisons after the clock read, the queue
fields, the wake word with initial values 0 and 1, strong counts and final
release. The tree fixtures include a two-level tree with 33 links and two
internal keys. The synthetic transmit blocks have space at the tail. No
allocation, real waker, concurrent interleaving or live traffic is modeled.

## Rust comparison

[fanout.rs](fanout.rs) reuses the [addressed sender](../RE-008-node115-traced-link-send/README.md),
its types and the repository's hybrid map. The test uses real bounded Tokio
1.53.1 channels. It checks the table layout, accepted indices, queued filler
preservation, pointer identity, reference count before and after draining,
and a common timestamp between the start and end of the call. It compares
observable queue behavior. Absolute clock values, internal wake words and
the relative timing of individual queue writes are outside this Rust check.

[cases.tsv](cases.tsv) contains 26 broadcasts, 138 addressed hits and 26
misses. The columns are storage form, semaphore words (one digit per link),
whether the second set is populated, destination (`*` for all), and delivered
indices. Indices start at zero. A dash denotes an empty list.
[routes.log](routes.log) records the broadcasts and six in-memory instruction
changes. [rust.log](rust.log) records the passing Rust test and three expected
failures for filtering by the set, stopping after a refusal and copying the
payload. The log starts at the test runner output, omitting build paths.

## Identity remains open

Two fresh [object builds](measure.py) gave identical [comparison output](comparison.log).
Both used the existing ThinLTO app harness, four codegen units, overflow checks,
v0 names and LLVM inline threshold 150. The probe retains the addressed and
unbounded send consumers and derives Clone for the message. It compiles
objects only. It reads the target after compilation.

The original direct-literal object is **1,044 bytes versus 1,050**. The common span differs at 250
offsets, 221 outside ten four-byte object relocation fields. The first such
difference is at +0x16. The cleanup at +0x3e8 lacks a separate panic call.
The unwind ranges differ. The default measurement retains this result.

Putting the same initializer in the inlined `timed` constructor reproduces
the missing cleanup call. Two fresh builds gave the same 1,050-byte object,
matching parsed unwind records and all seven exception sites. The
[unwind comparison](../RE-002-i11364-unwind-sweep-link-fanout/README.md)
checks the full body and records 188 remaining fixed differences in the
first 296 bytes. No operand placement, code-window credit or gate change.
The Python suite runs the Rust channel test with the constructor and
requires the named test to pass, in addition to checking the model replay.

## Offline reproduction

From the repository root on Linux x86-64 with rustc 1.95.0 and Python 3.12,
using the pinned capture as read-only data, run

```sh
set -eu
p=research/work-items/RE-008-i3926-link-fanout
export CARGO_NET_OFFLINE=true
sha256sum -c "$p/MANIFEST.sha256"
python3 -B "$p/routes.py" | diff -u "$p/routes.log" -
sh "$p/controls.sh"
python3 -B "$p/measure.py" | diff -u "$p/comparison.log" -
u=research/work-items/RE-002-i11364-unwind-sweep-link-fanout
python3 -B "$u/verify.py" --rebuild | diff -u "$u/offline.log" -
python3 -B tests/test_link_fanout_115.py
```

The scripts keep isolated build directories under `work/`. The only Rust
code run by the tests is the synthetic channel harness. The node is never run.
