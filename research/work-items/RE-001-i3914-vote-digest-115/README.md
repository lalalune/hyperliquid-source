# RE-001 #3914 · Exchange-vote digest insertion at 0x2dc4330

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7bcf21c3e81. Static interpretation of ELF records, exclusive FDE ends.
No component, registry or gate changes.

## What changed

The [typed tracker](../RE-001-i3914-exchange-vote-115/typed.py)
confirmed the call at 0x28b1505 in the 0x28b02b0 exchange vote path.
The digest is a 32-byte key with a unit value. The earlier Rust insertion
agreed outside the 11 compiler fields, but the bounds location and three
of the six direct helpers disagreed. [build.py](build.py) reproduces the
three rejected helpers as controls. It then builds the same tracker as
a separate position-independent Rust library with 16 codegen units,
following the [map promotion](../RE-001-node115-foundation-map-promotion/)
probe. A ThinLTO driver retains the library. Both stages use Rust 1.95.0
with optimizations and overflow checks. Only the post-LTO objects are read.

* At 0x23b5550 + 348, the 402-byte control calls driftsort_main directly.
  The 403-byte library instance uses the indirect call through 0x64e5860
  to 0x3700af0 seen in the node.
* At 0x24c06d0 + 41 the same distinction applies to VecDeque::grow.
  The 253-byte control becomes 254 bytes with the call through 0x64e5f38
  to 0x455e1a0.
* The diagnostic at 0x642faf0 now agrees, including the path
  `base/src/l1_map/entry.rs`, line 64, column 17. The probe reuses the
  [entry module's](../RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/entry.rs)
  two existing ring index sites. This is a fitted source position.
  The older probe emitted `base/src/lib.rs`, line 203, column 49.
* The 0x244be40 tree iterator still differs at 958 versus 938 bytes.
  [iter.rs](iter.rs) retains both directions of the same typed iterator
  with the map and deque operations. With three codegen units this
  separate build gives the 938-byte body and both navigation locations.
  In addition to the direct edge from 0x2dc4330 the vector collector
  0x234a110 has five calls to this same iterator.

## Evidence and limits

[records.json](records.json) contains the ET_REL bytes, symbols, fields,
referenced constants and normalized frame records for all three builds.
[verify.py](verify.py) checks full extents, instruction boundaries for all
59 displacements, and the order of destinations read from the pinned ELF.
It checks the function addresses in the relative slots, the dynamic
memcmp import and the target of each direct helper call against its
typed symbol. For nested calls it checks the role and destination.
The three messages and five source locations are compared by content
including the relocated path. The verifier checks the CIE, personality,
CFA, LSDA, type entries and 19 call sites after normalization by
[unwind_compare_115.py](../../../tools/unwind_compare_115.py).

Across builds the seven bodies have **3,732/3,960 raw equal bytes** and
**3,724/3,724 equal outside compiler fields**. Each mask covers only a
four-byte PC32, PLT32 or GOTPCREL displacement with addend -4. Absolute
placement, the final link, deeper callee equivalence and exceptional
execution remain open. Only five helpers match in the tracker build
itself. This does not resolve the exchange caller's 6,201 versus 6,137
bytes or establish a new first-party window.

## Offline replay

Run from the root with the pinned ELF, Rust 1.95.0 and the repository
Python dependencies. No captured program or probe is executed.
The clean builds reproduce [the log](replay.log). The tests also reject
a wrong slot, altered call role, incorrect source line, modified fixed
byte, lost call site and substitution of the tracker iterator.

```sh
d=research/work-items/RE-001-i3914-vote-digest-115
python3 -B "$d/verify.py" --rebuild | cmp - "$d/replay.log"
python3 tools/run_tests.py tests --only tests/test_l1_shared_vote_digest_115.py tests/test_l1_shared_exchange_vote_115.py tests/test_l1_shared_vote_loader_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
