# RE-001 #11358 · Place bulk append and distinguish seven cold edges

Foundation / node runtime. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 43ab91d79a5ad76f23485bcec423dcaae60095d4. ELF VAs.

## Evidence

Proof of change: RE-002-node115-btree-row-maps recorded a qualified
seed-201 append comparison. This replay places the complete 3308-byte
1cde9f0..1cdf6dc FDE and follows seven failure branches into the LSDA.
See trace.txt for raw call fields, cold instructions, pads and FDE hash.

* Null 944-byte allocations at 1cdef15 and 1cdef9e lead to distinct
  error sites with UD2 pads. Null 848-byte allocation at 1cdef6a
  instead has a pad passing rsp+128 to 1c5e2e0. Index >=11 at
  1cdf012 selects the capacity assertion and a different pad passing
  rsp+48 to that same helper. Both then pass rsp+240 to 1c58ed0
  and resume if these calls return. These are argument observations.
  Neither establishes that both stack locations hold live values.
* Height increment wrapping to zero at 1cdef38 reaches unwrap_failed.
  Its pad releases r15 with size 944 before UD2. Repair guards at
  1cdf1f7 (zero length) and 1cdf234 (left shorter than 5-right)
  panic without local pads. Reachability on valid input is unresolved.

## Implementation and comparison

Use pyelftools 0.33 and the existing Rust first-s201/second-s201 record
0, bodies.bin and census.json from RE-002-node115-btree-row-maps.
Compiler provenance and build flags remain there. No new compilation.
Source and target digests checked. Raw 3158/3308 before placement,
3308/3308 after S+A-P on all 39 distinct four-byte fields, no masks.
Direct destinations are retrospective bindings including the sibling
displaced-suffix helpers. Resolve GOT slots from relative relocations or
dynamic imports and check the resume PLT stub. Text and Location
candidates use this ELF's read-only and relro offsets respectively.
Addresses for repeated content are explicitly selected from known
target placements. All 61 alternative content matches enumerated here
fail placement. Each of 39 one-bit field mutations passes a field mask
and fails raw equality.

## Limits

No independent linker prediction, transitive equivalence, linked
unwind reproduction or new byte credit. Annotate existing
node115-btree-row-maps-1cde9f0. Next establish live stack fields
at the two distinct calls into 1c5e2e0 on cold edges.

Base make verify stopped on the RE-014-u64-key-hash-115 manifest
resolving tools/byte_progress.py inside that packet (9746def3
instead of a44a9933). Catalogue check reported stale byte-coverage.json.
Both outside this change.

## Reproduce

Change types: non-ui

Test results: From repository root, Linux x86-64 Python 3.12.3
with assertions and Capstone 5.0.7 Intel. Static analysis only.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-append-placement
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt includes raw offline observations and controls.
No node execution, container, whole-ELF or acceptance gate claim.
