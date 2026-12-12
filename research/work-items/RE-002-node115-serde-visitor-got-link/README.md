# RE-002 · Linking Serde visitor defaults through indirect dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) tests whether two functions connected by a
GOT call dispatch to the same visitor type. In MessagePack decoding,
a caller can delegate numeric handling to a separate function while
dispatching byte slices and maps locally. The earlier [direct-edge study](../RE-002-node115-serde-visitor-link/)
could not connect the methods on opposite sides of that call.

One proposal was made for each of 1,209 functions out of the 5,665
unplaced after the [separate helper replay](../RE-002-node115-serde-visitor-peer-link/).
The [complete results](linked-comparison.json) include the code and data
addresses of the witnesses, counts of eligible paths, bindings, source
and placed hashes, and all failed predictions.

| Default method | Exact FDEs | Rejected FDEs |
|---|---:|---:|
| visit_bytes | 816 | 6 |
| visit_map | 342 | 28 |
| visit_newtype_struct | 9 | 0 |
| visit_seq | 4 | 2 |
| visit_borrowed_str | 1 | 0 |
| visit_i8 | 0 | 1 |
| Total | 1,172 | 37 |

The [compiled sections after placement](linked-code.bin) agree at all
139,525 bytes. Originally 117,171 agreed. All 5,860 controls changing
one destination by eight bytes fail. The 37 failed proposals have 66
differing bytes in 4,018 compared bytes. They remain unplaced. The exact
group updates 789 existing default and 383 existing layout records.
No new addresses are added.

## Placement hypothesis

* Decode direct E8/E9 edges on instruction boundaries inside caller FDEs.
  Retain callers having at least two distinct known visitor destinations.
  An indirect call or tail jump must use a RIP-relative aligned slot in
  .got with an R_X86_64_RELATIVE relocation. The destination must be a
  distinct caller in the same index with exactly one visit_bool callee.
* Reserve visit_bool for observations. Never assign its operands using
  the non-boolean method under test. Check the boolean source section,
  Expected table and formatter, forwarding thunk, Unexpected formatter
  slot, unique format string and authenticated error constructor. All
  measured FDEs are excluded as witnesses.
* Require less than one MiB between boolean and non-boolean methods.
  In exploratory runs, cross-unit copies often shared a printable type
  description but used different data addresses, thunks and constructors.
  This is a locality heuristic for this artifact. The development runs
  used this target and included other distance thresholds and rankings.
* For byte slices take the lowest qualifying indirect branch address.
  For other methods prefer a preceding dispatch closest to the visitor
  edge. If none precedes it, use the first following dispatch in relative
  order. The ordering is fixed before consulting the proposed recipient.
  A failed proposal is never retried with a different path. Of the 1,172
  successes, 677 have a single eligible path.
* Compute all five signed displacements from the locked harness source
  offsets, addends and proposed addresses. Only a full unmasked comparison
  with the target FDE accepts an entry. Equality cannot establish unique
  concrete types, an exclusive dependency version or a complete build.

## Offline commands

Run from the repository root using Rust 1.95.0, a populated Cargo cache,
GNU objdump and Python with Capstone 5.0.7. See the linked direct-edge
study for the three locked harnesses. The [Serde license](SERDE-LICENSE-MIT)
is preserved. Neither the node nor the harness programs run.

```sh
p=research/work-items/RE-002-node115-serde-visitor-got-link
python3 -B "$p/rebuild.py" --build-dir work/visitors-build
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
