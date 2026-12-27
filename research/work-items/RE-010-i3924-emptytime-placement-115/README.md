# RE-010 #3924 · Empty-context preflight placement

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [earlier packet](../RE-010-i3924-ad23-emptytime/) supplied Rust
compiler metadata and the unplaced 2,805-byte body. This verifier does
not use its target bindings. The tests block both function and file
offset reads of 0x3becda0..0x3bed895 during placement.

## Why these helpers

* The adjacent FDEs 0x3bec320 and 0x3bed8a0 agree on a collection and
  iterator drop pair. The first also gives the user entry and count
  default. The following function reaches a map destructor whose tree
  drop agrees with the pair and whose other branch drops the ring.
* The ring release calls one nested drop twice. Of 127 or_default
  candidates in fp-foundation, only one reaches that drop in two
  direct calls. Likewise just one of 14 BTreeMap::from_iter candidates
  in rust-alloc-p03-row-layouts reaches the ring drop in two calls.
  These are E8 byte-pattern filters. The selected sites are checked
  at fixed offsets. The counts are specific to the shards and do not
  describe a decoded whole-program call graph.
* The primary approval peer at 0x3be8990 supplies three clock slots
  and the date constant. The date fields at +1016, +1023 and +1030
  have one base with addends −4, 4 and 0. The fallback double occurs
  at three addresses. Only one is referenced by ordinary RIP-relative
  MOVSD byte patterns elsewhere in .text. There are 21 such apparent
  references. This heuristic does not establish instruction boundaries.
* Other role assignments come from the timestamp insert at 0x366f430,
  time-key ring search at 0x3ccfa20, action clone caller at 0x3d1d060,
  action release at 0x3c262a0 and delayed-action vector grow at
  0x38aeb70. The delay selector uses its unique registry label.
  Error disposal uses the closest of 12 registered error drop copies
  in fp-action-dispatch. Proximity is a heuristic specific to #115.

The verifier places 28 disjoint four-byte fields using S + A − P,
with GOT addresses referring to slots. All other bytes remain as
compiled. Raw agreement rises from 2,703 to 2,805. This is target-assisted
placement using other functions of the same binary. It does not establish
independent linking, exact callee implementations or gate closure. There
is no new Rust build and neither application is run.

## Replay

From the repository root with the pinned node available as data:

```sh
python3 -B research/work-items/RE-010-i3924-emptytime-placement-115/verify.py
python3 -B tools/run_tests.py tests --only tests/test_emptytime_placement_115.py
```
