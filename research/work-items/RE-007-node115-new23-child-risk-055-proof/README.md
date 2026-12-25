# RE-007 #3916 · Which user survives the deficit row drain on #115?

Worker new23-child-risk-055. Linux x86-64 ELF virtual addresses, node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`.
Scope is the full-table path of the account selector at the output of
`src/node115-risk-deficit-rows/rows`. This packet adds the forward projection
in binding.rs, static and Rust checks in verify.py, offline.log and the
relative manifest. No shared source, registry or gate changes.

## Prior boundary and question

RE-007-node115-risk-deficit-rows registers 0x3c6df60 (foundation) and
0x3d9bdf0 (risk). RE-004-account-selector-115 registers the assets caller
and stops at the 136-byte transfer. RE-001-node115-p06-flatmap-drops
identifies cleanup under 0x3dad900. RE-002-i3929-rust-core-p07-drops
already identifies the field ordering at 0x4363500. The older function
owner snapshot lists 0x451e9b0 and 0x3dad900 as unknown. No seed addresses.
A comparison alone cannot tell whether the outer user is injected into
the record. This packet follows both outer representations through the
unregistered forward iterator to the inner record copy.

## Observations

* The verifier reads actual .eh_frame records through the index, checks
  CIE R encoding and bounds, walks normal direct CFG edges in four FDEs
  with Capstone x86-64 and checks the selected instruction sequences.
  The .text E8 scan gives the five incoming sites in offline.log.
  The two selector fields at +457 (map) and +593 (consume) differ in
  4 and 3 bytes respectively from the earlier ELF object. Across the
  selector 21/617 differ, all in six 4-byte relocation fields. The
  direct calls resolve to 0x3c6df60 and 0x451e9b0. No new masks.
* After the map return at rsp+8, the non-overflow path of neg sets
  tag 2. Both inner slots are cleared at iterator +0x48 and +0x68.
  0x451e9d0 copies 0x88 through the memcpy GLOB_DAT. 0x451e9de calls
  0x3dad900, which calls 0x3d66a60 first at 0x3dad91c and again at
  0x3dadad0. The first call writes to rsp+0x60 and subsequent calls
  to rsp+0x20. Both check tag 2 as end of inner output.
* In 0x3d66a60 the outer tag 2 selects a ring. The two ring fetches
  at 0x3d66b0b and 0x3d66d01 scale head by 48 and load only +24,
  +32 and +40 into r13, r15 and rbp. Tree paths call 0x3904b80
  and take the same three registers from base + 8 + index * 24
  (0x3d66b4a and 0x3d66d3e). The signed-minimum capacity is excluded.
  Both compute end = r15 + 48 * rbp. At 0x3d66c60 the iterator stores
  base, cursor, capacity and end at +72/+80/+88/+96. An empty span
  takes the refill path via 0x3d66c8a and 0x3d66ca9.
* Both a new span and an existing cursor advance by 48. For a present
  item the common return at 0x3d66daa copies bytes [0,8), [8,24),
  [24,40) and [40,48) from the inner pointer. The first and subsequent
  vector writes each transfer three 16-byte chunks. In particular the
  20 bytes at +24 come from the inner record, including the last four
  bytes in the final word. For lengths 2 through 20 the returned vector
  goes through 0x4363500 in 48-byte steps before the 0x38ffff0 call.

## Interpretation and test

The forward projection is equivalent here to discarding the outer key
and concatenating each owned Vec<Deficit>. Cross and isolated records
retain their own user, asset tag and signed value. The distinction is
observable in the read addresses even if real producer keys agree.
The model uses the existing rows library with its locked state, indexmap
and rayon dependencies. It links state::am::Deficit and uses Rayon to
collect into rows::L1Map. Compile-time layout assertions and an independent
Rust test cover zero, last ring and first tree sizes, reversed input,
a skipped empty vector, deliberately different inner keys, None and
Some(u64::MAX), and signed minimum. These are synthetic discriminators.
The production scan filters empty vectors. The test exercises the
projection before sorting. The standalone projection object is logged
in hex with its relocation and helper count. It has no standalone
target window.

## Replay from repository root

```sh
p=research/work-items/RE-007-node115-new23-child-risk-055-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" > work/new23-child-risk-055.log
cmp "$p/offline.log" work/new23-child-risk-055.log
```

Use Python 3.11+ with the versions in offline.log. The verifier builds
the exact rows manifest with cargo +1.95.0 build --offline --locked -j2
and compiles binding.rs with rustc +1.95.0 as an optimized ELF object
and as a test. Only the authored test executes. Negative inputs truncate
the iterator before its return and supply the wrong helper body at the
vector entry after authentication. Both must fail CFG or instruction
checks independently of the image hash.

## Limits

The direct scan cannot exclude indirect callers. Forward successful
paths only. Tree navigation internals, reverse iteration, unwind,
long-sort implementation and downstream liquidation decisions remain
outside the proof. A scratch Option-based sort produced a 494-byte
insert_tail versus 377 target bytes. A standalone BTreeSet experiment
also missed the consumer extent (410 versus 300). Neither is retained
as a match. The asset representation is a layout model. The concrete
source type and final set identity remain unproven. Coordinator leads
are 0x3d66a60 (886 B), 0x3dad900 (858 B) and 0x451e9b0 (300 B) for
later full-body reconstruction. No new byte coverage or gate credit.

Baseline checks used make doctor and make verify. Doctor passed.
On 989d665b6b verify stopped at the frame-stream lib.rs digest.
A retry on ad6844e07f timed out in verify_packets. On the tested
7d2f6c337a base the final verify run passed import checks then failed
independently of this packet with the following output.

```
Verified 39 imported files and all pinned source repositories.
python3 tools/verify_packets.py
verify_packets: Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs
make: *** [Makefile:14: verify] Error 1
```
