# RE-001 #3914 · Which collection supplies each side of 0x36931e0?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
l1-shared investigation at `3a2ab957b183a2955a8848616ff36a956d078d9c`.
Independent MIT Rust probe. ELF VAs, exclusive ends, .text file offset VA minus
0x1000. The tag-3-net packet (RE-001-i3914-l1-shared-ownership-tag3-net)
supplied ordered matches to its reducer. This evidence addresses how matches
are selected. It leaves the reducer and valuation outside the probe.

## Observations

FDE 0xe003d4 covers [0x36931e0,0x3693566). The two inputs independently
select a tree when their first qword equals 1<<63 (negation overflow at
0x3693206 for RSI, explicit compare at 0x3693368 for saved RDI).

* RSI drives iteration. At 0x3693237–0x3693287 the ring path splits at
  capacity, scaling by 184. When the first interval empties, 0x36932fa
  exchanges the intervals and checks exhaustion again. 0x3693320 advances
  by 184 and forms the value pointer at row+8. The tree path instead calls
  0x37ccd60 at 0x3693345. At 0x37ccf31 the return pair is node+0x798+8*i
  and node+176*i. In both paths null RAX terminates, otherwise [RAX] is
  copied to rsp+0x78 and RBP holds the iterated value.
* Saved RDI drives lookup. The tree count is u16 at +0x1c2. Starting RSI
  at -1 makes the first key +0x168 despite the +0x170 displacement.
  Unsigned greater advances, equal selects node+32*i (R8 has already
  decremented once for this comparison), less or exhaustion descends
  via +0x1c8+8*i if height permits. Both leaf misses return to 0x36932e0.
  The ring calls 0x455b7b0 at 0x3693408 with the copied key. Both search
  halves compare qwords at stride 40. AL bit zero set or RDX >= length
  skips. Otherwise add head to RDX, subtract capacity once if needed and
  select base+40*index+8. See the raw comparison in offline.log.
* 0x3693447–0x3693489 passes lookup value first, iterated value second,
  saved RDX, copied-key address and saved RCX to 0x4215360. See also
  RE-004-node115-bole-pair-values for the consumer. The two later indirect
  calls are outside this collection question.

## Inference and limits

For valid sorted unique keys the loop visits the intersection in RSI order.
Either representation can appear on either side. A u64 key with opaque
32-byte lookup and 176-byte iterated payloads explains both strides and
both tree layouts. The catalogue already attributes 0x37ccd60 and
0x455b7b0 to foundation / rust-alloc (w20-sysroot-mono and foundation-map-search).
Those helper identities establish no first-party owner for this caller.
The l1-shared inventory's undecided ruling remains open. Original Rust
types, padding, ordering invariants and realizability of all four combinations
are unproven. Next check the two collection constructors for sorted insertion.

## Offline replay

From repository root with Python 3.12.14, Capstone 5.0.7, pyelftools 0.33,
rustup and installed rustc 1.95.0 (59807616e), Linux x86-64 std target.
Tested on macOS arm64. Only temporary object files and source copies are
created. No linking, Cargo, target execution or network required.

```sh
p=research/work-items/RE-001-i3914-115-36931e0
python3 -I "$p/replay.py" | diff -u "$p/offline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Replay reads the three FDE records directly, then builds probe.rs with
`rustup run 1.95.0 rustc --crate-type=lib --target=x86_64-unknown-linux-gnu --emit=obj -Copt-level=3 probe.rs`
and repeats at level 2 twice. The first Python environment lacked Capstone,
resolved by selecting the installed Python with both imports. Exploratory
tuple/sum scaffolds were discarded (initial join 1253 bytes at level 3, then 1396 with explicit helper boundaries and 1398 with x86-64-v3, 702 at level 2). The final
probe uses an opaque visitor for state threading only. Its ABI is synthetic.
Full join sizes 1396 and 702 both differ from 902. Level 3 contains one
of six selected runs, level 2 contains all six at checked instruction
boundaries with no masks. The 28 non-padding instructions from 0x369337a
to 0x36933f7 agree with join+0x1db..+0x257 after mapping branch destinations
as listed in replay.py. This separate comparison ignores nops and branch
encoding widths. The six runs were selected after inspection. No aligned
whole-function metric, window or gate credit. Both helper rebuilds differ
in size, relocations remain unplaced, and unwind, diagnostic, data and
whole-ELF identity are open. Three separately compiled controls change
176 to 168, 32 to 40 or unsigned to signed keys. Each loses its designated
run. These are static layout checks only.
