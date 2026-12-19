# RE-001 #3906 · Which vote rows promote to a tree on the first entry?

Foundation, Linux x86-64 hl-node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against ea08a19031 with the shared comparator from
[the four map constructors](../RE-001-node115-map-builders-2da6f50/).
The addresses below are ELF VAs. Neither helper nor twin credit is requested.

## Observations

| Half-open extent | .eh_frame FDE | Key | Row width | Raw | Outside fields |
|---|---|---|---:|---:|---:|
| 0x2d9a9f0..0x2d9ab54 | 0x11a0c04 | Unit | 272 | 310/356 | 308/308 |
| 0x2dacaf0..0x2dacd2c | 0x11a33b8 | ValidatorL1VoteAction | 304 | 499/572 | 496/496 |

[wide.py](wide.py) checks ten visitor calls. [offline.log](offline.log)
preserves the sites and bytes. [census.json](census.json) carries the
body hashes, operand records, unwind bytes and helper comparisons.

* The [RawSignatureTracker sequence](../RE-001-node115-round-twap-vote-27ca2b0/)
  and its map sibling are called by 0x2d83530. At 0x27d5857 the
  tuple call leads through 0x1dc94b0 to 0x1f38bd0, then through
  0x2d97000 to the [global vote reader](../RE-001-node115-global-vote-map-27cc670/).
  The outer constructor call at 0x27d5960 reaches 0x2d9a9f0.
  With zero rows it shrinks a deque at 0x2d9aa77. With one it collects
  a tree at 0x2d9aa48. Two through twenty fall through to the duplicate
  tag at 0x2d9aabd. Longer input sorts through 0x64e8150 then fails
  the same way. No unit-key comparison survives.
* The [ValidatorL1VoteTracker readers](../RE-001-node115-vote-tracker-map-28023d0/)
  at 0x1b8fc60 and 0x1ee5cf0 reference the four-field record with at2.
  Their dispatchers 0x19e68f0 and 0x2d60af0 reach the visitors. The
  map at 0x27c65a0 references ValidatorL1VoteAction and calls the
  second constructor at 0x27c690a. The array visitor advances by 304
  with value at +176. The same offsets occur in the duplicate path.
  The key equality call at 0x2dacb4a reaches 0x2e46e50. All seven
  signed switch entries at 0x616624 match the compiled PC32 targets,
  including the shared destination for slots 3 and 4. On unique input
  the test at 0x2dacb9c reserves the deque for empty input only.

## Implementation and controls

[rows.rs](src/rows.rs) combines the MIT [ordered actions](../RE-001-node115-alt-vote-ordering/)
and [L1Map and vote types](../RE-008-alt-order-tuple-decoders/harness/l/src/lib.rs).
EpochVote serves as the layout model for the 128-byte ActionTracker.
Its time, quorum tracker, flag and stakes fields correspond to the
[typed reader](../RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs).
Exact source type spellings and the general promotion threshold remain
inferred. The 272 and 304 byte cases alone cannot fix that threshold.

The third root is a control. VoteGlobalAction plus ValueState also
occupies 304 bytes and emits a 572-byte constructor. It fails at
+151 and +453, where it addresses the value at +240 instead of +176.
The unit constructor also passes a masked comparison at 0x3cc5650
and 0x4db6240. Each fails the same five bindings for tree, shrink,
row drop, vector drop and deque drop. These are existing targets.
This packet counts only two new target extents and makes no claim
that the unit constructor's compiled body hash is new.

Two fresh dependency builds and ThinLTO links give 809/928 raw and
804/804 outside 31 four-byte PLT32 or GOTPCREL fields with addend -4.
Zero raw-identical bodies. Both STT_FUNC lengths, direct destinations,
pointer slots, CIE with personality field, CFI and 136 LSDA bytes
are checked. The combined comparison rejects both one-byte shifts
per body and one bit flipped at each byte. All six direct Rust helpers
for the unit map qualify. Eight of ten distinct helpers qualify for
the action map. Drop 0x230e990 gives 343 versus 332 bytes, and the
stable sort through 0x64e85b0 gives 248 versus 293 at 0x36f7ba0.
Next compare the concrete ActionTracker destructor with that drop.
Recursive closure, final linking and foundation identity remain open.

## Reproduce

Run from the repository root on x86-64 Linux. [build.sh](build.sh)
uses the spot-order Cargo.lock for offline dependencies, rustc 1.95.0
with ten rlib units and four link units. No linked probe or captured
executable runs. Tool versions and input pins appear in offline.log.

```sh
q=research/work-items/RE-001-node115-wide-vote-builders-2d9a9f0
bash "$q/check.sh" >work/wide-replay.log
cmp "$q/offline.log" work/wide-replay.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
for a in 2d9a9f0 2dacaf0 2e46e50; do
  objdump -d -Mintel --start-address=0x$a --stop-address=$((0x$a+572)) artifacts/node/115/hl-node
done
```

## Inner global vote collector at 0x2d9b800

[collector.py](collector.py) follows the other map layer reached from
0x1f38bd0. All five direct calls including 0x27cc87e reach
[0x2d9b800,0x2d9dc82). The 572-byte control above is a miss for
this layer. A separate locked Rust [vote map probe](../RE-001-node115-alt-vote-maps/)
with the ordered VoteGlobalAction and two stand-in maps as its value
emits 9,343 bytes versus 9,346 here. Only 1,034 positions agree raw
in the shorter span. No registry entry for this collector.

The [earlier graph comparison](../RE-001-node115-foundation-vote-collector-cfg/)
targeted a different address. We apply it to this FDE and the signed
tables at 0x615474, 0x615638 and 0x615680. All 137 slots, 68 calls
and their exception actions agree by instruction mapping. The mapping
pairs 1,861 instructions with one forwarding jump on each side.
It exchanges successors at source jne +0x1250 versus target je +0x124b.
[collector.log](collector.log) retains the raw hashes, landing tables,
slot pairs, callee names, mismatches and corruption results. Nine of
26 resolved Rust helpers qualify, including 0x2e46e50 independently
reached from 0x2dacaf0. The other 17 have different lengths. This leaves
block placement, CFI and the concrete global value drop open.

Reproduce with the same pinned Rust toolchain and Python Capstone 5.

```sh
v=research/work-items/RE-001-node115-foundation-vote-collector-cfg
q=research/work-items/RE-001-node115-wide-vote-builders-2d9a9f0
for i in 1 2; do bash "$v/build.sh" "work/vote-graph-$i"; done
python3 "$q/collector.py" work/vote-graph-{1,2} >work/collector.log
cmp "$q/collector.log" work/collector.log
```
