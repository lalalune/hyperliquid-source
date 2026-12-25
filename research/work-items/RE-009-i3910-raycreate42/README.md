# RE-009 #3910 · Place fifteen checkpoint root visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Storage reaches these ABCI functions through 13 top-level and 18 nested checkpoint
positions. The [caller tables](../RE-009-i3910-rayon41/) come from
`d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`. The 15 [prior rows](previous.json)
are unchanged between the registry base `6c8e49ef0dc774a5656a14251c907e4bd627f446`
and that revision. No new functions, data, or component ownership are proposed.

## Results and scope

[Offline replay](offline.log) compares all 15 complete FDEs and each instruction
field, including 44 PC32, 12 PLT32 and 36 GOTPCREL relocations. Every comparison
uses the recorded Linux artifact digest.

| Candidate | Equal text bytes | Correct fields | Exact bodies |
| --- | ---: | ---: | ---: |
| Original unlinked compiler sections, 368 bytes masked | 2,592 of 2,958 | unplaced | 0 |
| [First hypothesis](initial.bin) | 2,952 of 2,958 | 90 of 92 | 14 |
| [Revised placement](placed.bin) | 2,958 of 2,958 | 92 of 92 | 15 |

Both forecasts were recorded [together](forecast.log) before comparing the measured
function bytes. **Three prior outgoing call sets were visible during exploration.**
A lookup in the earlier nested table exposed calls from `0x22a0fa0`, `0x22a11e0`
and `0x22a1740`. The first and last had an established paired-stream placement.
The initial guess for the middle function was wrong. It is retained as a
retrospectively encoded hypothesis. The correction came after that lookup.
These are reproducible disjoint reconstructions, with no claim of prospective
blind discovery for those three functions. [Comparison](comparison.json) flags
all three, preserves the two misses and records each measured destination.
`--pilot-only` omits the corrected row. `--unexposed` omits all three.

Every compiler frame agrees in range, CFA bytes and CIE. All 15 lack a personality
and LSDA. Placing the compiler lengths, CIE distances, function distances and
CFA data at the observed unwind slots reproduces 624 FDE bytes and one shared
24-byte CIE. These slots serve as address anchors and receive no extra credit.

## Inputs and placement

[Build](build.log) ran on an existing Boat Linux x86-64 container at nice 17,
one CPU. [compile.sh](compile.sh) uses the published independent
[shape](../RE-002-node115-elf-root-shapes/shapes.rs) and
[enum](../RE-002-node115-elf-root-enums/enums.rs) Rust models. Both use Rust
1.95.0, LLVM 22.1.2, ThinLTO, one CGU, opt-level 3 and checked overflow. All
six model tests passed. The isolated compilation inputs contained no target,
caller tables or prior comparison records. [Capture](capture.py) uses the
existing model extractors, then independently checks exact STT_FUNC section
extents, raw relocations, names, and unwind records. The first extraction by
byte identity also found eight other shape symbols. Selection by model name
retains the alternatives in `same_code`. The first objects re-extracted this way
and a new independent build yielded identical [compiler records](compiler.json)
and five equal object hashes ([repeat](repeat.log)).

[forecast.py](forecast.py) overwrites all 2,958 measured bytes before scanning
any text, once with zero and again with `0xcc`. It checks both predicted files
and the complete [placement evidence](forecast.json) for equality under both
fills. No target field bytes are read to populate the compiler sections.
Every compiler field starts at zero and is written as signed little-endian
`destination + addend - (start + offset)`. For GOT calls the destination names
the cell, with its relocated function recorded separately.

The [caller projection](anchors.json) keeps only descriptor-bearing records
and excludes terminal call rows. Slots are checked against actual RELATIVE
entries and receiver layouts. The two exterior root builders `0x2b7f5b0` and
`0x54423c0` load 45 consecutive distinct descriptors each in matching size and
alignment order, representing 59 logical positions on the first stream.
Descriptor positions below are zero-based instruction-order indices.

* For `0x22a0fa0`, `0x22a1740`, `0x22a1970` and `0x22a1cc0`, paired visitors
  with the same fixed compiler bytes supply the two far imports. Five other
  local visitors have one matching opposite-stream import signature each.
  Seventeen unmeasured option bodies agree on the direct zero and one words
  and the u64 methods. Thirty-three item-list peers agree on the static lists
  and two-child group helper. The lists point to the same constants and
  the expected u64 descriptor.
* `0x4513370`, `0x4513970`, `0x45147f0`, `0x4514870` and `0x4514d70` need
  five payload descriptors. A run of 57 consecutive 40-byte descriptors
  from `0x648e5f8` through `0x648eeb8` has 52 single outside LEAs in strictly
  increasing caller order. The five missing positions fit all five receiver
  layouts in that same order. Two share size and alignment 8/8. Order
  distinguishes them. Removing each of the 52 known pairs in turn recovers
  its position using the caller order.
* The 12/4 descriptor supplies the packed-time method role for `0x15d1540`.
  Of two 6-byte jump wrappers with this same tail, one GOT entry loses all
  references, `0x64e12d8`. Its preceding initializer cell also loses all
  references, and the paired wrappers are consecutive 16-byte entries.
* `0x2739190` and `0x2739240` are final nested pairs in slots 57 and 56.
  The two six-item parents and their opposite-stream peers agree in fixed
  bytes and child layouts. Mirrored final options select local `0x22a1de0`
  and `0x22a10c0` by their complete distinct import signatures. Of 160
  two-child allocation candidates only `0x22a0c00` loses all references.
* `0x43086b0` is slot 10 child 0. Child 8 has the adjacent five-item
  visitor, with the same three final 8/8 roles. The two new layout-specific
  descriptors at `0x6484da8` and `0x6484dd0` follow its first-use descriptors.
  The trailing metadata and five-child helper follow the peer. For
  `0x46f4560`, that history and the nearby ordinary and nonzero wrapper
  pairs distinguish a stored word from a receiver-free initializer with a
  nonzero visitor. This agrees with [BucketGuard](../../../src/node115-abci/src/state/state_guards.rs).
  Equal-address method aliases through other GOT cells are real alternatives.
  The selection relies on consistent imports within those wrapper families.

The liveness checks assume retained specialized wrappers and fresh table cells
serve this group. The exterior reference census covers RELATIVE addends and
candidate in-FDE RIP-relative load/LEA, indirect call/jump and E8/E9 encodings.
The overlapping scan can overcount, and absence in it cannot exclude arbitrary
computed pointers. Descriptor order, shared imports and adjacent constructor
families are scoped placement assumptions. Equal layouts alone cannot prove
which Rust business type or monomorphization a compiler chose.

## The two corrected calls at `0x22a11e0`

Slot 26 is `hlp_start_of_day_account_value`. The nearby option `0x22a12f0`
supplied the initial `0x26e6c40 / 0x26e6d40` pair. Both calls miss, at
displacement offsets 84 and 112, three differing bytes apiece. The revised
`0x2600a90 / 0x2600b50` pair is supported by two exterior checks.

1. With all 15 subjects absent, the opposite option `0x4d3f3a0` visits an
   ordinary 8/8 word and an empty status leaf. Of 12 grouped 101-byte bodies
   carrying that combination, one has no exterior caller or RELATIVE entry.
   Its preceding sibling shares the group and leaf roles, and a descriptor
   binds the sibling to the adjacent two-slot initializer.
2. The later [supplement](quantity.py) also erases **every** 101-byte FDE
   before use, 256 further bodies including both siblings. At index 21 the
   opposite option calls `0x5106a40 / 0x5106a90`. A separate paired path
   `[15, 1, 1, 1, 5]` in the same two streams agrees on every sibling layout
   at each step. Three parent bodies fit compiler model 13. Only the mirror
   parent's last descriptor binds that direct initializer. Its opposite
   descriptor identifies the local initializer without either sibling body.

| Stage | Local stream | Other stream |
| --- | --- | --- |
| First builder | `0x2b7f5b0` | `0x54423c0` |
| Receiver 88/8 | `0x2e4b7a0` | `0x5ab1260` |
| Receiver 32/8 | `0x2d53890` | `0x4da26e0` |
| Receiver 32/8 | `0x2d52d50` | `0x4da2aa0` |
| Receiver 104/8 | `0x2e4a810` | `0x5ab0ef0` |
| Child 5 table | `0x6453298` | `0x64bad60` |
| Receiver 8/8 visitor | `0x2600ae0` | `0x5106b40` |
| Two-child initializer | `0x2600a90` | `0x5106a40` |
| Direct visitor | `0x2600b50` | `0x5106a90` |

The constructors allocate 48 bytes, initialize slots at offsets 0 and 24,
and store capacity and length 2. On the other stream the two 164-byte visitors
differ only in call fields, using separate empty initializers with the same
tail. The local stream places its table visitor first. Among eleven adjacent
77/101/101 triples only this one pairs the constructor and first visitor by
descriptor and leaves the second visitor without recorded outside references.
The [supplemental records](quantity.json) retain all eleven triples. After
placement both 101-byte bodies agree on 89 fixed bytes with
[group layout 6](../RE-002-node115-elf-root-visitors/visitors.rs), an 8/8
receiver with children 8/8 and 0/1. Three pairs of unreferenced empty
descriptors have equal observable status and initializer behavior. This
check makes no selection among them and claims no outgoing operands or
coverage for either sibling.

## Reproduction

From the repository root with the pinned artifact and Python dependencies
(Capstone 5.0.7 and pyelftools 0.33 used here), run the following offline.

```sh
p=research/work-items/RE-009-i3910-raycreate42
w=$(mktemp -d)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/forecast.py"
python3 -B "$p/quantity.py"
python3 -B "$p/verify.py" --history --propose "$w/all.json" \
  --pilot-only "$w/pilot.json" --unexposed "$w/unexposed.json"
```

`--history` requires the original commit locally. Without it, the verifier
checks the frozen prior-row digest and the pinned original compiler records.
The optional JSON files preserve the complete previous candidates. The
verifier never writes a shared registry. To repeat compilation from Linux
x86-64 with the above Rust toolchain already available, use the same `p`
and a fresh scratch directory.

```sh
bash "$p/compile.sh" "$w/a"
bash "$p/compile.sh" "$w/b"
cmp "$w/a/compiler.json" "$w/b/compiler.json"
cmp "$w/a/compiler.json" "$p/compiler.json"
```

[Controls](controls.json) preserve 18 structurally wrong proposals that
would pass the old relocation masks. All fail direct comparison. The verifier
also flips one bit in every text and unwind byte and checks all 32 bit
positions of each of the 92 operands, with zero acceptances. The link uses
typed layout models and measured external address anchors. End-to-end
linker layout, calling semantics of dependencies and full Storage equivalence
remain open. All comparisons were static. No captured executable ran.

