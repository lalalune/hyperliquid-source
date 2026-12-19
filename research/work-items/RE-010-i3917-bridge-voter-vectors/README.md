# RE-010 #3917 · How does quorum collect ordinary voter keys?

Bridge, shared rust-alloc dependency. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. The companion [vote steps](../RE-010-i3917-bridge-vote-steps/)
packet supplies the tracker build, negative control and path checks.
Static comparison only. No gate change.

## Evidence

The ordinary key path in the signature quorum at ELF VA 0x3686d90 goes
through 0x451e6e0. Its call at 0x451e72a reaches the wide-row vector.
Both unit-vote checks at 0x36872c0 and 0x3687710 use 0x451d640. Its call
at 0x451d68a reaches the narrow-row vector that remained unmatched in
[quorum voter collection](../RE-005-node115-bridge-request-mutation/quorum-voter-collection/).
The first and subsequent tree fetches reach the same step in each vector.

| Complete FDE, half open | Tree fetch sites | Step | Raw equal | Outside RELA |
|---|---|---|---|---|
| 0x3daacf0..0x3dab038 | 0x3daad4f and 0x3daaf03 | 0x37c5530 | 810/840 | 808/808 |
| 0x3dd9f10..0x3dda220 | 0x3dd9f6f and 0x3dda103 | 0x37c9490 | 755/784 | 752/752 |

## Implementation and comparison

[quorum.rs](quorum.rs) projects references to the keys and then calls
cloned before collecting the sets. The [control](records.json) instead
clones inside the projection. Both projections model the same values.
The control reserves 184 stack bytes and the node reserves 152. The
first control is 840 bytes but differs at 454 positions outside the
eight link fields. The second is 800 bytes. No truncation or padding.
The new variant gives the 152-byte stack reservation in both cases.
These matches constrain the lowering. Original source spelling is unknown.

[collect.py](collect.py) rebuilds the five trackers twice from scratch
and follows the calls in both ELFs. The compiler folds the outer set
collector into quorum. We check both vector symbols and the steps they
call in the same build. [bodies.bin](bodies.bin) contains their unmodified
vector bytes in table order. Sixteen four-byte .rela.text operands are
checked. No operand placement. The other 1560 bytes all agree.

The allocation error, malloc and sized free slots 0x64df498,
0x64df480 and 0x64df4a0 resolve to 0x141e264, 0x6355830 and 0x635de30.
The PLT jump at 0x63f0a50 resolves to _Unwind_Resume via .rela.plt.
The reserve calls share 0x43bd910. Its linked probe is 129 vs 142 bytes.
CIE and FDE programs match after validating the four-byte CIE, PC,
personality and LSDA links. Each decoded LSDA covers three call-site
ranges. The protected ranges at +528..682 and +496..626 include the
second tree fetch and reserve, landing at +802 and +746 respectively.
The replay rejects all 1624 single-byte flips, 16 omitted fields, 32
shifted destinations and both truncations per build.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and
rustc 1.95.0 (59807616e). From repository root with the linked decision
probe's locked offline dependencies, ThinLTO, overflow checks, two
codegen units for the binary and retained relocations. No probe executes.

~~~sh
p=research/work-items/RE-010-i3917-bridge-voter-vectors
mkdir -p work
python3 -B "$p/collect.py" >work/check-vectors.log
cmp work/check-vectors.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

Use --write to regenerate records.json and bodies.bin. Use --register
after replay to update the rust-alloc shard, followed by make catalogue.
The two windows are dependency comparisons. The iterator twins receive
no additional credit. The address-key control at 0x3db3ff0 still differs
in extent (856 vs 840). The set callers, allocator internals, vtables,
global data and integrated bridge denominator remain open. Next isolate
the reserve path through 0x43bd550 and the allocation error branch in
the address-key specialization.

## Reserve in a wider build context

[growth.py](growth.py) tests whether the missing reserve instructions
depend on what other sizes and alignments reach the same RawVec code.
[witness.rs](witness.rs) supplies a second reserve user in the scratch
build. No artificial type is assigned to a node field. The test adds
only a reference to a function that calls Vec::reserve. The aligned
type has a 1025-byte field and a padded size of 1056.

| Probe context | 0x43bd910..0x43bd99e | 0x43bd550..0x43bd639 |
|---|---:|---:|
| Vectors alone in the linked tracker model | 129 bytes | 206 bytes |
| Additional 1025-byte row | 142 bytes | 206 bytes |
| Additional 32-aligned row | 142 bytes | 233 bytes |

In the node the compare with 1025 at reserve +0x2f participates in
selecting the minimum growth. The baseline omits this case. The
comparison against 17 at finish_grow +0x4c participates in selecting the
allocation path. Both conditions survive in the aligned build.
[growth.json](growth.json) preserves the three pairs and the aligned
vector and iterator records. In that one ELF reserve matches 132/142 raw
and 130/130 outside three fields. finish_grow matches 217/233 raw and
217/217 outside four fields. Its GOT slots 0x64df580, 0x64df588,
0x64df590 and 0x64df480 resolve to 0x635a790, 0x635a7a0, 0x63577f0
and 0x6355830 respectively. The two FDEs have matching frame programs
and no LSDA. Both already have dependency coverage.

~~~sh
p=research/work-items/RE-010-i3917-bridge-voter-vectors
python3 -B "$p/growth.py" >work/growth-check.log
cmp work/growth-check.log "$p/growth.log"
~~~

This is a code generation witness. It leaves the four allocator
implementations, the actual source users of large and aligned rows
and the deposit collector unresolved. Next compare the null-return
branch in the address-key collector across inlining contexts.

The generated module table also loses one inferred staking function
(784 bytes). Its inventory cites 0x3dd9f10 from weighted quorum code.
Registration as shared rust-alloc excludes that interval from first-party
totals. No inventory or gate was edited.

## Following quorum into the linked sets and stable sorts

RE-010 #3917, bridge. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison extending the voter vector experiment at def114e978.
ELF virtual addresses below. No new registration or gate change.

[sets.py](sets.py) starts each walk at the linked tracker symbol.
The two calls to quorum in each tracker lead to these set collections.
The unit and deposit callers share one narrow collector in both
images. It is counted once. The two digest collectors have
the same layout but call different vector functions.

| Tracker | Quorum call to set | Set | Vector | Bulk push |
|---|---|---|---|---|
| 0x368acd0 | 0x3686e63 | 0x451e6e0 | 0x3daacf0 | 0x354faf0 |
| 0x368b9d0 | 0x3687391 | 0x451d640 | 0x3dd9f10 | 0x354faf0 |
| 0x368d380 | 0x36877e8 | 0x451d640 | 0x3dd9f10 | 0x354faf0 |
| 0x368d380 | 0x36878e0 | 0x451f3b0 | 0x3db3ff0 | 0x3547170 |

The signature and ordinary digest paths share insertion sort 0x4376e80.
For longer inputs the operand at +370 references slot 0x64e4e18.
That slot points to 0x36e3320, which calls 0x3df8160. The address
path uses 0x436ebb0 and +371 points through 0x64e4e08 to 0x36e2eb0
and then 0x3e4aa90. The address vector now matches at 856 bytes.
All three vectors call 0x43bd910, which calls 0x43bd550.

### Build and controls

The linked probe keeps the cloned projection, the aligned reserve
witness and the separate NoVoter type. It uses 16 codegen units for
the binary and 32 for base. The control uses
the original two projections and omits [context.rs](context.rs).
The three digest set instances are 422 bytes and call driftsort_main
directly. The candidate adds a digest set user to base and factors the
projection into [key_set](project.rs). Both 423-byte digest set
instances use the same GOT slot for driftsort_main.

The build also retains both consuming address iterators from the
[shared quorum probe](../RE-010-node115-l1-shared-quorum-and-get-twins/probe/src/lib.rs).
At 0x36878f3 the normal return from the address membership check
constructs a consuming iterator. The call at 0x3687956 reaches
0x39094e0 and repeats until the tag test at 0x368795b finds zero.
The exceptional return via 0x368797c instead calls 0x3935f50.
The three quorum FDEs at 0x3686d90, 0x36872c0 and 0x3687710 span
554, 529 and 654 bytes. Their complete instruction bytes outside
link fields match. The probe calls a placeholder for the epoch quorum
and the address check is 994 vs 1012 bytes. No claim of behavioral
equivalence follows from these caller comparisons.

The control and candidate both build offline with retained relocations. This
demonstrates one way to get the observed code and supplies no evidence
for the original number of codegen units.

[sets.json](sets.json) retains compiler bytes, offsets, destinations,
raw differences, CFI, LSDA and the three shorter controls. Each of
25 distinct target FDEs matches outside the linked .rela.text fields.
Across 24 layouts the physical bodies agree at 20,780/21,665 raw
positions and 20,729/20,729 outside 234 four-byte fields. Both
links of every field are checked. The CIE and FDE address fields use
the same checks as the vector comparison above. At 0x36e3320 the
compiler FDE is 80 bytes against 76. The comparison checks the lengths
and four additional trailing DW_CFA_nop bytes separately. All other
frame programs and decoded LSDA bytes agree. Each replay rejects
three flips and a truncation per body, and each omitted or redirected
field. [sets.log](sets.log) reports the physical extents and byte counts.

Run from the repository root with the tool versions and locked
dependencies above. Both pairs of builds use fresh directories.

~~~sh
p=research/work-items/RE-010-i3917-bridge-voter-vectors
python3 -B "$p/sets.py" >work/check-sets.log
cmp work/check-sets.log "$p/sets.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

### Recursion and scratch storage

Each drift body references its quicksort slot four times. The two
quicksorts each call themselves through the same slot and call back
directly into their own drift body. Both checks use the destination
already established by the incoming edge. The following six FDEs
are included in the totals above. All six are previously registered
rust-core windows. This experiment links them to the bridge callers
without new coverage credit.

| Key | Slot | Quicksort | Recursive median | Small sort with scratch |
|---|---|---|---|---|
| Digest | 0x64e98a0 | 0x42e26a0 | 0x4361b20 | 0x43b34e0 |
| Address | 0x64e9e48 | 0x42e4a30 | 0x435cfa0 | 0x43893e0 |

The two quicksort error paths reference the same nine bytes at
0x7c95f1 and the same quicksort.rs Locations at 77:31 and 71:23.
The two small sorts have distinct LSDA records. Both call through
0x64dfb58 to 0x1686060 and resume unwinding via 0x63f0a50.
Each pivot has three direct calls back to its own start. Their
displacements already agree raw. A byte-only omission test accepted
a missing self-reference in development. The replay therefore also
requires the exact ordered offsets of all compiler relocations.

The enclosing trackers are path evidence only. This build uses five-byte
tree step adapters. It leaves the iterator and drop helpers, panic
implementations, system imports, allocator implementations, vtable and
global data identity, and the whole bridge denominator outside the
comparison. Next test the address membership check with a separate
codegen partition in this linked build.

## Linked deposit membership and its exceptional return

RE-010 #3917, reference 8601f56194. Static Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The earlier link reproduced the caller but gave a 994-byte member
check. Can the deposit path reach the complete 1,012-byte check from
[member quorum](../RE-011-i3917-bridge-member-quorum/) and still
release its temporary address set on unwind?

Run at the repository root with the same toolchain and locked inputs
as above. The two independent builds use fresh directories. The command
compiles Rust and reads ELF data. It never launches the linked probes.

~~~sh
p=research/work-items/RE-010-i3917-bridge-voter-vectors
python3 -B "$p/electorate.py" >work/linked-electorate.log
cmp work/linked-electorate.log "$p/electorate.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked -j3 --manifest-path research/work-items/RE-011-i3917-bridge-member-quorum/Cargo.toml --target-dir work/member72-tests
cargo +1.95.0 test --offline --locked -j3 --manifest-path src/bridge/Cargo.toml --target-dir work/bridge72-tests
~~~

### Observations

Both decisions in 0x368d380 reach 0x3687710. In that caller the
address set returned by 0x451f3b0 at 0x36878e0 supplies the membership
check at 0x36878ee. The check uses memcmp, both 16-byte conversion
constants and three panic Locations. Its overflow path calls 0x1681da0
via 0x64df520. The exception table sends an unwind from the check to
0x3687974. At 0x368797c the cleanup calls 0x3935f50. Its call at
+0x76 reaches the same 0x39094e0 cursor as the ordinary drain at
0x3687956. An unwind inside the cleanup leads to 0x3687998. An earlier
unwind from the stake check instead leads to 0x3687983.

[electorate.py](electorate.py) moves the existing Share declaration
and function into a three-unit rlib while retaining the 16-unit driver
and the base Address type. The comparison follows actual call operands
from the tracker. [electorate.json](electorate.json) records unmodified
linked bytes, all four-byte RELA fields, both destinations, frame
records, exception tables and control-flow correspondence. The
[offline replay](electorate.log) covers these complete ELF VA ranges.

| FDE, half open | Raw equal | Equal outside RELA | Fields |
|---|---:|---:|---:|
| 0x451f3b0..0x451f559 | 392/425 | 389/389 | 9 |
| 0x3db3ff0..0x3db4348 | 825/856 | 824/824 | 8 |
| 0x41f7c40..0x41f8034 | 976/1012 | 976/976 | 9 |
| 0x3935f50..0x3935fdb | 136/139 | 135/135 | 1 |

All four CIEs and frame programs agree after resolving their pointers.
The member FDE has four additional trailing DW_CFA_nop bytes in the
build (88 versus 84 bytes). All three exception tables agree byte for
byte. The replay rejects flipped bytes, truncations and every missing
or redirected relocation.

### Caller mismatch and interpretation

The original [control](sets.json) matches 0x3687710..0x368799e, with
a direct call into the shorter member function. The new caller has
670 bytes versus 654. It uses a six-byte call through the GOT in place
of the five-byte direct call at +0x1de. A 15-byte alignment NOP starts
at +0x241 before the drain loop. The checker pairs all 185 non-padding
instructions, verifies the 18 branch destinations by instruction index
and resolves all ten calls. It also checks all seven exception ranges,
landing pads and actions against the same correspondence. The longer
frame advances to the first pop at +0x269 instead of +0x259. Separate
controls corrupt an instruction, branch displacement and landing pad.
The caller remains an extent mismatch with no byte credit.

These results support the address membership and cleanup interpretation
across the two links. Original crate boundaries remain unknown. The
tracker, stake check, cursor body, other drops, allocation and panic
implementations, vtables and global data remain outside this comparison.
All four matching ranges overlap prior comparisons. No new registration
or gate change. The next question is whether a local instantiation can
retain the direct call and the full member function in one link.
