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
