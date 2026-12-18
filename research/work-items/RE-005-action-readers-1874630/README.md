# RE-005 #3912 · Which byte readers distinguish a name from a description?

Component action-wire. Static Linux x86-64 node #115, ELF virtual addresses
in artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference e8398345f8 with the [question comparison](../RE-005-action-question-1873b30/)
landed in 236443b995. From the repository root, [build.sh](build.sh)
copies the existing locked RE-010 direct harness and edits its Rust types
only in work/. No node or harness execution.

## Evidence

The eight 114-byte Rust readers have one unlinked body. They also have
eight separate Expected tables with a single pointer at +24. Matching
94 fixed bytes in each reader misses the distinction. The sequence
visitor at 0x1874630..0x1874825 uses 0x24a3d80 at +110 but 0x24a3c40
at +180. Three other visitors agree on the first destination, and two
description changes agree on the second. Both table methods resolve
to 0x24a7db0, which prints “tuple struct UnvalidatedString”. The other
six use 0x25eb470 and “tuple struct Unvalidated”. We check the 32-byte
tables, both 25-byte methods and their literal referents. All offsets
below are decimal displacement offsets from FDE starts.

| Reader | Table | Caller observations | Rust hypothesis |
| --- | --- | --- | --- |
| 0x24a3d80 | 0x64306f0 | 0x1874630 +110, 0x183d9b0 +114, 0x1870ad0 +112, 0x1875de0 +110 | name, coin, code and DEX string |
| 0x24a3c40 | 0x6430850 | 0x1874630 +180, 0x1873cb0 and 0x1873e10 +211 | description string |
| 0x25d5650 | 0x6432350 | 0x183d9b0 +366, 0x1816470 +169 | wrapped MarginTableId |
| 0x25d58d0 | 0x6432390 | 0x1816470 +104, 0x1871460 +106, 0x1876330 +110 | wrapped PerpCoin |
| 0x25d5710 | 0x6432650 | 0x183d9b0 +283, 0x186f8b0 +74 | wrapped decimal |
| 0x25d5850 | 0x6432330 | 0x186f080 and 0x186ff00 +178, 0x1871f10 +186/+239 | wrapped u64 |
| 0x25d50e0 | 0x64325b0 | 0x18700f0 +178, 0x1837730 +87 | separate word count |
| 0x25d5340 | 0x64324d0 | 0x1837730 +204, 0x18702e0 +190, 0x1870d90 +178, 0x1874520 +82 | wrapped NonZeroU64 |

The boolean const parameter separates two string instantiations without
asserting any length limit. The word count uses usize to distinguish it
from u64 on this target. Inner semantics and original generic arguments
remain unknown. The tuple is a direct probe of the two inferred field
types. Its 457-byte body and both reader calls reproduce. No parent of
that tuple is inferred. The [gas auction packet](../RE-010-node115-gossip-gas-auction-change-visit-seq/)
independently observed a nonzero niche at 0x1874520.

The optional fields also split. SetMaxOiPerSecond +171 at 0x1871460
agrees with Option<u64> in 0x180f630 +584/+670 and 0x186b9e0 +383.
ModifyReferrer +190 at 0x1870ad0 agrees with Option<Unvalidated<u64>>
in 0x1870740 and 0x186f980. Vault modification +351 agrees with five
optional DEX names, whereas +465 has no second witness here. The two
optional liquidator parameters at 0x186b9e0 +211/+302 agree with the
optional decimal at 0x1870740 +290. These are caller comparisons only.
The four optional field destinations are outside this lane.

## Implementation and comparison

[readers.py](readers.py) checks 22 complete sequence visitors, eight
reader definitions and two methods against the ELF. For the 17 older
typed callers it also requires the unmodified RE-010 bytes and relocation
records. Four more callers use two literal descriptor checks each. The
tuple has no such descriptor. The extractor groups actual symbols before
removing Rust hashes, with local references scoped to one object. Each
shared relocation uses every other caller of that symbol in the sample
to predict the address, excluding all references in the subject FDE.
These are conditional predictions, including shared targets of identical
reader code. They do not identify a unique link layout.

[objects.json](objects.json) retains unplaced bytes and masks.
[comparison.json](comparison.json) retains all extents, before and after
metrics, residual masks, destinations, target hashes and frame records.
32 relocation-qualified, zero raw-equal and zero unequal extents. Of
13,881 bytes, 12,268 agree raw and all 12,197 outside 421 four-byte
relocations agree. The 25 unique source hashes cover 13,083 bytes.
Shared symbols account for 269 fields. The
[Expected packet](../RE-005-action-expected-180f630/) gives a further
126 predictions. Each of 21 typed visitors shares one compiler table
with the other 20. Require each target peer to identify 0x641ce90,
check size 16 and alignment 8, and require the unique matching string
descriptor within 0x3000 bytes above that table. The 63 descriptor and
63 table references resolve, including the two pairs in the outcome
reader. Substituting a different visitor's descriptor fails for every
one of the 21. The tuple has a different expectation and retains both
masks. The proximity rule is specific to this family.

Diagnostic placement at 395 ELF fields (destination minus field VA minus
four) gives 13,790 equal bytes. Twelve bodies have no remaining masks
after these placements. Flip byte zero and each placed field
separately. All fail. Substituting the description for the name, coin for
margin ID or wrapped for plain count also fails.

Both builds agree on code and masks. Place the CIE distance, PC and
applicable personality and LSDA references before comparing frames.
All 15 LSDAs agree verbatim. The second replay has an extra four trailing
DW_CFA_nop bytes on the 0x24a7db0 FDE, size 24 vs 20 including length.
[offline.log](offline.log) retains both records. Only that padding and
the corresponding length are adjusted for this comparison. The checker
allows the same padding on either formatter, and rechecks the rest.

## Seventh count and Reserve control

[counts.py](counts.py) tests one of those 14 direct calls separately.
The common 150-byte next_element_seed code matches seven whole lane
FDEs outside PLT32 +75, PC32 +140 and GOTPCREL +146. The helper symbol
at SetOutcomeConstants 0x186f980 +764 calls the same visit_u8 symbol
as ModifyReferrer +190 and six earlier count fields at +130, +291,
+399, +506, +620 and +726. Only 0x23434a0..0x2343536 selects their
destination 0x264fdc0. At Reserve 0x186c130 +1023 the same test with
SetMaxOiPerSecond +171 and three earlier fields (+800/+893/+984)
selects 0x233fd10..0x233fda6 via 0x264cf90. No reader body outside
the lane was used.

[Counts and frames](counts.json) keep these two existing dependency
windows separate from the 32 above. They have one source hash, 139/150
raw and 138/138 fixed in each. Predict the overflow location and slot
from 0x1871460 +398/+404 and 0x1870ad0 +632/+638. The two helpers
agree on all bytes after placement. Their CIE and FDE records match
after placement and neither has an LSDA. SetOutcomeConstants now
agrees at 1,052/1,052 bytes after placement. Reserve is only a control,
1,948/2,137 after placing this one field. The other five candidates
remain unassigned here.

## Controls and limits

The control keeps the tuple probe, decimal oracle and split question
types, but collapses the string arguments and retains the old margin,
option and integer fields. Eighteen caller bodies and their masks still
agree, even though one symbol now covers both string readers and the
two margin ID calls use different symbols. The four other callers fail
before placement. EvmEscrowLimits grows to 396 vs 287 bytes and
EnableAndRestart to 407 vs 271. SetEvmBlockDuration and
SetPerpDexDailyPxRange still have 277 and 485 bytes but each differs
at nine fixed offsets, starting at +242 and +359 respectively.

The 26 remaining fields cover two tuple operands, eight vtable
addresses, two formatter literals and 14 direct calls. Checking shared displacements
does not establish GOT contents or transitive callee identity. No new
registration, owner transfer, gate or successful input decoding claim.
Next test the separate +465 optional description at 0x180f630 against
a caller with a second description field.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0, LLVM 22.1.2, ThinLTO,
overflow checks, opt-level 3, 24 units and save-temps. Use fresh paths.
Object hashes and symbol suffixes may vary across builds. Both must
reproduce the archived comparisons.

~~~sh
p=research/work-items/RE-005-action-readers-1874630
rustc +1.95.0 -Vv
python3 -V
sha256sum artifacts/node/115/hl-node
for d in work/readers-first work/readers-second; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/readers.py" --objects "$d/target"
  python3 -B "$p/counts.py" --objects "$d/target"
done
sed -e 's/UnvalidatedString<true>/UnvalidatedString/g' \
    -e '/^v = v.replace(.margin_table_id:/,/^vote.write_text(v)/{ /^vote.write_text(v)/!d; }' \
    "$p/build.sh" >work/readers-control.sh
bash work/readers-control.sh work/readers-control
python3 -B "$p/readers.py" --control work/readers-control/target
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py tests/test_i3912_decoder_layouts.py
make verify catalogue-check
~~~
