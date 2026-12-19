# RE-005 #3912 · Optional duration and Cloid field writers

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire, vendored serde dependency. Source baseline 8601f56194.
Can the two [withdrawn field writers](../RE-010-i3912-serializer-callee-identity/)
be reproduced with the actual child instead of OrderBuilderInfo? Does Order buffer its optional client order ID as a named newtype?

Only the 447-byte Cloid function adds coverage. During integration
c80cb17e9c registered the duration writers as differing-callee copies of
0x2510630 and 0x2510c50. The two earlier projections refer to 0x2d44080
and 0x2d447f0 at +0x29 and +0x31. This packet resolves the actual shared
callee through 0x50bacf0, including the typed nested call. The existing
copy entries are retained and no second windows are claimed for them.

## Evidence for VoteGlobalAction

All addresses are ELF VAs. The [12 call sites](offline.log) are inside
four VoteGlobalAction FDEs. In each, the key pointers resolve to g, v and h
at 0x9247e9, 0x9247d2 and 0x9247d3. Each length is one. These are the
optional duration fields of aaa and HH in
[the model](../../../src/node115-alt-trading-action-serialize/src/vote_global.rs).
The replay walks each caller for direct calls to the selected start and
checks the key instructions. It does not claim the complete caller bodies.

| Caller starts | Complete callee FDE | Raw equal | Equal outside relocations |
| --- | --- | --- | --- |
| 0x53affb0, 0x53bf840 | [0x50b22c0, 0x50b2447) | 359/391 | 355/355 |
| 0x53b7790, 0x53ba900 | [0x50b2620, 0x50b27d5) | 405/437 | 401/401 |

Both functions test the first word of the optional value with a zero
minus word overflow check. Only 0x8000000000000000 takes the None
path, which stages tag 14. The other path calls 0x50bacf0 at 0x50b22e8
or 0x50b2650. On tag 28 the former returns an error word and the latter
copies 24 error bytes to the output. Otherwise a 64-byte allocation holds
the inner Content and tag 15 represents Some. The buffered entry contains
a key slice and Content. At 0x50b23b7 the index is multiplied by five,
then shifted left four. Equal length and capacity trigger growth through
0x64e5f98. The two calling conventions and Rust symbols support the JSON
and MessagePack interpretations respectively.

The compiled calls lead to one Unvalidated serializer. Its 272 bytes
qualify at [0x50bacf0, 0x50bae00), including the inner call to
[0x4fe6680, 0x4fe6771), which also qualifies. The first passes
DecimalString with length 13, then boxes DurationString (14) and
Unvalidated (11). The second copies a nonempty string and uses an empty
pointer value of one on the zero-length path. Removing DurationString
leaves both unlinked field bodies and relocation positions identical
but gives a 155-byte child. This rules out accepting these fields by
the outer match alone. No claim about duration units follows.

## Evidence for Order

In [the previously studied Order writer](../RE-005-asset-wire-content-4ff0e80/)
at 0x51789b0, the test at 0x5178c84 can skip field c. Its present
path loads a pointer to stack +0xc6, then key c at 0x91e532 and
length one. The call at 0x5178ca7 reaches [0x4fee810, 0x4fee9cf).
This writer matches 409/447 bytes raw and 407/407 outside relocations.
It tests the leading byte for one, advances the value pointer by one,
and passes the five-byte name Cloid at 0x924f20 to 0x4fe3da0.
The tag 14 fallback remains in the field writer even though this
caller skips absent values.

That helper spans [0x4fe3da0, 0x4fe3ec9). It clears 34 bytes, passes
buffer length 34, input length 16 and flag zero through 0x64e4d08
to 0x2eabb50. The probe wraps the existing 16-byte fixed hexadecimal
writer from bytes.rs in a derived Cloid newtype. The additional name
is needed for this Content path. No change to the shared Order model
or claim about every serializer. The 20-byte H160 control keeps the
outer body but changes the child from 297 to 295 bytes (42-byte buffer). This helper has an existing exact
copy registration. Only the outer field enters the new totals.

## Implementation and comparison

[main.rs](main.rs) is a partial projection used to instantiate field
methods. HH retains only h. The probe holds the field methods and the
String newtype method by address. [build.sh](build.sh) uses the locked
RE-010 alt-action serializer harness, rustc 1.95.0, ThinLTO, checked
overflow, 13 dependency units and one final unit. A private copy of serde
1.0.229 exposes the Content module, outlines the field method and places
an append operation in serde to keep the growth call indirect, as in
[the S probe](../RE-005-i3912-vote-global-s/). These are sufficient
build conditions. Original crate layout and compiler attributes remain unknown.

Two clean builds produce identical [objects' function bytes](bodies.bin)
and [measurements](census.json). The three field functions have 1,173/1,275 bytes
equal raw, 1,163/1,163 equal outside 28 relocations, zero whole raw matches.
The last 810 bytes in bodies.bin are the three already registered helper
witnesses, excluded from new totals. The replay checks all 60 fields
including these helpers. Masks are the four-byte ELF PLT32, GOTPCREL
and PC32 fields at the recorded offsets, addend -4. Each destination,
literal, dynamic slot and the unwind PLT entry is checked. One flipped
bit at every byte and both one-byte extent changes are rejected.
Decoded CFI rows and the LSDA bytes match for all six functions.

The local grow_one (88 versus 100 bytes) and Content drop (1,005 bytes
with fixed differences) remain different. The replay verifies separate
registered witnesses at 0x43bc0c0 and 0x50f0be0. The external to_hex_raw has a separate
vendor witness at 0x2eabb50. Its local body is outside the driver object scan. The malloc and memcpy
implementations, full exception metadata, final layout and transitive
closure remain open. No vtable operand identified here. No twin,
first-party, helper or gate credit. Next compare the cleanup jump table
of the local Content drop against 0x50f0be0.

## Reproduce

Repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, binutils 2.42 and Cargo 1.95.0. Use fresh build paths.
Only static comparison, no target or probe execution.

```sh
p=research/work-items/RE-005-buffered-fields-50b22c0
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x50b22c0 --stop-address=0x50b2447 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x50b2620 --stop-address=0x50b27d5 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4fee810 --stop-address=0x4fee9cf artifacts/node/115/hl-node
for run in first repeat control; do CARGO_BUILD_JOBS=5 bash "$p/build.sh" buf80$run "$run"; done
python3 -B "$p/census.py" work/buf80first work/buf80repeat work/buf80control >work/fields-replay.log
diff -u "$p/offline.log" work/fields-replay.log
python3 -B tools/byte_window_overlaps.py
```

Use --write for the comparison outputs and --register for the Cloid
fp-action-wire entry via register_census_delta and byte_windows_io.
Follow with make catalogue and make verify catalogue-check.
