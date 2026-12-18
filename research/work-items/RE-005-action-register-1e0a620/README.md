# RE-005 #3912 · Direct CValidatorAction::Register JSON and MessagePack readers

Component action-wire. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Family B source at 8f5a7bfa81. Static ELF virtual addresses throughout.
Both library instantiations get vendored-crates dependency credit.
No gate change.

## Which input readers match?

[Decoder type names](../RE-001-node115-decoder-type-names/functions.tsv)
identify a three-element variant. The direct call from 0x28c06e0 at
+319 (e8 fc 9d 54 ff) resolves to 0x1e0a620. Only the incoming reference
is used from that out-of-lane caller. This reader is distinct from the
[buffered content readers](../RE-002-node115-deps-wave-deployments/).

| Complete target FDE | Probe | Raw equal | Equal outside relocation operands |
| --- | --- | ---: | ---: |
| [0x1e0a620, 0x1e0b56c) | StrRead | 3565 / 3916 | 3552 / 3552 |
| same | SliceRead | see delta list | 3540 / 3552 |
| [0x1bac420, 0x1bae28a) | ReadRefReader | 7425 / 7786 | 7406 / 7406 |

The two JSON candidates have equal lengths and identical relocation
offsets and kinds. Selection uses the symbol and expectation string.
SliceRead fails at four groups of three fixed bytes, beginning at
+165, +1074, +1219 and +2492. [comparison.json](comparison.json)
stores all differences from [bodies.bin](bodies.bin) and the second
body hash for replay. Only StrRead qualifies for JSON. Its mask comprises
32 PC32, 42 PLT32 and 17 GOTPCREL displacements of four bytes each.
The placed CIE, 84-byte FDE and 205-byte LSDA agree. Together the two readers
have 10990 / 11702 bytes equal raw and all 10958 fixed bytes equal.
Zero raw-equal bodies, two relocation-qualified. No helper or twin credit.

## JSON field and call evidence

Offsets below denote operand starts. +1776 selects 0x643e5d8 in
profile, unjailed, initial_wei order. +3033 and +3062 refer to
0x6422588, the three-element expectation. Reversing the keys,
changing three to two and flipping the first or last unmasked
byte all fail. The reader uses the same destinations in both paths.

| Field | Displacements | Destination | Object versus target |
| --- | --- | --- | --- |
| profile | 892, 1177 | 0x1f68480 | 5579 vs 5739 |
| unjailed | 803, 1426 | 0x1e3e5e0 | 445 fixed bytes match |
| initial_wei | 1003, 2172 | 0x1d772e0 | 341 fixed bytes match |

The object binds the last two readers to bool and u64 visitors.
Missing-field format records mention profile and initial_wei.
Duplicate-field records cover all three names. These paths support
defaulting unjailed. The harness uses Unvalidated for both profile and initial_wei. The outer match does
not identify the node's exact wrapper types or profile defaults.

[offline.log](offline.log) records all call operands. Resolve the
29 in-lane direct sites to object definitions. Ten of twelve distinct
bodies match outside relocations with placed unwind. The other miss
is peek_error at 0x1d75420, 207 vs 102 bytes. GOT and out-of-lane
bindings remain observations. The two Expected vtables lead to
0x5c4f180 and 0x292db30. The latter references the 41-byte variant name.
Method bodies and transitive callees remain open.

The buffered PC32 check previously required every location to end
in src/private/de.rs, blocking verification of direct JSON readers.
[referents.py](../RE-005-action-buffered-2097210/referents.py) now accepts
a suffix anchor with the original default. Use the last src/ here,
discard absolute path prefixes and normalize the object path length.
Four src/de.rs locations agree through line and column. Two src/read.rs
references (+3564 and +3612) share 0x64229e8. They differ at line
597 versus 570, both column 9. Replay requires this mismatch separately.
It checks the other 30 PC32 referents, including five formatter sites.

## MessagePack field and call evidence

The incoming call at 0x286e2f0 +149 selects 0x1bac420. From that
out-of-lane caller only the direct reference is used. The 24-unit
family B build now matches both parents from the same source.
MessagePack has 40 PC32, 37 PLT32 and 18 GOTPCREL fields. Its
placed CIE, 84-byte FDE and 149-byte LSDA agree. The two references
to the expectation are at +3245 and +5698. Three jump tables with
225, 18 and 225 entries start at 0x598198, 0x59851c and 0x598564.
Check all 468 relative targets and reject a truncated table or a
changed last entry. The 24-byte short-read record at 0x641ccb0
contains a 27-byte string reference followed by an error kind.
The buffered comparator used to treat every 24-byte record as a
source location. It now recognizes this specific error descriptor
and checks both the string and the trailing data at all six sites.

The 25 in-lane direct sites resolve to ten distinct helper definitions.
All ten have matching fixed bytes and placed unwind, including the
10364-byte profile reader at 0x1a6c5e0 called at +751 and +2579.
At +3702, the 17-byte adapter at 0x25d5790 uses the 11-byte name
Unvalidated. This supports the initial amount wrapper. The control
changes the amount to a separate u64 newtype, wraps string fields
and adds camel case renaming to the outer enum. It yields a 7668-byte
any_inner instead of 7786. Multiple changes prevent isolating a
single cause. This control is excluded from the registry.

## Reproduce

From the repository root on Linux x86-64 with Python 3 and the
locked family B dependencies. [build.sh](build.sh) uses Rust 1.95.0,
24 codegen units and at most five jobs. It keeps pre-link objects.
No node or visor execution.

```sh
p=research/work-items/RE-005-action-register-1e0a620
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/reg29d
bash "$p/build.sh" work/reg29e
bash "$p/build.sh" work/reg29a control
python3 -B "$p/register.py" --objects work/reg29d --rmp work/reg29a | cmp - "$p/offline.log"
python3 -B "$p/register.py" --objects work/reg29e
python3 -B "$p/register.py"
```

Both clean builds reproduce the stored objects and report. Add
`--write` to the object pass to regenerate and run the stored pass with
`--register` to update the owning shard. Next test which codegen
context reproduces peek_error and the JSON profile reader in the
same build as the parent, and which source revision accounts for the
two read.rs line differences.
