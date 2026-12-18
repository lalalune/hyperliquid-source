# RE-010 #3924 · SpotDeploy admission and limit

Component `action-dispatch`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 783c219106ba7dc1f94fdbee748088b4d5feead3. Static analysis only.
Which checks run after the token guards, and do the two implementations
write the same error payload?

## Observations

The three [optional-string guard](../RE-010-node115-spot-deploy-optional/README.md)
continuations build an argument at RSP+0x30. They pass a null context
for discriminator 2 and clear both input flags. [census.json](census.json)
records caller witnesses, direct target resolution, helper slots, FDEs,
frame inputs, full target bytes, object relocations and controls. Addresses
are ELF virtual addresses. Ends are exclusive.

| Continuation | Call | Context offset | Admission FDE |
|---|---|---|---|
| 0x2c51f20 | 0x2c51fc8 | +0x3a00 | 0x2c4e2c0..0x2c4e548 |
| 0x55c19f0 | 0x55c1a9a | +0x3a00 | 0x55ba3c0..0x55ba64c |
| 0x55c1f80 | 0x55c202a | +0x4570 | 0x55ba3c0..0x55ba64c |

The [ownership table](../RE-001-node115-l1-ownership/members.tsv) reaches
both at depth two from action-dispatch. They also have exchange paths.
The two upper calls share one function. The [registration prefix](../RE-010-node115-dex-disable-precedence/registration-prefix/README.md)
independently witnesses the central skip path in a different caller.

1. The first comparison covers all 20 bytes at input +24. A zero key
   returns tag 0x1a2 with byte 2 at output +24. Otherwise a null pointer
   at input +16 returns 0x190, even when the skip flag at +45 is true.
   A non-null context with skip set returns the same result as a zero key.
2. With +44 clear the function obtains a word from the helper at +0x153,
   passing a 12-byte copy from state +96. A non-success result propagates.
   If input word 0 is present, JA at +0x19c rejects a value above input
   word 1 with tag 0x18e. Equality passes.
3. With +44 set, a nonzero first context byte selects context +8 directly.
   Otherwise the call at +0xaf obtains the word. Both ignore the limit.
4. At +0xfe the shared check receives state +128, a copy of the key,
   context word +48 and the selected word. False gives 0x18f. True gives
   0x1a2 with the selected word at +8, context word at +16 and flag at +24.

On both local errors 0x18e and 0x18f the central path at 0x2c4e466 stores
only the tag and context word. At 0x55ba569 the upper path also stores
the selected word at +8. This accounts for the four-byte length difference.
No value can be inferred for the unwritten central slot.

## Inference and implementation

[admission.rs](admission.rs) models input words 0 and 1 as Option<u64>,
the two flags as bools and the success payload as an optional tuple.
Names such as price and kind describe roles in this probe. The units
and actual types are unknown. The central error uses MaybeUninit for
unwritten storage. No read of that storage is needed. The clock and
state are offset projections. External Rust calls delimit the two
helpers. Only tests substitute doubles.

A private out-of-line guard called through an exported wrapper and a
by-value key comparison in another module preserve the call shape.
The wrapper receives no credit. [bodies.bin](bodies.bin) concatenates
the complete unplaced FUNC sections at offsets 0 and 648. Fresh
compilations agree on bytes, fields, symbol and frame inputs. The two
FDEs match 636/648 and 643/652 raw bytes and all 636 and 640 bytes
outside relocation fields. Neither is raw equal. The CIE and CFA match
including padding. Neither carries a personality or LSDA.

All fields are four-byte GOTPCREL with addend -4. Offsets 0xb1 and
0x155 bind price via 0x64e6ac8 to 0x3be5790 (617 bytes). Offset 0x100
binds check via 0x64e64a0 to 0x3bf4fa0 (378 bytes). The verifier checks
both slots, extents and body hashes. No other relocation, literal or
vtable reference is identified in the two bodies.

## Reproduce and challenge

Linux x86-64, rustc 1.95.0, edition 2021, -O, overflow checks, 16 CGUs,
ThinLTO, saved objects, --emit=obj. The release objects never link or run.
Use --write for archive generation. [offline.log](offline.log) contains
versions, metrics and exact difference offsets.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-deploy-admission
mkdir -p work/i30
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
rustc +1.95.0 --edition 2021 --test "$p/admission.rs" -o work/i30/admit-upper
rustc +1.95.0 --edition 2021 --cfg central --test "$p/admission.rs" -o work/i30/admit-central
work/i30/admit-upper
work/i30/admit-central
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Changing the rejection condition to greater than or equal changes only
offset 412 in each compiled body. The verifier rejects a bit flip at
every target byte, a changed CFA and a swapped build per extent, 1304
cases. Four tests per configuration cover layout, each nonzero byte
position, context precedence, flags, mode, absent and boundary limits,
helper failure and the optional result.

## Gaps

No credit for the full continuations, callees, referenced data or final
linked layout. The reason for the central omission, other callers, source
types, compiler settings and complete component identity remain open.
