# RE-009 · Which success reply does each ABCI result tag write?

Issue #3923, component `abci`. Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
of `artifacts/node/115/hl-node`. Static comparison against the capture.
The only executed tests use independently compiled Rust or Python.

## Result

The two MessagePack writers of the success payload now agree with their entire
#115 function extents outside compiler relocation fields. Both are first-party
instantiations of the derived writer for the 15-variant reply. The allocation
follows the ABCI user-result envelope. All addresses are linked ELF virtual
addresses before load bias, and the ends are exclusive.

| FDE | Incoming call | Instructions | Raw bytes equal | Equal outside RELA | PC32 | PLT32 |
|---|---|---:|---:|---:|---:|---:|
| `0x4d8ead0..0x4d8fcc8` | `0x5922df9` | 1,022 | 4,306 / 4,600 | 4,232 / 4,232 | 19 | 73 |
| `0x4d8fcd0..0x4d907b6` | `0x5922b55` | 618 | 2,440 / 2,790 | 2,366 / 2,366 | 32 | 74 |
| Total | | 1,640 | 6,746 / 7,390 | 6,598 / 6,598 | 51 | 147 |

There are zero raw-equal, two relocation-qualified and zero unmatched bodies
among these two. The shard registers the original unplaced compiler sections.
The only masked bytes are 198 four-byte PC32 and PLT32 operands with addend
−4. The object leaves these zero. Each operand has a separate binding check.
The two table bodies and all other context receive no additional window credit.

Reference checkout `3ec973d625a1aced38545d4d46000651ed099323`.
The [envelope packet](../RE-009-node115-abci-exchange-response-rmp/README.md)
at `333777f1f1bf989ba8f2351df2536deeb79f1669` records the previous payload
extents of 4,557 and 2,761 bytes. This probe adapts the repository's MIT reply
model and [nested field hypotheses](../RE-001-node115-exchange-reply-writers/README.md).
It uses the [variant projections](../RE-017-abci-res-variants-115/README.md)
as leads and checks both dispatchers against the original ELF.

## Evidence

[reply_dispatch.py](reply_dispatch.py) decodes both complete functions and both
calling FDEs. At `0x5922bfe` and `0x59229c0` the callers compare the input
byte with 15. The error case bypasses the payload writer. The success case
passes the enum address in RSI and serializer in RDX, with RDI pointing at
the result storage. The writer uses the input byte to read a signed 32-bit
displacement from `0x914e20` or `0x914e5c`. The base for each displacement is
the beginning of that table. Each compiler table has 15 PC32 records targeting
its own function. At offset `4*i`, subtracting `4*i` from the addend gives
the arm offset from the function start. All 30 agree with #115.

The static control-flow walk follows both successors of conditional branches,
including growth and error paths, and accounts for every instruction. The
owned writer derives a one- or two-field container marker using the mode at
+0x1b, writes a fixstr marker and stores the tag inline. The checker reassembles
each byte from immediate, register and vector stores, including overlapping
stores. The fallible writer checks mode at +0xb and passes one or two to
`0x57ce100` or `0x57ceba0`. Its tags come from read-only literals. Both
use the literal `type` at `0x45a144`. Only the unit tag omits `data`.

| Index | Label | Projection from enum | Vec field VA | Fallible field VA |
|---:|---|---|---|---|
| 0 | order | address +8 | 0x4e0f020 | 0x4e0d3c0 |
| 1 | cancel | address +8 | 0x4e0d8d0 | 0x4e0d4c0 |
| 2 | createVault | address +1 | 0x4e0f970 | 0x4e0dc50 |
| 3 | liquidation | address +8 | 0x4e0eeb0 | 0x4e0c0b0 |
| 4 | twapOrder | address +8 | 0x4e0b870 | 0x4e0c240 |
| 5 | twapCancel | address +8 | 0x4e0d6f0 | 0x4e0fb90 |
| 6 | trailingStop | address +8 | 0x4e0f460 | 0x4e0c7c0 |
| 7 | createSubAccount | address +1 | 0x4e0fa80 | 0x4e0ef70 |
| 8 | token | word +8 | 0x4e0c9c0 | 0x4e0dd90 |
| 9 | spot | word +8 | 0x4e0c9c0 | 0x4e0dd90 |
| 10 | validatorVote | byte +1 | 0x4e0d420 | 0x4e0f0d0 |
| 11 | governanceProposal | address +1 | 0x4e0bee0 | 0x4e0fc50 |
| 12 | setGlobal | address +8 | 0x4e0e2d0 | 0x4e0fbf0 |
| 13 | delayed | address +8 | 0x4e0c590 | 0x4e0c110 |
| 14 | default | none | none | none |

The address pair uses distinct callees even though the two field bodies
in each mode coincide before relocation. The newtype `Address(H160)`
retains the distinction in [the Rust model](probe/src/main.rs).
For validatorVote the observed ABI passes `data` at `0x45a158` in RDX,
length 4 in ECX and the byte in R8D. The model keeps a separate bool-only
writer reachable so that the compiler retains the key and length arguments.
That writer and the out-of-line id field boundary are build choices.
The enum and field names, specific Rust types and original partition into
codegen units remain inferences.

[verify.py](verify.py) reads the ELF header index and actual FDEs, then
checks the incoming calls and the corresponding parent-to-inner relocations.
The CIE bytes, function ranges and FDE call-frame programs including padding
agree. Neither writer has a personality or LSDA. There are no indirect
calls in either function. The only indirect transfer in each is the dispatch
jump. The 147 direct calls resolve to 31 distinct FDE starts. The other 51
operands are 49 literal references and two table references. All code targets are checked
against their concrete compiler symbol and role. The 49 literal references
include repeats. Destination assignments describe the observed placement. An independent
linker layout remains open.

## Implementation and controls

The two clean builds agree on [bodies.bin](bodies.bin), the compiler relocation
and data records, both jump tables, unwind records and the separately archived
caller and helper context. [records.json](records.json) retains the target
hashes, source hashes, all raw difference offsets for equal extents, original
symbols, linked destinations, arm entries and operand sites. [context.bin](context.bin)
holds the unplaced context bodies. The two envelopes, 26 distinct payload field
writers and the reserve helper at `0x5963a10` agree outside their own relocation
fields and have equal unwind records. The comparison stops at those fields.
It does not certify the next level of calls.

Four directly called rmp helpers remain different in this build. Map and array
headers at `0x57ce100` and `0x57ceba0` each have three unmasked differences
at offsets 21, 23 and 24 in 735 bytes. The string writers at `0x57cf5d0`
and `0x57cf860` have source / target extents of 532 / 650 and 1,307 / 1,201
bytes. The separate [rmp placement comparison](../RE-002-node115-rmp-encode-link/README.md)
covers these primitives using other builds. One of the eight Python tests
checks those four archived symbol identities, digests and complete placed
bodies against the same #115 FDEs. No placement credit is transferred.

[controls.bin](controls.bin) preserves the eight compiler sections from four
changes to the real Rust input. Sharing the same address type gives 4,569 and
2,773 bytes. Removing the additional boolean field users gives 4,588 and
2,778. Swapping token and spot changes unmasked instructions in both writers.
Renaming `type` to `kind` preserves both text comparisons, but the independent
literal check detects all 15 wrong references per writer. The dead-code warnings for `Address` and `Other` in the log arise only when
the corresponding control removes their uses. The Python tests also corrupt
the first byte of every instruction, operand metadata and destinations,
all table entries, the paired address bindings, unwind data and archive sizes.

Six [Rust tests](probe/src/tests.rs) use constructed examples of all 15 arms
in compact and named form, including the delayed projection, address widths,
the boolean marker, unsigned and string boundaries, and the outer error case.
A third test-only writer fails after each possible prefix of the named vote
to check error propagation. No claim is made about allocator failure in the
actual node, invalid Rust discriminants, the price or client-ID codecs,
or the provenance and reachable set of native input values.

## Reproduce

Use Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU c++filt 2.42 and
rustc/Cargo 1.95.0 with the locked crates cached. The release profile uses
opt-level 3, overflow checks, 16 codegen units and ThinLTO. Cargo uses one
job, no incremental output, `--locked --offline --target x86_64-unknown-linux-gnu`
and `RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0"`. The probe uses
serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.15 and impl-serde 0.4.0.
Only the independent test harness runs. From repository root, reproduce
[offline.log](offline.log) with the following commands.

```sh
p=research/work-items/RE-009-node115-abci-reply-payload-rmp
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --build
python3 -B -m unittest discover -s tests -p test_abci_reply_payload_rmp_115.py -v
```

Initial evidence generation used `--write` in place of `--build`. No captured
execution, chain activity, authenticated state replay or full-scope gate is
claimed. Next determine which compiler partition reproduces the four rmp
primitives in the same build as the reply dispatchers.
