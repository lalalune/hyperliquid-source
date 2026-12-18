# RE-004 #3908 · How does RegisterAssetRequest2 serialize its five fields?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 669267a1a0. The [residual ledger](../RE-001-node115-fde-residual-ledger-s3/residual.tsv)
lists FDE 105006 between asset metadata writers. The linked type and
field names support the assets attribution. One qualified window. No
gate change, other copy or helper credit.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e) and the cached dependencies of the
[p02c harness](../RE-004-i3908-p02c-content-serializers/harness/).

```sh
p=research/work-items/RE-004-register-asset-content-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
b=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x50b2cb0 --stop-address=0x50b2cf4 "$b"
objdump -d -Mintel --start-address=0x53a7350 --stop-address=0x53a76a3 "$b"
make verify catalogue-check
```

Recording used `bash "$p/replay.sh" --generate`. Only independent Rust
tests execute. For registration from a clean base after recording use

```sh
PYTHONPATH=$p:tools python3 -B -c 'import runpy;runpy.run_path("research/work-items/RE-004-node115-spot-pair-books/register.py")'
make catalogue
```

[Replay](replay.sh) builds the locked workspace offline, then emits two
independent sets of ThinLTO objects with 16 codegen units, O3, edition 2021
and overflow checks. See [log](offline.log) for hashes and versions,
[census](census.json) for raw target bytes and all operand records,
and [bodies.bin](bodies.bin) for the unplaced Rust section.

## Evidence

Linked ELF VAs. The text file offsets are VA minus 4096. In 0x50b2cb0
the call at 0x50b2cd2 passes R8 as input and stack +88 as output.
It tests tag 28 for failure and copies three error words. The callee
[0x53a7350,0x53a76a3) allocates 400 bytes for five 80-byte entries.
The reference to 0x92503b is the 21-byte name RegisterAssetRequest2.

| Output field | Input offset | Observed path |
| --- | ---: | --- |
| coin | 0 | 0x4fec390 |
| szDecimals | 53 | inline byte, tag 1 |
| oraclePx | 24 | 0x4fed410 |
| marginTableId | 48 | 0x4fecb90 |
| marginMode | 52 | inline variant, tag 18 |

The three field calls compare the return word against 0x8000000000000004.
The variant index selects a pointer from 0x64a8108 and a length from
0x925610. The three RELATIVE addends point to normal, noCross and
strictIsolated in that order. Both inline pushes grow through 0x64e5f98.
On failure the loop at 0x53a75c0 advances by 80 and drops at offset 16.
It releases the allocation when capacity is nonzero.

## Implementation and comparison

[deploy.rs](deploy.rs) and [probe.rs](probe.rs) adapt the MIT p02c
harness and its unvalidated wrappers. The names of the other payloads and
the wrapper types are modeling choices. The test checks all five offsets,
all three variant names and unsigned maxima in named MessagePack, including
the nested representation. It does not exercise the captured code.

The earlier harness alone produced a 1301-byte serializer in a scratch
build. Keeping three generic field methods out of line and exposing their
signatures recovers the call boundaries. Without a second crate using the
same serializers the 851-byte candidate still had direct growth calls
and only 370 raw equal positions. Linking the existing harness supplies
the second user. The growth calls now use GOTPCREL. Body equality alone
also missed the reversed variant order of the initial model. The checker
requires the object strings, lengths and pointer table relocations to
agree with the linked data.

The final section has 742/851 raw equal bytes. All 739 bytes outside
28 four-byte operands agree. [check_content.py](check_content.py) checks
the PC32, PLT32 and GOTPCREL roles, opcode operands, target addresses and
addends before placing S + A - P. It checks all 851 bytes, rejects 851
single-byte changes and 28 destination changes, and rejects the other
masked match at 0x28ddb10 whose first field call targets 0x250fe70.
The CFI program, FDE extent and 76 LSDA bytes agree. CIE personality,
FDE initial PC, CIE and LSDA link displacements are placement specific.

## Limits

The three drop bodies at 0x50f0be0, 0x5b20290 and 0x53dd1b0 agree
outside their own relocation fields. The last has a JSON error type
in its compiled drop symbol despite the larger error payload in this
writer. The drop body alone cannot identify the source error type.
The field wrappers for coin and oraclePx compile to five-byte jumps.
Following the actual PLT32 jumps to SerializeStruct::serialize_field
in the other codegen units yields 413/454 raw at 0x4fec390 and 412/454
at 0x4fed410, each equal outside its own operands. The latter address
was registered with a SerializeStructVariantAsMapValue label and unknown
caller in RE-010-alt-action-serializers. This caller and the matching
SerializeStruct instantiation show why the body alone cannot distinguish
these two generic uses. The third builds to 280 versus 537 bytes.
Their direct locations are
bound here, but helper equivalence and nested relocations remain open.
There is no observed vtable dispatch in the root. Allocator and growth
closure, caller reconstruction, original crate boundaries, personality
implementation and whole ELF remain open. Next isolate the marginTableId field
against the RE-005-i3912-alt-serializers-u10 implementation at 0x4fecb90.
