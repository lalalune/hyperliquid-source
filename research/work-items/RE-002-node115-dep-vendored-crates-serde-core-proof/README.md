# RE-002 #3929 · serde_core and the private Serde conversion on node #115

Foundation / vendored-crates. Reference and tested parent
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. Linux x86-64 ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can a public Rust build predict all five outstanding references from
`content_unexpected` to its tag tables, without using the instruction operands
to locate the tables? This packet adds the verifier, raw replay and manifest.
No registry, code outside the packet or milestone changes.

## Observations and review candidates

The five existing `node115-rmp-json-w13-<start>` text rows each have differences
at +6..+9. The corresponding `node115-rust-dispatch-<table>` data rows already
match. Use these as replacement text candidates only. The fresh object agrees
with the stored census template including its four zero placeholder bytes.
With LLD placement the comparison goes from 1,270/1,290 to 1,290/1,290 text
bytes. All 440 existing data bytes also agree. No mask or new extent.

| Text start | Table | Direct call sites | Calling FDEs per copy |
|---|---|---:|---:|
| 0x158cc00 | 0x467ea0 | 2 | 2 |
| 0x1704cd0 | 0x47e2a4 | 1 | 1 |
| 0x21dee30 | 0x5e504c | 298 | 298 |
| 0x3b67470 | 0x7ae4d8 | 298 | 264 |
| 0x57ae540 | 0x931abc | 149 | 146 |

Prior work includes RE-001-i11363-w11n45-content-unexpected on the first
copy, RE-005-action-modify-aqav2-214fe50 on the third and
RE-001-value-widen-57ae540-115 on the fifth. The latter's historical lack
of a census label is superseded by the current catalogue. This replay binds
the entire family to one licensed function and both actual public types.
The seed catalogue has no entries.

The verifier checks indexed FDEs against the ELF's .eh_frame CIE backlinks,
PC-relative starts and lengths. Each 258-byte body dispatches through a signed
relative table to 21 straight-line return blocks. Source tags 16 and 17
(None and Some) converge at +19, returning Unexpected::Option. U8 and I8
take different blocks (+156 and +169) with zero and sign extension.
The function makes no calls. The direct E8 scan checks instruction boundaries
by linear disassembly from each containing FDE. These are static references,
without a reachability or indirect-caller census. At 0x1704dfa the registered
ContentRefDeserializer invalid_type calls the second copy. After three moves
the call at 0x1704e08 uses slot 0x64e0900, whose R_X86_64_RELATIVE addend
points to the registered serde_json Error implementation of serde_core
invalid_type at 0x5c54bd0. Helper names rely on peer evidence.

## Source and placement method

RE-002-node115-vendor-inventory and RE-002-build-provenance both record
a null path version. The log confirms all four serde_core path suffixes in
.rodata. The census assigns serde_core, but its symbol names **serde**.
The private converter is in serde/src/private/de.rs and consumes and returns
serde_core types. The verifier checks cached crates against the sibling
RE-002-node115-rmp-serde-json-monomorph-census harness lock, extracts fresh
1.0.229 sources (MIT OR Apache-2.0), runs serde_core's build script and
builds the rlib with std and result. The unchanged function is extracted at
replay time and kept private with inline(never) behind a black_box caller.
An exploratory exported version produced 261 bytes and a relocation at +9,
so it failed the body check. Initial build-script trials lacked TARGET or
OUT_DIR. The replay supplies both. No Cargo graph or captured execution.

For each registered text start S, derive block offsets from the 22 object
R_X86_64_PC32 addends minus their cell offsets. Search aligned .rodata for
a unique base B where B plus each signed cell equals S plus its compiled
block offset. Only then link the two sections with rust-lld. The object
text relocation at +6 has addend -4. LLD resolves it and all table cells
from the two section VAs. No target operand enters the linker script.
The log contains object hex, relocation pairs (offset, addend), linked hex,
FDE coordinates and checks. Swapping U8/U16 in each observed table fails
placement and flipping one bit of each observed LEA fails exact comparison.

## Replay from repository root

Python 3.12, pyelftools and Capstone, rustc +1.95.0 and its bundled LLD,
local Cargo archive cache. Serial rustc, edition 2021, -O, overflow checks
enabled, no LTO. The independent replay does not establish original flags.

```sh
make doctor
make verify
p=research/work-items/RE-002-node115-dep-vendored-crates-serde-core-proof
python3 "$p/verify.py" >work/sc-replay.log
cmp "$p/offline.log" work/sc-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor and initial verify passed (analysis ready, exact rebuild unavailable).
The five matches support compatibility with this source at this boundary.
They cannot distinguish a local fork preserving this behavior, another
release with equivalent code, or the original feature set. No unwind bytes
were rebuilt. Other deserializer paths, private behavior and the original
link graph remain open. Next check the different downstream error consumers
of the two 298-site families. Full suite and integration belong to review.
