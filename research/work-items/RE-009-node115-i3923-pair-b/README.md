# RE-009 #3923 pair b · Locus ctr dispatch tables and cleanup ranges

- Component `abci`, Linux x86-64 node #115, `artifacts/node/115/hl-node`
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Starting main `ad09a43daae7968257e53642b9a83bf38569deaf`. The shared checkout
  advanced to `7e3a3e2f96ee21726add273531791fe1555c8eb8` for validation
  (2,363 ABCI windows, 960,175 bytes). The four issue PCs already have
  [inlining-qualified comparisons](../RE-002-node115-pc-field-writers/README.md).
- Question for this static increment — does one Rust build reproduce the four
  nested branch descriptors at Locus child 10, including the method bindings
  that raw file bytes cannot distinguish?

## Evidence

Change types: non-ui

Proof of change: The [table census](../RE-009-node115-abci-vtable-census/tables.tsv)
covers the slots and the [compact reader](../RE-009-i11359-compact-locus-ctr/README.md)
establishes the traversal. Separate [visitors](../RE-002-node115-elf-root-visitors/README.md)
and [constructors](../RE-002-node115-elf-root-constructors/README.md) do not
supply these tables with both compiled methods together. Zero of 33,149
registered data windows intersect the four intervals. The [new probe](ctr.rs)
emits all four 40-byte tables and eight corresponding methods together.
All 160 bytes match raw. All eight dynamic relocations match after placement.

Observed ELF VAs, hexadecimal. Each descriptor has zero drop, alignment
eight, no relocation on the first three words and exactly two method slots.

| Model | Descriptor | Size | Visit +24 | Create +32 | Group | LSDA | Bytes |
|---|---|---:|---|---|---|---|---:|
| Ctr | 64794c0 | 256 | 3d2e000 | 3d251d0 | 41ae850 | 331014 | 99 |
| Activity | 6479650 | 200 | 3b83280 | 3b83200 | 41ad3c0 | 330e00 | 111 |
| Five | 6474178 | 40 | 3b83490 | 3b83430 | 41ad070 | 330da8 | 65 |
| Timed | 64741a0 | 24 | 4306a30 | 41f7be0 | 41ae280 | 330f60 | 31 |

The [capture](../RE-009-node115-locus-context-root-captures/captures.tsv)
at path 0.10 uses Locus +0xa78. In [0x3d2a000,0x3d2a522), 0x3d2a0ea
loads capture pointer +0x50 and 0x3d2a0f6 selects 0x64794c0. LEA at
0x3d2e07c selects Activity. Its visitor selects Five and Timed at
0x3b832d2 and 0x3b83302. The probe checks each nested PC32 against the
actual object section and the address selected by the linked visitor.

The four group LSDAs contain 24 distinct cleanup ranges with nonzero pads.
All start immediately after the indirect +32 constructor call. Each spans
eight bytes ending with the call to 0x41c70d0, action zero. For example
0x41ae31d calls through [r13+0x20], [0x41ae321,0x41ae329) covers the
move and drop, and its pad is 0x41ae3c1. The +24 visitor call at
0x41ae2ea is outside that range. This ties the metadata to replacement
of the old slot. Whether a particular call can throw remains open.

## Implementation and comparison

[verify.py](verify.py) uses the repository ELF readers. It checks full
STT_FUNC extents against #115 FDEs and registered ABCI target hashes.
The ordered object R_X86_64_64 entries at +24/+32 have zero addends.
LLD emits R_X86_64_RELATIVE with zero-filled file slots. For each 24-byte
RELA row the verifier translates the PIE offset by descriptor base and
the addend by compiled symbol identity to the independently checked method
VA, preserving r_info. All 192 placed bytes agree. There is no mask on
descriptor or RELA bytes. A separate build with reversed trait order
still matches 160/160 raw bytes but reverses every binding, rejecting 4/4
tables. One low-bit flip per descriptor and source RELA byte rejects
352/352 mutations. Short and long records reject 8/8.

The 12 supporting code windows reproduce 5,312/5,477 bytes raw, 0/12
whole bodies raw, 12/12 after placement, 0 unmatched. Only 48 four-byte
ET_REL fields (8 PC32, 32 PLT32, 8 GOTPCREL, addend −4) are excluded
from 5,285/5,285 fixed bytes. Re-encoding S−4−P uses the checked destination
or GOT slot. All 564 FDE bytes match after placing the CIE back-reference,
initial PC and four LSDA pointers. The encoded LSDA payloads match 306/306
raw bytes without alignment padding. CIE comparison uses the repository
personality binding at 0x5cad7b0. No new code or unwind coverage counted.

Runtime logs: [validation.log](validation.log) and [records.json](records.json)
retain hashes, unplaced and target bytes, raw difference offsets, relocation
rows, reversed control, half-open extents, FDE bytes and LSDA tuples.
Text fields give offset, kind, addend, symbol, PIE destination and #115
destination. Exception site tuples give relative start, length, relative
pad and action. Coordinates are ELF VAs unless identified as offsets.

## Reproduce

Test results: The fresh replay on `7e3a3e2f96e` passed rustfmt, bytewise
comparison of both builds, the static checks and all negative controls.
It reproduced records.json byte for byte. Repository-wide make targets
are handled by the coordinator. No PR or network checks were performed.

Run from the repository root on Linux x86-64 with installed
rustc 1.95.0, LLVM and LLD 22.1.2, rustfmt, Python 3.14.10 and GNU
binutils 2.47. [run.sh](run.sh) sets the flags, checks the source format,
builds sequentially with one LLVM thread and compares two fresh PIEs
and their crate objects before testing the reversed build. No Cargo
dependencies, network, target or probe execution. No shared file changes.
Only scratch under the named ignored work directory is created on replay.

```sh
p=research/work-items/RE-009-node115-i3923-pair-b
w=work/i3923-pair-b
mkdir -p "$w"
bash "$p/run.sh" >"$w/check.log" 2>&1 && cat "$w/check.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x41ae280 --stop-address=0x41ae3db artifacts/node/115/hl-node
```

## Limits

The Rust layouts model known offsets and the [group algorithm](../RE-002-node115-elf-root-groups/groups.rs).
Field names and original types remain inferred. One codegen unit gave
shorter helpers (1,144/1,312/730/311 bytes in table order). Three units retain the calls to drop the old slot.
Word, Count and Clock use opaque methods. The System allocator provides
the malloc ABI only. GOT slots 0x64df480 and 0x64df498 resolve to
0x6355830 and 0x141e264. The group drop calls bind to 0x41c70d0 and
_Unwind_Resume to PLT 0x63f0a50 as external boundaries. Drop glue, allocator, unwind runtime, leaf methods,
full link layout and state behavior are not proven. The replay pins the
local PIE hashes, which may vary with host linker inputs. No registry,
gate, integrated build or execution claim. Next test whether the same
Activity methods can be emitted through both this capture and the separate
0x6493520 descriptor used by the uac visitor at 0x46a5870.
