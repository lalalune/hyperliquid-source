# RE-012 #3927 | Does compiled NodeError formatting reproduce its data?

Component `node-runtime`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Started at `7e3a3e2f96ee21726add273531791fe1555c8eb8`. The shared checkout advanced to
`e66749bc19166b3e5412517ffb857d91c98f686a` (709 registered implementation windows).
The probe sources and ELF reader were unchanged. Final comparison and overlap checks use that second revision.

## Evidence

Change types: non-ui

Proof of change: The [earlier table comparison](../RE-012-node115-node-runtime-jump-tables/README.md)
found none of these three bodies in its wire.rs object. The [relocation study](../RE-012-i3927-node-runtime-relocations-wave2/README.md)
located tables by candidate instruction boundaries and predicted packed messages. Rebuilding the original
[Debug](../RE-005-node115-transport-runtime-logic-byte-matches/verify.py) and
[Display](../RE-005-node115-transport-runtime-logic-wave2-byte-matches/verify.py) probes
now gives **66/66 compiler-generated dispatch cells and 67 distinct literal or format objects**
equal to the image after two source wording corrections. The uncorrected Display object fails both
template checks even though its entire unlinked code and relocation rows equal the corrected version.

Test results: Two clean serial builds per probe yielded identical selected post-ThinLTO objects.
The verifier checks all 73 data references, including 43 still masked in the current registry.
All 1,603 controls rejected. The coordinator handles repository-wide checks.

Runtime logs: [Offline validation](validation.log), [raw records](records.json),
[unlinked data](unlinked.bin) and [placed data](placed.bin). Neither the node nor the probes ran.
No registry, source crate or gate change.

## Observations

Addresses are ELF VAs with exclusive ends. For these ranges file offsets equal VAs in
`.rodata` and `.eh_frame`, and VA minus 0x1000 in `.text`. The table references are RIP-relative
LEAs into RCX followed by a signed dword load at scale 4, addition of RCX and an indirect jump.

| Complete function | FDE record | Table LEA | Table | Raw equal text bytes, registry → local placement | Remaining fields |
|---|---|---|---|---:|---:|
| Debug 0x564a710..0x564ad5a | 0xf8b630 | 0x564a731 | 0x9287d4 | 1477 → 1555 / 1610 | 17 |
| Display 0x564ad60..0x564b1f9 | 0xf8b680 | 0x564ad77 | 0x92882c | 1131 → 1131 / 1177 | 12 |
| Debug 0x5a8a880..0x5a8aeca | 0xfc4f94 | 0x5a8a8a1 | 0x939be8 | 1492 → 1580 / 1610 | 10 |

**Data comparison** covers 1,173/1,437 equal bytes before placement and 1,437/1,437 after,
without data masks. Each of three 88-byte tables has 22 PC32 cells. The 21 non-pooled Debug
sections concatenate in compiler section order into a 280-byte run at both 0x92a93c and 0x93bb96.
Three pooled names total 40 bytes and are counted once across the two users. Display has one
210-byte run of ten plain messages at 0x92aa54 and twelve separately pooled templates totaling 363 bytes.

The [inventory](../RE-012-node115-node-runtime-data-inventory/data-inventory.tsv) marks all 70 starts
open. Its extents account for **1,430 bytes** (69 exclusive objects, 1,427 bytes, plus shared
`fln` at 0x92aa3f). Two printable leading length bytes `23` hex start 36-byte inventory spans.
The actual compiler symbols include another two bytes `c0 00` at the end of the template starting
0x43f583 and five bytes `c0 01 2d c0 00` for 0x4450c1. These seven bytes are separate from
inventory credit. No compared interval overlaps the current data catalogue.

| Display arm | LEA → data | Original probe | Corrected probe |
|---|---|---|---|
| 4 at 0x564ae73 | 0x564aeb1 → 0x4450c1 | `Could not query client blocks for rounds {}-{}` | `Could not query client block range {}-{}` |
| 12 at 0x564aec8 | 0x564af06 → 0x43d210 | `L1 hash height mismatch computed={} quorum={}` | `L1 hash height mismatch: state={} quorum={}` |

Neither original packed byte sequence occurs anywhere in target `.rodata`. Both corrections use
the wording in [error.rs](../../../src/node-runtime/src/error.rs). Only the scratch Display source
changes. The negative builds and the prior table study retain their original results.

## Method and controls

[build.py](build.py) reads pinned MIT Rust strings from the two RE-005 scripts via AST.
Direct rustc, no Cargo graph or lockfile. Rust 1.95.0, edition 2021, opt-level 3, overflow checks,
embedded bitcode in local rlibs, ThinLTO, 16 codegen units, saved temporaries, default linker.
One build job pinned to one CPU. The comparison uses the relocatable objects before final link.

[verify.py](verify.py) reuses the pinned [ET_REL reader](../RE-007-alt-serde-visitor-links/extract.py).
It authenticates the image, resolves unique header entries and checks zR CIE encoding, FDE PC and
range against complete STT_FUNC sections and the first-party registry. For code qualification only,
zero the four bytes at each actual PC32, PLT32 or GOTPCREL field with addend −4. No opcode masks.
Local placement starts from the checked registry source and changes only the data fields.
The 39 remaining offsets are retained per window. All other code bytes agree.

The table search uses the complete compiler vector of arm offsets in aligned target `.rodata`.
For a relocation at byte offset i with addend A against the owning text section F, the cell
is signed little-endian F + A − (table + i). Each table has one placement. GNU objdump
checks every arm start. Pooled symbols use compiler sizes and unique byte matches. The two
identical Debug runs are assigned in ascending function and data order. This ordering is a
hypothesis tested against every native LEA. No target text operand supplies a predicted address.
The verifier compares the predicted PC32 displacements and the disassembler destinations.

Controls flip bit zero in each of 1,437 data bytes, shift each of 73 LEAs by four, exchange 21
equal-content Debug destinations, alter each of 66 cell addends and truncate or shift each table.
The verifier also requires the two original template failures.

In records.json, RELA rows give offset, type, symbol index and addend. Xrefs give displacement
offset, LEA VA, instruction hex, input section index, section offset, predicted VA, length and
whether previously residual. Object rows give VA, offset in both binary files, complete length,
inventory length and scope. Both binaries use increasing VA order with no gaps between entries.

## Reproduce

From the repository root on Linux x86-64 with the installed tool versions in validation.log.
Scratch is confined to ignored `work/i3927-pair-b/`. No downloads or captured execution.

```sh
set -eu
d=research/work-items/RE-012-node115-i3927-pair-b
sha256sum artifacts/node/115/hl-node
a=$(python3 -B "$d/build.py")
b=$(python3 -B "$d/build.py")
python3 -B -O "$d/verify.py" "$a" "$b"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Inference and limits

The match supports this 22-way dispatch and diagnostic data at these specific placements.
The linked layout is observed, and the two probes model different payload types. Original
types, helper identity, argument values and full runtime behavior remain open. No new code
extent or component identity is claimed. Next trace the twelve outstanding Display callback
fields to their compiled formatter bodies and check the argument order at arms 4 and 12.
