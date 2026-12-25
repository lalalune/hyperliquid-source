# RE-010 #3925 · Linked unwind records for Vault and SubAccountTracker field visitors

Component `vaults`, with #11364. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and registry reference `c6a201f3d929ab621c6d81e0a853e1f9382fce58`.
Static only. MIT.

Can the Rust object and seven neighboring lookup entries recover the
addresses and exact bytes of eleven frame records and their index entries
when all 308 bytes are erased? The [bulk comparison](../RE-002-node115-unwind-comparison/results.tsv)
already lists these starts as equal after normalization. This experiment
also accounts for the linked CIE and PC fields and the full index entries.

## Evidence

The [field visitor packet](../RE-008-i3925-vaults-field-visitors/README.md)
identifies the callers using the 13-field Vault and two-field
SubAccountTracker descriptions. These names remain inferences. Rebuild
the four relevant Rust symbols twice and repeat the [code placement](../RE-008-i3925-alt-vaults-field-placement/README.md)
from jump tables and constant pools. All 8,931 bytes match the registered
bodies. These functions have no new code credit. For each symbol the
object's sole FDE relocation is R_X86_64_PC32 at +8 to the same text
section. Its range equals the symbol size. The unique matching 24-byte
`zR` CIE is at 0xca6ed8. Neither a personality nor an LSDA is encoded.

| Selected function starts, ELF VAs | Following function used as anchor | Predicted first FDE | Predicted first header entry |
| --- | --- | --- | --- |
| 0x1828160 | 0x18282d0 | 0xcd7214 | 0xbb04fc |
| 0x285fdf0, 0x2860430, 0x28606a0 | 0x2860910 | 0xd62a64 | 0xbdd1c4 |
| 0x2fadfe0 | 0x2fae150 | 0xdac84c | 0xbf5014 |
| 0x443ddc0 | 0x443e400 | 0xeba2fc | 0xc3cbb4 |
| 0x443e420, 0x443e690 | 0x443e900 | 0xeba324 | 0xc3cbc4 |
| 0x4801510 | 0x4801680 | 0xf06a68 | 0xc4e5ac |
| 0x4d60650, 0x4d60c90 | 0x4d60f00 | 0xf1c5ec | 0xc55e64 |

## Implementation and comparison

The placement hypothesis is that each selected run ends immediately
before the anchor in both lookup and frame order. Locate each anchor
by its function PC in the index and cross-check the referenced FDE.
Step backwards by eight bytes per index row and by the compiler's
record lengths in the frame section. For FDE address F and start P,
write F + 4 − CIE at offset 4 and P − F − 8 at offset 8. Preserve all
other object bytes including padding. The index holds signed 32-bit
P − 0xb9ea40 and F − 0xb9ea40. Both unwind sections have file offsets
equal to their ELF VAs here.

Before placement 144/220 object FDE bytes agree and 0/11 records are
raw-equal. After placement 220/220 FDE bytes and 88/88 index bytes
agree without masks. The shared CIE is outside the denominator.
[records.json](records.json) retains raw, placed and target bytes,
symbols, offsets, input hashes, operands and differing byte positions.
Erasing all 308 bytes together in memory and repeating the prediction
gives the same output. Flipping bit 0 in each byte separately fails
308/308 comparisons. Replacing only the FDE destination with a different
copy of the same compiled visitor fails all eleven index comparisons.

## Reproduce

From the repository root on Linux x86-64 with Python 3.14.10 and
rustc 1.95.0 (59807616e, LLVM 22.1.2). Direct standard-library build
of `src/node115-vaults-field-visitors/src/lib.rs` with edition 2021,
opt-level 3, overflow checks on, PIC, LTO off and object emission.
The exact flags are in [records.json](records.json). No Cargo
dependencies, captured execution or network access are required.

```sh
set -eu
p=research/work-items/RE-010-node115-vaults-data-pair
mkdir -p work/vaults-data
python3 -B "$p/replay.py" >work/vaults-data/replay.log
cmp "$p/offline.log" work/vaults-data/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits

The anchor choices and text layout come from this target. The result
tests local placement conditional on those inputs. Whole-section
ordering, original linker decisions and exception tables remain open.
No gate change is requested. Next test runs crossing CIE groups, where
the FDE preceding a lookup entry may be far from its neighbor.
