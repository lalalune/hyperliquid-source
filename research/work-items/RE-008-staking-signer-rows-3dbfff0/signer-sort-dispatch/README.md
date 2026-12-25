# RE-008 #3928 · Sort projected signer weights before deduplication

Staking, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 22ab735b520da926c0c975091183863ec088e6a2.
The parent packet stops at the sorting calls. This extends its MIT Rust
bridge.rs and probe.rs comparison through two rust-core specializations.
No new dependency or production source change.

## Reproduce

Run at repository root on Linux amd64. The log records versions and input
hashes. replay.sh builds without linking the comparison cdylib, then runs
only the authored bounds.rs harness with the system allocator.

```sh
make fde-index
p=research/work-items/RE-008-staking-signer-rows-3dbfff0/signer-sort-dispatch
bash "$p/replay.sh" >work/signer-dispatch.log
cmp "$p/offline.log" work/signer-dispatch.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --locked --offline --manifest-path src/node115-staking/Cargo.toml --test snapshot_jailing --test signer_weights_115
```

## Evidence

ELF VAs, exclusive ends. The checker reads program headers and verifies
the FDE start and range fields against the target. It follows the emitted
owners relocation to the L1Map constructor, then the specific sorting
symbols. This disambiguates the other sort used by the tree builder.
0x3bcb9f9 skips sorting below two rows. 0x3bcba9a splits at 21.
0x3bcbaad calls insertion sort with initial index one. It loads memcmp
from 0x64dfb50 for both comparisons. 0x3bcbabf instead uses slot 0x64e92c8
to reach 0x36f4e20. Its direct call at 0x36f4ec7 reaches drift::sort.
Four calls through 0x64ea318 reach 0x42cbe50. Both sorting paths return
to the keep-last deduplication at 0x3bcba08. Stable ordering matters when
a fallback owner key equals another profile's signer.

## Implementation and comparison

Two independent ThinLTO builds, exact arguments in replay.sh. offline.log
includes complete object and target hex, symbol edges and raw comparisons.
Apply only emitted signed 32-bit PLT32 and GOTPCREL fields at S-4-P, using
the slot VA for GOT references. No masks. Dynamic import identities and
selected RELATIVE slots are checked. Placement uses observed target
destinations. These are comparisons, not independent address predictions.

| ELF range | raw | placed | fields |
| --- | ---: | ---: | ---: |
| 0x3bcb9a0..0x3bcbb02 existing caller | 326/354 | 354/354 | 8 |
| 0x436ca80..0x436cb81 insertion | 253/257 | 257/257 | 1 |
| 0x3e8e7a0..0x3e8ee33 drift | 1639/1683 | 1683/1683 | 11 |

Propose only the latter two as shared rust-core candidates, deduplicated
against any equivalent registrations. The allocation wrapper at
0x36f4e20..0x36f4f34 remains unmatched, 276 target versus 295 compiled
bytes. No partial credit. Each aligned comparison rejects changed entry,
instruction byte before last field and first destination +1. An initial
control flipped a final raw byte overwritten during placement in the caller.
The revised control changes a surviving instruction byte.

## Results and limitations

128 projection cases and four focused staking tests passed. make doctor
and make verify ran on base, verify passed. make catalogue-check failed
on unchanged tracked files with stale research/catalogue/byte-coverage.json.
Shared catalogue untouched. No node execution. No component gate requested.
Allocator, unwind, external functions, recursive sort and whole-image
equivalence remain open. Next follow quicksort into its pivot and scratch
helpers and check the back edge to drift.
