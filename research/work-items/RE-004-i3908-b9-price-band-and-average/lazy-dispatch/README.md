# RE-004 #3908 · Which compiled methods initialize the assets tier cache?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6f4c5183de0d0cd6555363cb39df9d6193a3db2c. Static ELF VAs.

## Reproduce

Run `bash research/work-items/RE-004-i3908-b9-price-band-and-average/lazy-dispatch/build.sh`
from the repository root. Reuse the state-search-chain locked offline
ThinLTO builds and two synthetic Rust tests. See result.log for exact
tool versions, objects, raw output and disassembly. No node execution.
Baseline make verify passed. Baseline make catalogue-check exited 2
with stale research/catalogue/components.json before this packet.

## Evidence

The b9 joint build previously checked the raw 40-byte vtable but left
the two method relocations open. RE-002-i3929-elf-margin-cell traced
dispatch in a separate risk build with masked fields. Here we follow
the resolver's own PC32 at +366 into its emitted section and read both
absolute relocations. Compare slot order against target RELATIVE
addends. The two unplaced bodies are identical. Swapping the slot
destinations would preserve that weaker comparison.

The resolver loads RCX at 0x3c432bb and calls through 0x64df9f0.
The Once driver spills RCX to rbp-80 and loads it into RAX before
calling [rax+32] at 0x5c87e44. Thus 0x646ea30 selects the closure
0x38db280. The shim at 0x38df550 occupies 0x646ea28. Each clears
the captured option, branches for missing or poisoned state, calls
through the storage pointer and copies 8192 bytes via memcpy.

## Comparison and limits

For both complete 115-byte FDEs, 99 bytes equal before placement,
115 after S+A-P, zero masks. Resolve all eight fields to the memcpy
import, once.rs location (including path and line data), unwrap and
poison slots. Panic names are inferred from Rust symbols. Their
target bodies remain unchecked. Reject 230 byte flips, eight changed
displacements and both slot substitutions. No new registry extent
or gate. Keep existing rust-std attribution. This strengthens the
assets call chain beyond the layout representatives in the catalogue.
The b9 initializer still differs from 0x38dfb50. Next check the
actual row construction and join it to the resolver. No claim about
runtime races, panic propagation or whole-ELF identity.
