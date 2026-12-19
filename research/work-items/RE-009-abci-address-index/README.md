# RE-009 #3923 · Shared address descriptor in the sub-account index

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 4d3c604327. This is the outstanding 653-byte index from
the [root thunk survey](../RE-009-node115-abci-root-thunk-visitors/README.md).

## Observation

[Slot 6](../RE-009-i11359-compact-sub-account-tracker/README.md) has
two collections. At ELF VA 0x37b96b8 the tracker visitor advances
the receiver by 72. At 0x37b96c1 it references 0x646a3a8. The
descriptor has size 72, alignment 8, drop 0x36d0910, visit 0x46a3480
and constructor 0x46a0fb0. [census.json](census.json) includes the raw
descriptor and call-site bytes, FDEs, relocations, raw difference
offsets and frame records.

In 0x46a3480..0x46a370d the count at +48 sizes two temporary arrays
of 16-byte trait objects and determines the final count leaf. Iteration
uses the vector at +8 with length at +16. The pointer at row +28
advances by 48. Subtracting 20 yields the key. Both writes store the
same descriptor pointer loaded by the LEA at 0x46a357d. Descriptor
0x648f6f8 has size 20 and alignment 1. The count descriptor at
0x648f680 has size and alignment 8. Each has two method relocations
and no drop pointer. The call at 0x46a3668 groups keys, values and
the length. The two counts are independent in these instructions.

## Comparison

[verify.py](verify.py) builds the repository's MIT
[list probe](../RE-002-node115-elf-root-lists/lists.rs) in temporary
directories. In root_15 it gives the second 20-byte field the same
Leaf type ID as the first. The unchanged probe with distinct IDs
compiles to 655 bytes. Using 24-byte fields with one ID gives 653
bytes but fails the non-relocation comparison. Equal source types
are sufficient to explain the shared descriptor. This does not identify
the original type name or exclude other type pairs.

Two builds give one complete 653-byte STT_FUNC. Only 0x46a3480
qualifies across equal-length FDEs. 597 bytes agree raw and all
597 outside fourteen four-byte PC32, PLT32 and GOTPCREL fields with
addend -4. The checker verifies both descriptor layouts and pointer
slots, follows GOT relocations and checks the resume import. All
displacements agree after placement. Swapping either descriptor
passes masking and fails placement. Every single-bit control (one
per byte) fails placement and only field mutations pass masking.

The referenced group helper at 0x41adc70 matches 516/529 raw and
513/513 outside its own four operands. Both frames agree after
personality binding, including the LSDA. Its Option<Node> cleanup
differs (236 vs 316). Leaf implementations, allocation helpers,
actual hash state, full linkage and domain behavior remain open.
Only the visitor is registered, with no gate change. Next, compare
that shared cleanup under the same payload model.

## Reproduce

From the repository root on Linux x86-64 with repository Python
dependencies and Rust 1.95.0. Edition 2024, opt-level 3, overflow
checks on, ThinLTO object emission and 16 codegen units. No linking
or execution of probe or captured code.

```sh
d=research/work-items/RE-009-abci-address-index
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/replayindex82.log
cmp "$d/offline.log" work/replayindex82.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x46a3480 --stop-address=0x46a370d artifacts/node/115/hl-node
```

Use --write to regenerate the comparison. On a baseline without this
window run `bash "$d/register.sh"`, stage the packet and run `make catalogue`.
