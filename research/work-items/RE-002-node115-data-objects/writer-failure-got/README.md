# RE-002 #11363 Where do writer reserve failures lead?

Foundation / Rust alloc. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 192d9b6cad403e098cc3371547ec3b75f27463e4.

## Evidence

Change types: non-ui
Test results: Two matching compiler objects and link sets. Three complete FDEs match after GOT placement. Eleven new data ranges pass raw comparison and 22 endpoint mutations fail.
Runtime logs: records.json contains compiler disassembly and relocations, both placements, shifted path control, FDEs and linked bytes. Decode linked.hex before applying the window offsets. All addresses are ELF VAs.
Proof of change: writer-growth-got reached 0x141e264 via 0x64df498. Zero RDI falls through to the capacity overflow call via 0x64df6b0. Nonzero RDI takes the branch to the allocation error call via 0x64df490. The latter swaps the two arguments at 0x141e251 before calling through 0x64df6a8. At 0x141e280 the overflow path loads the existing 17-byte message at 0x456d73 and location at 0x63f3cf0, then calls through 0x64df6b8. The location resolves to the alloc raw_vec/mod.rs path at 0x44a7ae, length 80, line 28, column 5.

## Reproduce

Use the repository root, the same release dependency directory as chrono-writer-relocations, Python 3.12.3, rustc 1.95.0, rust-lld 22.1.2 and binutils 2.42. Compile and read ELF files offline. No executable under comparison runs. Existing Rust and allocator licenses apply.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/writer-failure-got
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/failure.json
cmp work/failure.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Select the alloc codegen unit of the sibling writer probe. layout.ld keeps the three functions, message, location and path. The two external destinations use raw-equal registered symbol placements. The link emits four contiguous GOT entries. The target separates the first from the other three. Neither placement alone matches handle_error. Compare its final disp32 from the low link and the rest from the high link. Both other bodies match the high link directly. Data comparisons use unchanged linker output with no masks. Moving the path one byte keeps the entire location equal but breaks its RELATIVE record. Only the first 80 path bytes belong to the Rust slice. The compiler section includes its trailing zero.

## Results and limitations

Propose 257 bytes across the records.json windows, comprising 81 .rodata, 24 .data.rel.ro, 32 .got and 120 .rela.dyn bytes. No credit requested for the message or code. This establishes a conditional layout match. Final section ordering, external handler behavior and all full gates remain open. Next trace the formatting dispatch through core::fmt::write at 0x1680500.
