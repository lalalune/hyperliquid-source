# RE-002 #11363 Which allocator slots serve the 44 String writer tables?

Foundation, Rust alloc and tikv-jemallocator, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3d8bb55a15a5d739ede714c4f1b80ec292325e00.

## Evidence

Change types: non-ui
Test results: Two matching ThinLTO builds, 22 complete FDE comparisons (4,125 placed bytes), six wrong callees rejected and 24 endpoint flips rejected.
Runtime logs: records.json preserves compiler bytes, disassembly, field positions, FDEs, destination registry identities, both link outcomes and the window offsets into decoded linked.hex. Addresses are ELF VAs.
Proof of change: shared-string-writers stopped at 12 reserve entries. Eleven 142-byte entries call 233-byte finish_grow bodies. For example 0x14cacaf calls 0x14cab60. Both error exits call through 0x64df498. Two tables instead share 0x474e640 and its call at 0x474e688 to 0x474e570. This 127/206 pair has different field offsets but agrees on both error and all four allocator slots. Only the six indirect fields and direct edge are checked here for this shorter pair. See RE-002-node115-fmt-string-link for its earlier reserve match.

## Reproduce

From the repository root after provisioning the chrono-writer-relocations release dependencies, use rustc 1.95.0, rust-lld 22.1.2, Python 3.12.3 and GNU binutils 2.42. Offline static work only. The existing glue.rs and compile_object supply the exact compiler flags. Allocator and Rust licenses remain upstream.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/writer-growth-got
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/growth.json
cmp work/growth.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Require unique raw-equal catalogue destinations by symbol suffix and rehash their target bodies before linking. The fresh object also references sdallocx from RawVec drop, consistent with the previous String drop comparison. Place each compiler GOTPCREL field at the stated slot and PLT32 at the decoded helper, checking every byte of both long bodies. These are conditional placements. The longer reserve tests for zero size and distinguishes sizes above 1024 when selecting minimum capacity. The shorter reserve distinguishes only size one from other sizes.

Link this same object with section-relative definitions at the registered callee VAs. Measure the linker's GOT ordering in a trial link and rebase the GOT per selected slot. Four distinct bases are needed. Compare unmodified rust-lld GOT and RELATIVE bytes with no masks. The node relocation index locates records only. Moving a destination by one preserves all eight zero file bytes but changes the relocation addend.

## Results and limitations

Propose only the 12 windows in records.json, 48 GOT bytes and 144 relocation bytes absent from the base data catalogue. No additional code credit. This does not recover a common final link, prove original source identity or close any gate. Next follow handle_error to its two failure destinations.
