# RE-002 #11363 · Panic payload Any dispatch

Foundation, rust-std dependency, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e34e06e9ad9ac4749d3e3cadcfc6e8cda10c2e8e. Static only.

## Evidence

Change types: non-ui

Proof of change: The prior std-panic-payloads get and take_box comparisons
place compiler sections 591 and 813. Both tables and both TypeId constants
already have data windows. Three dynamic pointer records were missing.
ELF VA 0x64c3e20 has no drop and its +24 slot resolves to 0x5ca55f0
(&str). VA 0x64c4120 has drop at 0x5c74660 and +24 resolves to
0x5ca55e0 (String). Each type_id copies a different 16-byte constant
from 0x4503e0 or 0x454c30 to RDI and returns RDI in RAX. Drop returns
on zero capacity and otherwise jumps via 0x64df4a0 with flags zero.
Names derive from object symbols. The allocator endpoint remains open.

Runtime logs: records.json includes readelf output, source hashes, full
trial and placed bytes, constants, FDEs and offsets into decoded linked.hex.
Propose only 24 bytes each at .rela.dyn 0xfc4b0, 0xfc7c8 and 0xfc7e0.

## Reproduce

Linux x86-64, Python 3.12.3, binutils 2.42, rustc 1.95.0 (59807616e),
bundled rust-lld, libgcc_s.so.1. From root with chrono-writer-relocations
release dependencies and glue.rs, retaining upstream licenses, run

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/std-any-dispatch
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/any11363.json
cmp work/any11363.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Use the same ThinLTO glue compilation as std-panic-payloads (opt-level 3,
16 CGUs, PIE, overflow checks). A nonexecuted PIE probe allows unresolved
imports and disables relaxation. Follow object R_X86_64_64 to select code.
Measure PC32 pool offsets and GOTPCREL slot offset in the trial link.
Rebase each section separately to compare complete linked bodies without
masking. The three dynamic records come from one trial link.

## Results and limitations

Test results: Two builds agree. Zero of three trial FDEs and all three
placed FDEs match (49 bytes). Swapping method placements preserves both
tables and drop but changes both type_id records. Six endpoint flips
rejected. Base make verify passed. Base make catalogue-check reported
stale research/catalogue/components.json. No gate requested. Global pool
order, GOT binding and whole ELF remain unresolved. Next verify which
panic hook inputs reference the same constants.
